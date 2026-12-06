using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Grpc.Net.Client;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>
/// mTLS channel to the master's gRPC port. Presents worker.crt + the worker key as client
/// certificate and trusts the master only if its certificate chains to ca.crt (from the poll).
/// The channel is rebuilt when worker.crt changes on disk (e.g. after a renewal).
/// </summary>
public sealed class MasterGrpcChannel : IDisposable
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<MasterGrpcChannel> _log;
    private readonly object _lock = new();

    private GrpcChannel? _channel;
    private DateTime _certWriteTime;

    public MasterGrpcChannel(IConfiguration configuration, ILogger<MasterGrpcChannel> log)
    {
        _configuration = configuration;
        _log = log;
    }

    private string OutputFolder => _configuration["Cert:OutputPath"]
        ?? throw new InvalidOperationException("Cert:OutputPath ist nicht konfiguriert!");

    public string CaPath => Path.Combine(OutputFolder, "ca.crt");
    public string CertPath => Path.Combine(OutputFolder, "worker.crt");

    private string KeyPath => Path.Combine(
        _configuration["Cert:CertPath"] ?? throw new InvalidOperationException("Cert:CertPath ist nicht konfiguriert!"),
        _configuration["Cert:KeyFile"] ?? throw new InvalidOperationException("Cert:KeyFile ist nicht konfiguriert!"));

    /// <summary>True as soon as the master has issued our certificate (poll finished with Approved).</summary>
    public bool CertificatesAvailable => File.Exists(CaPath) && File.Exists(CertPath);

    public WorkerGateway.WorkerGatewayClient CreateClient() => new(GetChannel());

    /// <summary>Client for the device relay calls (registration, poll, device hello).</summary>
    public DeviceGateway.DeviceGatewayClient CreateDeviceClient() => new(GetChannel());

    private GrpcChannel GetChannel()
    {
        lock (_lock)
        {
            var writeTime = File.GetLastWriteTimeUtc(CertPath);
            if (_channel is null || writeTime != _certWriteTime)
            {
                _channel?.Dispose();
                _channel = BuildChannel();
                _certWriteTime = writeTime;
            }
            return _channel;
        }
    }

    /// <summary>Drops the channel so the next call reconnects (and re-reads the certificates).</summary>
    public void Reset()
    {
        lock (_lock)
        {
            _channel?.Dispose();
            _channel = null;
        }
    }

    private GrpcChannel BuildChannel()
    {
        var master = _configuration["Worker:GrpcMaster"]
                     ?? throw new InvalidOperationException("Worker:GrpcMaster ist nicht konfiguriert! (z.B. master.local:7042)");

        var ca = X509CertificateLoader.LoadCertificate(
            X509Certificate2.CreateFromPem(File.ReadAllText(CaPath)).RawData);

        using var pem = X509Certificate2.CreateFromPemFile(CertPath, KeyPath);
        // Round-trip through PKCS#12: SslStream on Windows cannot use ephemeral PEM keys.
        var clientCert = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);

        var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = true,
            PooledConnectionIdleTimeout = Timeout.InfiniteTimeSpan,
            KeepAlivePingDelay = TimeSpan.FromSeconds(60),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(30),
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = new X509CertificateCollection { clientCert },
                RemoteCertificateValidationCallback = (_, cert, _, errors) => ValidateMaster(ca, cert, errors)
            }
        };

        _log.LogInformation("gRPC-Kanal zu {Master} aufgebaut (Client-Zertifikat {Subject})", master, clientCert.Subject);

        return GrpcChannel.ForAddress($"https://{master}", new GrpcChannelOptions
        {
            HttpHandler = handler,
            DisposeHttpClient = true
        });
    }

    /// <summary>Hostname must match, and the chain must end in our CA — the OS trust store is ignored.</summary>
    private bool ValidateMaster(X509Certificate2 ca, X509Certificate? cert, SslPolicyErrors errors)
    {
        if (cert is null) return false;

        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
        {
            _log.LogError("Master-Zertifikat passt nicht zum Hostnamen aus Worker:GrpcMaster (Grpc:HostNames am Master prüfen)");
            return false;
        }

        using var server = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));

        var ok = chain.Build(server) && chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(ca.RawData);
        if (!ok)
            _log.LogError("Master-Zertifikat ist nicht von der Paneo-CA signiert: {Status}",
                string.Join(", ", chain.ChainStatus.Select(s => s.Status)));
        return ok;
    }

    public void Dispose() => _channel?.Dispose();
}
