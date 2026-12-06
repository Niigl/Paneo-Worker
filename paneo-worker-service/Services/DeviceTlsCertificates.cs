using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace paneo_worker_service.Services;

/// <summary>
/// TLS material for the device mTLS port:
/// - server certificate (issued by the master CA via IssueDeviceServerCertificate, see
///   <see cref="DeviceServerCertificateBackground"/>), stored as device-server.crt/.key
/// - CA certificate (ca.crt from the worker approval) as trust anchor for device client certs.
/// </summary>
public sealed class DeviceTlsCertificates
{
    public const string DeviceCnPrefix = "device-";
    private static readonly Oid ClientAuthOid = new("1.3.6.1.5.5.7.3.2");

    private readonly IConfiguration _configuration;
    private readonly ILogger<DeviceTlsCertificates> _log;
    private readonly object _lock = new();

    private X509Certificate2? _server;
    private X509Certificate2? _ca;
    private DateTime _caWriteTime;

    public DeviceTlsCertificates(IConfiguration configuration, ILogger<DeviceTlsCertificates> log)
    {
        _configuration = configuration;
        _log = log;
    }

    private string OutputFolder => _configuration["Cert:OutputPath"]
        ?? throw new InvalidOperationException("Cert:OutputPath ist nicht konfiguriert!");

    public string CaPath => Path.Combine(OutputFolder, "ca.crt");
    public string ServerCertPath => Path.Combine(OutputFolder, "device-server.crt");
    public string ServerKeyPath => Path.Combine(OutputFolder, "device-server.key");

    /// <summary>Current server certificate, or null until the master issued one (handshake fails then).</summary>
    public X509Certificate2? ServerCertificate
    {
        get { lock (_lock) return _server; }
    }

    public void SetServerCertificate(X509Certificate2 cert)
    {
        lock (_lock)
        {
            _server = cert;
        }
    }

    /// <summary>Loads device-server.crt/.key from disk if present. Returns the certificate or null.</summary>
    public X509Certificate2? TryLoadServerCertificateFromDisk()
    {
        if (!File.Exists(ServerCertPath) || !File.Exists(ServerKeyPath)) return null;
        try
        {
            using var pem = X509Certificate2.CreateFromPemFile(ServerCertPath, ServerKeyPath);
            // Round-trip through PKCS#12: SslStream on Windows cannot use ephemeral PEM keys.
            var cert = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
            SetServerCertificate(cert);
            return cert;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            _log.LogWarning(ex, "Device-Server-Zertifikat konnte nicht geladen werden, wird neu angefordert");
            return null;
        }
    }

    /// <summary>Accepts only device certificates (CN=device-{id}) issued by the Paneo CA for client auth.</summary>
    public bool ValidateClientCertificate(X509Certificate2 cert)
    {
        if (TryGetDeviceId(cert) is null) return false;

        var ca = LoadCa();
        if (ca is null) return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // revocation = master checks thumbprint/status
        chain.ChainPolicy.ApplicationPolicy.Add(ClientAuthOid);

        if (!chain.Build(cert))
        {
            _log.LogWarning("Device-Zertifikat {Subject} abgelehnt: {Status}", cert.Subject,
                string.Join(", ", chain.ChainStatus.Select(s => s.Status)));
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(chain.ChainElements[^1].Certificate.RawData, ca.RawData);
    }

    /// <summary>Device ID from the certificate subject (CN=device-{id}).</summary>
    public static int? TryGetDeviceId(X509Certificate2? cert)
    {
        if (cert is null) return null;
        var cn = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        if (cn is null || !cn.StartsWith(DeviceCnPrefix, StringComparison.Ordinal)) return null;
        return int.TryParse(cn.AsSpan(DeviceCnPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? id
            : null;
    }

    private X509Certificate2? LoadCa()
    {
        lock (_lock)
        {
            if (!File.Exists(CaPath)) return null;
            var writeTime = File.GetLastWriteTimeUtc(CaPath);
            if (_ca is null || writeTime != _caWriteTime)
            {
                _ca = X509CertificateLoader.LoadCertificate(
                    X509Certificate2.CreateFromPem(File.ReadAllText(CaPath)).RawData);
                _caWriteTime = writeTime;
            }
            return _ca;
        }
    }
}
