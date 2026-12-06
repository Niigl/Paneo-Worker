using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Grpc.Core;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>
/// Makes sure the device mTLS port has a server certificate signed by the Paneo CA.
/// Once the worker itself is approved, a fresh key + CSR is generated and signed by the master
/// (IssueDeviceServerCertificate) for the names in Device:HostNames. Renewed 14 days before expiry.
/// </summary>
public sealed class DeviceServerCertificateBackground : BackgroundService
{
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan RenewBefore = TimeSpan.FromDays(14);

    private readonly DeviceTlsCertificates _tls;
    private readonly MasterGrpcChannel _master;
    private readonly IConfiguration _configuration;
    private readonly ILogger<DeviceServerCertificateBackground> _log;

    public DeviceServerCertificateBackground(
        DeviceTlsCertificates tls, MasterGrpcChannel master,
        IConfiguration configuration, ILogger<DeviceServerCertificateBackground> log)
    {
        _tls = tls;
        _master = master;
        _configuration = configuration;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var current = _tls.TryLoadServerCertificateFromDisk();
        if (current is not null)
            _log.LogInformation("Device-Server-Zertifikat geladen ({Subject}, gültig bis {NotAfter})", current.Subject, current.NotAfter);

        while (!ct.IsCancellationRequested)
        {
            current = _tls.ServerCertificate;
            if (current is not null && current.NotAfter.ToUniversalTime() - DateTime.UtcNow > RenewBefore)
            {
                await Task.Delay(CheckInterval, ct);
                continue;
            }

            if (!_master.CertificatesAvailable)
            {
                await Task.Delay(RetryInterval, ct);
                continue;
            }

            try
            {
                await RequestCertificateAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                var reason = ex is RpcException rpc ? $"{rpc.StatusCode}: {rpc.Status.Detail}" : ex.Message;
                _log.LogWarning("Device-Server-Zertifikat konnte nicht angefordert werden ({Reason}), nächster Versuch in {Delay}s",
                    reason, RetryInterval.TotalSeconds);
                await Task.Delay(RetryInterval, ct);
            }
        }
    }

    private async Task RequestCertificateAsync(CancellationToken ct)
    {
        var hostNames = _configuration.GetSection("Device:HostNames").Get<string[]>()
                        ?? new[] { "localhost", Environment.MachineName };

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest($"CN={hostNames[0]}", key, HashAlgorithmName.SHA256)
            .CreateSigningRequestPem();

        var request = new IssueDeviceServerCertificateRequest { CsrPem = csr };
        request.HostNames.AddRange(hostNames);

        var reply = await _master.CreateDeviceClient().IssueDeviceServerCertificateAsync(
            request, deadline: DateTime.UtcNow.AddSeconds(15), cancellationToken: ct);

        using var signed = X509Certificate2.CreateFromPem(reply.CertificatePem);
        using var withKey = signed.CopyWithPrivateKey(key);
        var cert = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);

        Directory.CreateDirectory(Path.GetDirectoryName(_tls.ServerKeyPath)!);
        await WriteAtomicAsync(_tls.ServerKeyPath, key.ExportPkcs8PrivateKeyPem(), secret: true, ct);
        await WriteAtomicAsync(_tls.ServerCertPath, reply.CertificatePem, secret: false, ct);

        _tls.SetServerCertificate(cert);
        _log.LogInformation("Device-Server-Zertifikat vom Master erhalten ({Names}, gültig bis {NotAfter})",
            string.Join(", ", hostNames), cert.NotAfter);
    }

    private static async Task WriteAtomicAsync(string path, string content, bool secret, CancellationToken ct)
    {
        var tmp = path + ".tmp";
        await File.WriteAllTextAsync(tmp, content, ct);
        if (secret && !OperatingSystem.IsWindows())
            File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, path, overwrite: true);
    }
}
