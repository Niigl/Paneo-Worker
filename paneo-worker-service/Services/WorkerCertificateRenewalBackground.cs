using System.Security.Cryptography.X509Certificates;
using Grpc.Core;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>
/// Renews the worker certificate (worker.crt, issued by the master) once two thirds of its
/// lifetime have passed, over the still valid mTLS channel. The key and CSR from the cert seeder
/// are reused, the worker ID stays the same and no new approval is needed. MasterGrpcChannel
/// rebuilds its channel as soon as worker.crt changes on disk.
/// </summary>
public sealed class WorkerCertificateRenewalBackground : BackgroundService
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan RetryInterval = TimeSpan.FromMinutes(5);
    // Conflicts with a parallel call (e.g. Hello at startup) or a master that is still starting.
    private static readonly TimeSpan ShortRetryInterval = TimeSpan.FromSeconds(15);

    private readonly MasterGrpcChannel _master;
    private readonly IConfiguration _configuration;
    private readonly ILogger<WorkerCertificateRenewalBackground> _log;

    public WorkerCertificateRenewalBackground(MasterGrpcChannel master, IConfiguration configuration,
        ILogger<WorkerCertificateRenewalBackground> log)
    {
        _master = master;
        _configuration = configuration;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var expiredLogged = false;
        // Testing only: renew once at startup even if not due yet.
        var forceOnce = _configuration.GetValue("Cert:ForceRenewal", false);

        while (!ct.IsCancellationRequested)
        {
            var delay = CheckInterval;
            try
            {
                if (_master.CertificatesAvailable)
                {
                    using var current = X509Certificate2.CreateFromPem(await File.ReadAllTextAsync(_master.CertPath, ct));
                    var now = DateTime.UtcNow;

                    if (current.NotAfter.ToUniversalTime() <= now)
                    {
                        if (!expiredLogged)
                        {
                            _log.LogError("Worker-Zertifikat ist am {NotAfter} abgelaufen und kann nicht mehr verlängert werden. " +
                                          "Registrierung neu anstoßen: {Registration}, ca.crt und worker.crt löschen und den Worker neu starten.",
                                current.NotAfter, "registration.bin");
                            expiredLogged = true;
                        }
                    }
                    else if (forceOnce || RenewalDue(current, now))
                    {
                        await RenewAsync(current, ct);
                        forceOnce = false;
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                var reason = ex is RpcException rpc ? $"{rpc.StatusCode}: {rpc.Status.Detail}" : ex.Message;
                var transient = ex is RpcException { StatusCode: StatusCode.Aborted or StatusCode.Unavailable or StatusCode.DeadlineExceeded };
                delay = transient ? ShortRetryInterval : RetryInterval;
                _log.LogWarning("Verlängerung des Worker-Zertifikats fehlgeschlagen ({Reason}), nächster Versuch in {Seconds} s",
                    reason, delay.TotalSeconds);
                if (ex is RpcException { StatusCode: StatusCode.Unavailable or StatusCode.DeadlineExceeded }) _master.Reset();
            }

            await Task.Delay(delay, ct);
        }
    }

    /// <summary>Renew once two thirds of the lifetime have passed.</summary>
    public static bool RenewalDue(X509Certificate2 cert, DateTime nowUtc)
    {
        var notBefore = cert.NotBefore.ToUniversalTime();
        var notAfter = cert.NotAfter.ToUniversalTime();
        return nowUtc >= notBefore + (notAfter - notBefore) * (2.0 / 3.0);
    }

    private async Task RenewAsync(X509Certificate2 current, CancellationToken ct)
    {
        var csrPath = Path.Combine(
            _configuration["Cert:CertPath"] ?? throw new InvalidOperationException("Cert:CertPath ist nicht konfiguriert!"),
            _configuration["Cert:CSRFile"] ?? throw new InvalidOperationException("Cert:CSRFile ist nicht konfiguriert!"));
        var csr = await File.ReadAllTextAsync(csrPath, ct);

        _log.LogInformation("Worker-Zertifikat läuft am {NotAfter} ab, wird beim Master verlängert", current.NotAfter);

        var reply = await _master.CreateClient().RenewCertificateAsync(
            new RenewWorkerCertificateRequest { CsrPem = csr },
            deadline: DateTime.UtcNow.AddSeconds(15), cancellationToken: ct);

        using var renewed = X509Certificate2.CreateFromPem(reply.CertificatePem);

        // CA first: the channel is rebuilt when worker.crt changes and must already trust the CA.
        await WriteAtomicAsync(_master.CaPath, reply.CaCertificatePem, ct);
        await WriteAtomicAsync(_master.CertPath, reply.CertificatePem, ct);

        _log.LogInformation("Worker-Zertifikat verlängert, gültig bis {NotAfter}", renewed.NotAfter);
    }

    private static async Task WriteAtomicAsync(string path, string content, CancellationToken ct)
    {
        var tmp = path + ".tmp";
        await File.WriteAllTextAsync(tmp, content, ct);
        File.Move(tmp, path, overwrite: true);
    }
}
