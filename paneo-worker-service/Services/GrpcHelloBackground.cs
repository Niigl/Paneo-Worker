using Grpc.Core;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>
/// Waits until the certificate from the master is on disk, then calls the gRPC Hello over mTLS.
/// The first successful Hello moves the worker to Registered on the master; afterwards Hello is
/// repeated as heartbeat (Worker:HeartbeatSeconds, default 60) so the master sees LastConnection.
/// </summary>
public sealed class GrpcHelloBackground : BackgroundService
{
    private static readonly TimeSpan WaitForCertInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromMinutes(2);

    private readonly MasterGrpcChannel _channel;
    private readonly IConfiguration _configuration;
    private readonly ILogger<GrpcHelloBackground> _log;

    public GrpcHelloBackground(MasterGrpcChannel channel, IConfiguration configuration, ILogger<GrpcHelloBackground> log)
    {
        _channel = channel;
        _configuration = configuration;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var heartbeat = TimeSpan.FromSeconds(_configuration.GetValue("Worker:HeartbeatSeconds", 60));
        var agentVersion = typeof(GrpcHelloBackground).Assembly.GetName().Version?.ToString() ?? "unknown";
        var retryDelay = WaitForCertInterval;
        var registered = false;

        while (!ct.IsCancellationRequested)
        {
            if (!_channel.CertificatesAvailable)
            {
                _log.LogDebug("Noch kein Zertifikat vom Master, warte auf Freigabe");
                await Task.Delay(WaitForCertInterval, ct);
                continue;
            }

            try
            {
                var reply = await _channel.CreateClient().HelloAsync(
                    new WorkerHelloRequest
                    {
                        WorkerName = _configuration["Worker:WorkerName"] ?? string.Empty,
                        AgentVersion = agentVersion
                    },
                    deadline: DateTime.UtcNow.AddSeconds(15),
                    cancellationToken: ct);

                if (!registered)
                {
                    _log.LogInformation("Beim Master registriert: WorkerId={WorkerId}, Status={Status}, RegisteredAt={RegisteredAt}",
                        reply.WorkerId, reply.Status, reply.RegisteredAt?.ToDateTime());
                    registered = true;
                }
                else
                {
                    _log.LogDebug("Heartbeat ok ({Status})", reply.Status);
                }

                retryDelay = WaitForCertInterval;
                await Task.Delay(heartbeat, ct);
            }
            catch (RpcException ex) when (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unauthenticated)
            {
                // Revoked / rejected / unknown certificate: retrying with the same cert cannot succeed.
                _log.LogError("Master lehnt dieses Zertifikat ab ({Code}: {Detail}). gRPC-Verbindung wird beendet.",
                    ex.StatusCode, ex.Status.Detail);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                var reason = ex is RpcException rpc ? $"{rpc.StatusCode}: {rpc.Status.Detail}" : ex.Message;
                _log.LogWarning("gRPC Hello fehlgeschlagen ({Reason}), nächster Versuch in {Delay}s",
                    reason, retryDelay.TotalSeconds);

                _channel.Reset();
                await Task.Delay(retryDelay, ct);
                retryDelay = TimeSpan.FromTicks(Math.Min(retryDelay.Ticks * 2, MaxRetryDelay.Ticks));
            }
        }
    }
}
