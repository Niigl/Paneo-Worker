using System.Collections.Concurrent;
using System.Threading.Channels;
using Grpc.Core;
using Paneo.Session.V1;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>
/// Management sessions of the connected devices: which device waits for requests, and which
/// requested session it still has to open (see Protos/session.proto).
/// </summary>
public sealed class DeviceSessions
{
    private static readonly TimeSpan OpenTimeout = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<int, Channel<SessionRequest>> _listeners = new();
    private readonly ConcurrentDictionary<string, (int DeviceId, DateTime Until)> _pending = new();

    /// <summary>A device started to listen. An older stream of the same device ends.</summary>
    public Channel<SessionRequest> Listen(int deviceId)
    {
        var channel = Channel.CreateBounded<SessionRequest>(16);
        _listeners.AddOrUpdate(deviceId, channel, (_, old) =>
        {
            old.Writer.TryComplete();
            return channel;
        });
        return channel;
    }

    public void Remove(int deviceId, Channel<SessionRequest> channel) =>
        _listeners.TryRemove(new KeyValuePair<int, Channel<SessionRequest>>(deviceId, channel));

    /// <summary>Passes the request of the master to the device; false if it is not listening.</summary>
    public bool Request(SessionRequest request)
    {
        foreach (var old in _pending.Where(p => p.Value.Until < DateTime.UtcNow))
            _pending.TryRemove(old.Key, out _);

        if (!_listeners.TryGetValue(request.DeviceId, out var channel))
            return false;
        _pending[request.SessionId] = (request.DeviceId, DateTime.UtcNow + OpenTimeout);
        return channel.Writer.TryWrite(request);
    }

    /// <summary>True once, and only for the device the session was requested for.</summary>
    public bool Take(string sessionId, int deviceId) =>
        _pending.TryGetValue(sessionId, out var p) && p.DeviceId == deviceId && p.Until >= DateTime.UtcNow
        && _pending.TryRemove(sessionId, out _);
}

/// <summary>Stays connected to the master and takes its session requests.</summary>
public sealed class ManagementSessionBackground : BackgroundService
{
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(10);

    private readonly MasterGrpcChannel _master;
    private readonly DeviceSessions _sessions;
    private readonly ILogger<ManagementSessionBackground> _log;

    public ManagementSessionBackground(MasterGrpcChannel master, DeviceSessions sessions, ILogger<ManagementSessionBackground> log)
    {
        _master = master;
        _sessions = sessions;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var delay = RetryDelay;
            try
            {
                if (_master.CertificatesAvailable)
                {
                    using var call = _master.CreateDeviceClient().ListenSessions(new ListenSessionsRequest(), cancellationToken: ct);
                    await foreach (var request in call.ResponseStream.ReadAllAsync(ct))
                    {
                        if (!_sessions.Request(request))
                            _ = RefuseAsync(request, ct);
                    }
                }
            }
            catch (RpcException ex) when (ex.StatusCode == StatusCode.Unimplemented)
            {
                _log.LogWarning("Master unterstützt die Geräteverwaltung noch nicht");
                delay = TimeSpan.FromMinutes(5);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // The heartbeat reports connection problems and rebuilds the channel.
                _log.LogDebug("Verwaltungskanal zum Master unterbrochen: {Reason}", ex.Message);
            }

            await Task.Delay(delay, ct);
        }
    }

    private async Task RefuseAsync(SessionRequest request, CancellationToken ct)
    {
        try
        {
            using var call = _master.CreateDeviceClient().RelaySession(
                deadline: DateTime.UtcNow.AddSeconds(15), cancellationToken: ct);
            // Without a thumbprint the master sends nothing to this stream.
            await call.RequestStream.WriteAsync(new SessionFrame { SessionId = request.SessionId }, ct);
            await call.RequestStream.WriteAsync(new SessionFrame
            {
                Control = """{"type":"error","message":"Das Gerät ist nicht verbunden oder sein Agent ist zu alt."}"""
            }, ct);
            await call.RequestStream.CompleteAsync();
            await foreach (var _ in call.ResponseStream.ReadAllAsync(ct)) { }
        }
        catch (Exception ex) when (ex is RpcException or OperationCanceledException or InvalidOperationException)
        {
            _log.LogDebug("Sitzung für Device {DeviceId} konnte nicht abgelehnt werden: {Reason}", request.DeviceId, ex.Message);
        }
    }
}
