using System.Globalization;
using Google.Protobuf;
using Grpc.Core;
using Paneo.Content.V1;
using Paneo.Session.V1;
using paneo_worker_service.DeviceGrpc;
using paneo_worker_service.Grpc;
using ListenSessionsRequest = paneo_worker_service.DeviceGrpc.ListenSessionsRequest;
using DeviceStatus = paneo_worker_service.DeviceGrpc.DeviceStatus;

namespace paneo_worker_service.Services;

/// <summary>
/// gRPC endpoint for devices on the device mTLS port (Device:GrpcPort). Kestrel already checked
/// that the client certificate is a device certificate of the Paneo CA; here the device ID from
/// the certificate must match the request, and the master confirms thumbprint + status.
/// </summary>
public sealed class DeviceGrpcService : DeviceService.DeviceServiceBase
{
    private static readonly TimeSpan MasterTimeout = TimeSpan.FromSeconds(15);

    private readonly MasterGrpcChannel _master;
    private readonly IConfiguration _configuration;
    private readonly ILogger<DeviceGrpcService> _log;
    private readonly ContentCache _cache;
    private readonly DeviceSessions _sessions;
    private readonly IHostApplicationLifetime _lifetime;

    public DeviceGrpcService(MasterGrpcChannel master, ContentCache cache, IConfiguration configuration,
        ILogger<DeviceGrpcService> log, DeviceSessions sessions, IHostApplicationLifetime lifetime)
    {
        _sessions = sessions;
        _lifetime = lifetime;
        _master = master;
        _cache = cache;
        _configuration = configuration;
        _log = log;
    }

    public override async Task<HelloResponse> Hello(HelloRequest request, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        var reply = await ForwardToMasterAsync(deviceId, request.DeviceName, request.AgentVersion, request.Status, context);

        _log.LogInformation("Device {DeviceId} ({DeviceName}) connected, master status {Status}",
            deviceId, request.DeviceName, reply.Status);

        return new HelloResponse
        {
            Accepted = reply.Accepted,
            Message = reply.Message,
            StatusIntervalSeconds = _configuration.GetValue<uint>("Device:StatusIntervalSeconds", 0)
        };
    }

    public override async Task<StatusAck> ReportStatus(StatusReport request, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        var reply = await ForwardToMasterAsync(deviceId, "", "", request.Status, context);
        return new StatusAck { Ok = reply.Accepted, Message = reply.Message };
    }

    /// <summary>
    /// Certificate renewal over the still valid mTLS connection: relayed to the master, which checks
    /// the presented certificate and issues a new one for the same device ID.
    /// </summary>
    public override async Task<RenewCertificateResponse> RenewCertificate(RenewCertificateRequest request, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        var thumbprint = context.GetHttpContext().Connection.ClientCertificate!.Thumbprint;

        try
        {
            var reply = await _master.CreateDeviceClient().RenewDeviceCertificateAsync(
                new RenewDeviceCertificateRequest { DeviceId = deviceId, CertThumbprint = thumbprint, CsrPem = request.CsrPem },
                deadline: DateTime.UtcNow.Add(MasterTimeout), cancellationToken: context.CancellationToken);

            _log.LogInformation("Zertifikat von Device {DeviceId} verlängert", deviceId);
            return new RenewCertificateResponse { CertificatePem = reply.CertificatePem, CaCertificatePem = reply.CaCertificatePem };
        }
        catch (RpcException ex) when (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.InvalidArgument)
        {
            _log.LogWarning("Master lehnt Zertifikatsverlängerung für Device {DeviceId} ab: {Detail}", deviceId, ex.Status.Detail);
            throw new RpcException(new Status(ex.StatusCode, ex.Status.Detail));
        }
        catch (RpcException ex)
        {
            _log.LogWarning("Zertifikatsverlängerung für Device {DeviceId} am Master fehlgeschlagen: {Code} {Detail}",
                deviceId, ex.StatusCode, ex.Status.Detail);
            if (ex.StatusCode is StatusCode.Unavailable or StatusCode.DeadlineExceeded) _master.Reset();
            throw new RpcException(new Status(StatusCode.Unavailable, "Master not reachable"));
        }
    }

    public override async Task<SchedulePlan> GetSchedule(GetScheduleRequest request, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        var thumbprint = context.GetHttpContext().Connection.ClientCertificate!.Thumbprint;

        try
        {
            return await _master.CreateDeviceClient().GetDeviceScheduleAsync(
                new GetDeviceScheduleRequest
                {
                    DeviceId = deviceId,
                    CertThumbprint = thumbprint,
                    KnownRevision = request.KnownRevision
                },
                deadline: DateTime.UtcNow.Add(MasterTimeout), cancellationToken: context.CancellationToken);
        }
        catch (RpcException ex)
        {
            throw ForDevice(ex, deviceId, "Zeitplan");
        }
    }

    public override async Task DownloadFile(
        DownloadFileRequest request, IServerStreamWriter<FileChunk> responseStream, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        var thumbprint = context.GetHttpContext().Connection.ClientCertificate!.Thumbprint;
        var ct = context.CancellationToken;

        CachedFile file;
        try
        {
            file = await _cache.GetAsync(deviceId, thumbprint, request.FileKey, ct);
        }
        catch (RpcException ex)
        {
            throw ForDevice(ex, deviceId, "Datei-Download");
        }

        await using var stream = new FileStream(
            file.Path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        await responseStream.WriteAsync(new FileChunk { Version = file.Version, TotalSize = file.Size }, ct);

        var buffer = new byte[64 * 1024];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
            await responseStream.WriteAsync(new FileChunk { Data = ByteString.CopyFrom(buffer, 0, read) }, ct);
    }

    public override async Task ListenSessions(
        ListenSessionsRequest request, IServerStreamWriter<SessionRequest> responseStream, ServerCallContext context)
    {
        var deviceId = VerifyDevice(request.DeviceId, context);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(
            context.CancellationToken, _lifetime.ApplicationStopping);
        var channel = _sessions.Listen(deviceId);
        try
        {
            await foreach (var session in channel.Reader.ReadAllAsync(stop.Token))
                await responseStream.WriteAsync(session, stop.Token);
        }
        catch (OperationCanceledException)
        {
            // Device disconnected or the worker stops.
        }
        finally
        {
            _sessions.Remove(deviceId, channel);
        }
    }

    /// <summary>
    /// A session the master asked for: relayed frame by frame. The master checks the certificate
    /// thumbprint before it sends any input.
    /// </summary>
    public override async Task Session(
        IAsyncStreamReader<SessionFrame> requestStream, IServerStreamWriter<SessionFrame> responseStream,
        ServerCallContext context)
    {
        var cert = context.GetHttpContext().Connection.ClientCertificate;
        var deviceId = DeviceTlsCertificates.TryGetDeviceId(cert)
                       ?? throw new RpcException(new Status(StatusCode.Unauthenticated, "Device certificate required"));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(
            context.CancellationToken, _lifetime.ApplicationStopping);
        var ct = stop.Token;

        if (!await requestStream.MoveNext(ct) || !_sessions.Take(requestStream.Current.SessionId, deviceId))
            throw new RpcException(new Status(StatusCode.PermissionDenied, "Unknown session"));

        using var master = _master.CreateDeviceClient().RelaySession(cancellationToken: ct);
        await master.RequestStream.WriteAsync(
            new SessionFrame { SessionId = requestStream.Current.SessionId, CertThumbprint = cert!.Thumbprint }, ct);

        var upload = UploadAsync();
        try
        {
            await foreach (var frame in master.ResponseStream.ReadAllAsync(ct))
                await responseStream.WriteAsync(frame, ct);
        }
        catch (RpcException ex)
        {
            _log.LogWarning("Verwaltungssitzung von Device {DeviceId} am Master beendet: {Code} {Detail}",
                deviceId, ex.StatusCode, ex.Status.Detail);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            await stop.CancelAsync();
            await upload;
        }

        async Task UploadAsync()
        {
            try
            {
                await foreach (var frame in requestStream.ReadAllAsync(ct))
                    await master.RequestStream.WriteAsync(frame, ct);
                await master.RequestStream.CompleteAsync();
            }
            catch (Exception ex) when (ex is RpcException or OperationCanceledException or IOException or InvalidOperationException)
            {
                // One side is gone, the other loop ends the session.
                if (ex is IOException) await stop.CancelAsync();
            }
        }
    }

    /// <summary>Refusals of the master are passed on to the device, everything else is "try again later".</summary>
    private RpcException ForDevice(RpcException ex, int deviceId, string action)
    {
        _log.LogWarning("{Action} für Device {DeviceId} am Master fehlgeschlagen: {Code} {Detail}",
            action, deviceId, ex.StatusCode, ex.Status.Detail);
        if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.NotFound)
            return new RpcException(new Status(ex.StatusCode, ex.Status.Detail));
        if (ex.StatusCode is StatusCode.Unavailable or StatusCode.DeadlineExceeded) _master.Reset();
        return new RpcException(new Status(StatusCode.Unavailable, "Master not reachable"));
    }

    /// <summary>"Verify Device ID in Cert": the ID in the request must be the one the CA signed.</summary>
    private static int VerifyDevice(string requestedId, ServerCallContext context)
    {
        var cert = context.GetHttpContext().Connection.ClientCertificate;
        var certId = DeviceTlsCertificates.TryGetDeviceId(cert)
                     ?? throw new RpcException(new Status(StatusCode.Unauthenticated, "Device certificate required"));

        if (!int.TryParse(requestedId, NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id != certId)
            throw new RpcException(new Status(StatusCode.PermissionDenied, "Device ID does not match certificate"));

        return certId;
    }

    private async Task<DeviceHelloReply> ForwardToMasterAsync(
        int deviceId, string deviceName, string agentVersion, DeviceStatus? status, ServerCallContext context)
    {
        var http = context.GetHttpContext();
        var ip = http.Connection.RemoteIpAddress;

        var request = new DeviceHelloRequest
        {
            DeviceId = deviceId,
            CertThumbprint = http.Connection.ClientCertificate!.Thumbprint,
            DeviceIp = (ip?.IsIPv4MappedToIPv6 == true ? ip.MapToIPv4() : ip)?.ToString() ?? "",
            DeviceName = deviceName,
            AgentVersion = agentVersion
        };

        if (status is not null)
        {
            request.Status = new DeviceStatusInfo
            {
                Hostname = status.Hostname,
                OsName = status.OsName,
                OsVersion = status.OsVersion,
                KernelVersion = status.KernelVersion,
                UptimeSeconds = status.UptimeSeconds,
                CpuUsagePercent = status.CpuUsagePercent,
                MemoryTotalBytes = status.MemoryTotalBytes,
                MemoryUsedBytes = status.MemoryUsedBytes
            };
            request.Status.Displays.AddRange(status.Displays.Select(d => new DisplayInfo
            {
                Connector = d.Connector,
                Name = d.Name,
                Manufacturer = d.Manufacturer,
                WidthPx = d.WidthPx,
                HeightPx = d.HeightPx,
                WidthMm = d.WidthMm,
                HeightMm = d.HeightMm,
                DiagonalInches = d.DiagonalInches
            }));
        }

        try
        {
            return await _master.CreateDeviceClient().DeviceHelloAsync(
                request, deadline: DateTime.UtcNow.Add(MasterTimeout), cancellationToken: context.CancellationToken);
        }
        catch (RpcException ex) when (ex.StatusCode is StatusCode.PermissionDenied)
        {
            _log.LogWarning("Master lehnt Device {DeviceId} ab: {Detail}", deviceId, ex.Status.Detail);
            throw new RpcException(new Status(StatusCode.PermissionDenied, ex.Status.Detail));
        }
        catch (RpcException ex)
        {
            _log.LogWarning("Device hello für {DeviceId} am Master fehlgeschlagen: {Code} {Detail}",
                deviceId, ex.StatusCode, ex.Status.Detail);
            if (ex.StatusCode is StatusCode.Unavailable or StatusCode.DeadlineExceeded) _master.Reset();
            throw new RpcException(new Status(StatusCode.Unavailable, "Master not reachable"));
        }
    }
}
