using System.Globalization;
using Grpc.Core;
using paneo_worker_service.DeviceGrpc;
using paneo_worker_service.Grpc;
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

    public DeviceGrpcService(MasterGrpcChannel master, IConfiguration configuration, ILogger<DeviceGrpcService> log)
    {
        _master = master;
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
