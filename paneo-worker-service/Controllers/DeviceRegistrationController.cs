using Grpc.Core;
using GrpcCode = Grpc.Core.StatusCode;
using Microsoft.AspNetCore.Mvc;
using paneo_worker_service.DTO;
using paneo_worker_service.Grpc;
using paneo_worker_service.Services;

namespace paneo_worker_service.Controllers;

/// <summary>
/// HTTP endpoints for the device agent. The worker only relays to the master over its mTLS
/// gRPC channel; it neither stores nor sees anything but the device's public data.
/// </summary>
[ApiController]
[Route("api/devices")]
public sealed class DeviceRegistrationController : ControllerBase
{
    private static readonly TimeSpan MasterTimeout = TimeSpan.FromSeconds(15);

    private readonly MasterGrpcChannel _master;
    private readonly ILogger<DeviceRegistrationController> _log;

    public DeviceRegistrationController(MasterGrpcChannel master, ILogger<DeviceRegistrationController> log)
    {
        _master = master;
        _log = log;
    }

    /// <summary>Device sends its CSR + basic information; returns request ID and poll secret.</summary>
    [HttpPost("register")]
    [RequestSizeLimit(16_384)]
    public async Task<IActionResult> Register([FromBody] DeviceRegisterRequestDTO dto, CancellationToken ct)
    {
        if (!_master.CertificatesAvailable)
            return Problem("Worker is not registered at the master yet", statusCode: StatusCodes.Status503ServiceUnavailable);

        var ip = HttpContext.Connection.RemoteIpAddress;
        var request = new RegisterDeviceRequest
        {
            DeviceName = dto.DeviceName.Trim(),
            Hostname = dto.Hostname ?? "",
            OsName = dto.OsName ?? "",
            OsVersion = dto.OsVersion ?? "",
            KernelVersion = dto.KernelVersion ?? "",
            AgentVersion = dto.AgentVersion ?? "",
            Fingerprint = dto.Fingerprint ?? "",
            CsrPem = dto.Csr,
            DeviceIp = (ip?.IsIPv4MappedToIPv6 == true ? ip.MapToIPv4() : ip)?.ToString() ?? ""
        };

        try
        {
            var reply = await _master.CreateDeviceClient().RegisterDeviceAsync(
                request, deadline: DateTime.UtcNow.Add(MasterTimeout), cancellationToken: ct);

            _log.LogInformation("Device {DeviceName} ({Ip}, fingerprint {Fingerprint}) registered as request {RequestId}",
                request.DeviceName, request.DeviceIp, dto.Fingerprint, reply.RequestId);

            return Ok(new DeviceRegisterResponseDTO(reply.RequestId, reply.PollSecret));
        }
        catch (RpcException ex)
        {
            return MapMasterError(ex, "register");
        }
    }

    /// <summary>Device polls whether it was approved (header X-Poll-Secret).</summary>
    [HttpGet("register/{requestId:guid}")]
    public async Task<IActionResult> Poll(
        Guid requestId,
        [FromHeader(Name = "X-Poll-Secret")] string? pollSecret,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(pollSecret) || pollSecret.Length > 128)
            return Unauthorized();

        if (!_master.CertificatesAvailable)
            return Problem("Worker is not registered at the master yet", statusCode: StatusCodes.Status503ServiceUnavailable);

        GetDeviceRequestReply reply;
        try
        {
            reply = await _master.CreateDeviceClient().GetDeviceRequestAsync(
                new GetDeviceRequestRequest { RequestId = requestId.ToString(), PollSecret = pollSecret },
                deadline: DateTime.UtcNow.Add(MasterTimeout), cancellationToken: ct);
        }
        catch (RpcException ex)
        {
            return MapMasterError(ex, "poll");
        }

        // Map the master status to what the device understands (pending / approved / rejected).
        return reply.Status switch
        {
            "Pending" => Ok(new DevicePollResponseDTO("pending")),
            "Approved" or "Registered" => Ok(new DevicePollResponseDTO(
                "approved", reply.DeviceId, reply.CertificatePem, reply.CaCertificatePem)),
            "Rejected" => Ok(new DevicePollResponseDTO("rejected", Message: NullIfEmpty(reply.Message))),
            "Revoked" => Ok(new DevicePollResponseDTO("rejected", Message: "Device was revoked")),
            // Expired: device should start a new registration.
            "Expired" => NotFound(),
            _ => Problem($"Unknown status '{reply.Status}' from master", statusCode: StatusCodes.Status502BadGateway)
        };
    }

    private IActionResult MapMasterError(RpcException ex, string action)
    {
        switch (ex.StatusCode)
        {
            case GrpcCode.NotFound:
                return NotFound();
            case GrpcCode.InvalidArgument:
                return BadRequest(ex.Status.Detail);
            case GrpcCode.ResourceExhausted:
                return StatusCode(StatusCodes.Status429TooManyRequests, ex.Status.Detail);
            default:
                _log.LogWarning("Device {Action} at master failed: {Code} {Detail}", action, ex.StatusCode, ex.Status.Detail);
                if (ex.StatusCode is GrpcCode.Unavailable or GrpcCode.DeadlineExceeded) _master.Reset();
                return Problem("Master not reachable", statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrEmpty(s) ? null : s;
}
