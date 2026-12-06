using System.ComponentModel.DataAnnotations;

namespace paneo_worker_service.DTO;

// JSON contract with the device agent (System.Text.Json, camelCase).

public sealed class DeviceRegisterRequestDTO
{
    [Required, StringLength(100, MinimumLength = 1)]
    public string DeviceName { get; set; } = "";

    [StringLength(255)] public string? Hostname { get; set; }
    [StringLength(100)] public string? OsName { get; set; }
    [StringLength(100)] public string? OsVersion { get; set; }
    [StringLength(200)] public string? KernelVersion { get; set; }
    [StringLength(50)] public string? AgentVersion { get; set; }
    [StringLength(64)] public string? Fingerprint { get; set; }

    [Required, StringLength(4096)]
    public string Csr { get; set; } = "";
}

public sealed record DeviceRegisterResponseDTO(string RequestId, string PollSecret);

public sealed record DevicePollResponseDTO(
    string Status,
    string? DeviceId = null,
    string? Certificate = null,
    string? CaCertificate = null,
    string? Message = null);
