using Newtonsoft.Json;

namespace paneo_worker_service.DTO;

public sealed class PollResponseDTO
{
    [JsonProperty("status")] public string Status { get; set; } = "";
    [JsonProperty("caCert")] public string? CaCert { get; set; }
    [JsonProperty("certificate")] public string? Certificate { get; set; }
}