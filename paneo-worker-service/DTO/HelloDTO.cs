using Newtonsoft.Json;

namespace paneo_worker_service.DTO
{
    public sealed class RequestDTO
    {
        [JsonProperty("csrPem")]
        public string Csr { get; set; } = "";

        [JsonProperty("workerName")]
        public string WorkerName { get; set; } = "";
    }

    public class ResponseDTO
    {
        public string? RequestId { get; set; }
        public string? PollSecret { get; set; } = string.Empty;
    }
}
