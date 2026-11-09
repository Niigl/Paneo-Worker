using Newtonsoft.Json;
using paneo_worker_service.DTO;

namespace paneo_worker_service.Services;

public sealed class PollService
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IWorkerRegistrationStore _store;
    private readonly ILogger<PollService> _log;

    public PollService(
        HttpClient httpClient,
        IConfiguration configuration,
        IWorkerRegistrationStore store,
        ILogger<PollService> log)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _store = store;
        _log = log;
    }

    private string OutputFolder =>
        _configuration["Cert:OutputPath"]
        ?? throw new InvalidOperationException("Cert:OutputPath ist nicht konfiguriert!");

    private string CaPath => Path.Combine(OutputFolder, "ca.crt");
    private string CertPath => Path.Combine(OutputFolder, "worker.crt");

    /// Gibt true zurück, wenn das Polling abgeschlossen ist (nicht mehr nötig).
    public async Task<bool> PollOnceAsync(CancellationToken ct = default)
    {
        // Schon fertig? Dann nicht erneut pollen.
        if (File.Exists(CaPath) && File.Exists(CertPath))
            return true;

        var reg = await _store.LoadAsync(ct);
        if (reg is null)
        {
            _log.LogDebug("Noch nicht registriert, überspringe Poll");
            return false;
        }

        var url = $"https://{_configuration["Worker:WorkerMaster"]}/api/v1/Worker/Request/{Uri.EscapeDataString(reg.RequestId)}";

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add("X-Poll-Secret", reg.PollSecret);

        using var response = await _httpClient.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();

        var body = await response.Content.ReadAsStringAsync(ct);
        var result = JsonConvert.DeserializeObject<PollResponseDTO>(body)
                     ?? throw new InvalidOperationException("Leere Poll-Antwort");

        _log.LogInformation("Poll-Status: {Status}", result.Status);

        switch (result.Status)
        {
            case "Approved":
                if (string.IsNullOrWhiteSpace(result.CaCert) || string.IsNullOrWhiteSpace(result.Certificate))
                    throw new InvalidOperationException("Approved, aber CA-Cert oder Zertifikat fehlt");

                Directory.CreateDirectory(OutputFolder);
                await WriteAtomicAsync(CaPath, result.CaCert, ct);
                await WriteAtomicAsync(CertPath, result.Certificate, ct);
                _log.LogInformation("Zertifikate gespeichert in {Folder}", OutputFolder);
                return true;

            case "Rejected":
                _log.LogError("Anfrage wurde abgelehnt, Polling wird beendet");
                return true;

            default:
                return false;
        }
    }

    private static async Task WriteAtomicAsync(string path, string content, CancellationToken ct)
    {
        var tmp = path + ".tmp";
        await File.WriteAllTextAsync(tmp, content, ct);
        File.Move(tmp, path, overwrite: true);
    }
}