using System.Text;
using Newtonsoft.Json;
using paneo_worker_service.DTO;

namespace paneo_worker_service.Services;

public sealed class WorkerRegistrationService
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IWorkerRegistrationStore _store;

    public WorkerRegistrationService(
        HttpClient httpClient,
        IConfiguration configuration,
        IWorkerRegistrationStore store)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _store = store;
    }

    public async Task<WorkerRegistration> EnsureRegisteredAsync(CancellationToken ct = default)
    {
        var existing = await _store.LoadAsync(ct);
        return existing ?? await RegisterAsync(ct);
    }

    public async Task<WorkerRegistration> RegisterAsync(CancellationToken ct = default)
    {
        var csr = await ReadCsrAsync(ct);

        var data = new RequestDTO
        {
            Csr = csr,
            WorkerName = _configuration["Worker:WorkerName"]!
        };

        var json = JsonConvert.SerializeObject(data);
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var response = await _httpClient.PostAsync(
            $"https://{_configuration["Worker:WorkerMaster"]}/api/v1/Worker/Hello", content, ct);

        response.EnsureSuccessStatusCode();

        var body = await response.Content.ReadAsStringAsync(ct);
        var result = JsonConvert.DeserializeObject<ResponseDTO>(body)
                     ?? throw new InvalidOperationException("Leere Antwort");

        var registration = new WorkerRegistration(result.RequestId, result.PollSecret, DateTimeOffset.UtcNow);
        await _store.SaveAsync(registration, ct);
        return registration;
    }

    public async Task<string> ReadCsrAsync(CancellationToken ct = default)
    {
        var folder = _configuration["Cert:CertPath"]
                     ?? throw new InvalidOperationException("Cert:CertPath ist nicht konfiguriert!");
        var fileName = _configuration["Cert:CSRFile"]
                       ?? throw new InvalidOperationException("Cert:CSRFile ist nicht konfiguriert!");

        var filePath = Path.Combine(folder, fileName);
        if (!File.Exists(filePath))
            throw new FileNotFoundException("CSR-Datei nicht gefunden.", filePath);

        var csr = await File.ReadAllTextAsync(filePath, ct);
        if (string.IsNullOrWhiteSpace(csr))
            throw new InvalidOperationException($"CSR-Datei ist leer: {filePath}");

        return csr;
    }
}