using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Newtonsoft.Json;
using paneo_worker_service.DTO;

namespace paneo_worker_service.Services;

public sealed class WorkerRegistrationService
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IWorkerRegistrationStore _store;
    private readonly ILogger<WorkerRegistrationService> _log;

    /// <summary>Hex chars of SHA-256(SPKI) the master shows in management (WorkerController).</summary>
    public const int FingerprintLength = 12;

    public WorkerRegistrationService(
        HttpClient httpClient,
        IConfiguration configuration,
        IWorkerRegistrationStore store,
        ILogger<WorkerRegistrationService> log)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _store = store;
        _log = log;
    }

    /// <summary>
    /// Sends a registration request only if the worker has neither a valid certificate nor an open
    /// request. With a certificate on disk a new request would never be polled and just stay pending
    /// in management, even if the registration file is missing or cannot be decrypted.
    /// </summary>
    public async Task EnsureRegisteredAsync(CancellationToken ct = default)
    {
        var fingerprint = FingerprintOf(await ReadCsrAsync(ct));
        var expired = false;

        if (CertificateNotAfter() is { } notAfter)
        {
            if (notAfter > DateTime.UtcNow)
            {
                _log.LogInformation("Worker-Fingerprint: {Fingerprint} - bereits freigegeben, Zertifikat gültig bis {NotAfter:u}",
                    fingerprint, notAfter);
                return;
            }

            // Too old to be renewed: a new approval is needed. Without the old file the poll starts again.
            _log.LogWarning("Worker-Zertifikat ist seit {NotAfter:u} abgelaufen, registriere neu", notAfter);
            File.Delete(CertificatePath);
            expired = true;
        }

        var registration = (expired ? null : await _store.LoadAsync(ct)) ?? await RegisterAsync(ct);
        _log.LogInformation("Worker-Fingerprint: {Fingerprint} (Request {RequestId}) - im Management vergleichen",
            fingerprint, registration.RequestId);
    }

    private string CertificatePath => Path.Combine(
        _configuration["Cert:OutputPath"]
        ?? throw new InvalidOperationException("Cert:OutputPath ist nicht konfiguriert!"), "worker.crt");

    /// <summary>Expiry of the certificate issued by the master, null if there is none (or it is unreadable).</summary>
    private DateTime? CertificateNotAfter()
    {
        if (!File.Exists(CertificatePath)) return null;
        try
        {
            using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(CertificatePath));
            return cert.NotAfter.ToUniversalTime();
        }
        catch (CryptographicException ex)
        {
            _log.LogError(ex, "{Path} ist kein gültiges Zertifikat, wird verworfen", CertificatePath);
            File.Delete(CertificatePath);
            return null;
        }
    }

    /// Same value the master computes from the CSR: first 12 hex chars of SHA-256 over the public key (SPKI).
    public static string FingerprintOf(string csrPem)
    {
        var csr = CertificateRequest.LoadSigningRequestPem(
            csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        return Convert.ToHexString(SHA256.HashData(csr.PublicKey.ExportSubjectPublicKeyInfo()))[..FingerprintLength];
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