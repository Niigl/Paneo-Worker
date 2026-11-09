using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Newtonsoft.Json;

namespace paneo_worker_service.Services;

public sealed record WorkerRegistration(string RequestId, string PollSecret, DateTimeOffset CreatedAt);

public interface IWorkerRegistrationStore
{
    Task SaveAsync(WorkerRegistration registration, CancellationToken ct = default);
    Task<WorkerRegistration?> LoadAsync(CancellationToken ct = default);
}

public sealed class DataProtectionRegistrationStore : IWorkerRegistrationStore
{
    private readonly IDataProtector _protector;
    private readonly ILogger<DataProtectionRegistrationStore> _log;
    private readonly string _path;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public DataProtectionRegistrationStore(
        IDataProtectionProvider provider,
        IConfiguration config,
        ILogger<DataProtectionRegistrationStore> log)
    {
        _protector = provider.CreateProtector("Paneo.Worker.Registration.v1");
        _log = log;

        var folder = config["Worker:StorageFolder"]
                     ?? throw new InvalidOperationException("Worker:StorageFolder fehlt");
        Directory.CreateDirectory(folder);
        _path = Path.Combine(folder, "registration.bin");
    }

    public async Task SaveAsync(WorkerRegistration registration, CancellationToken ct = default)
    {
        var protectedText = _protector.Protect(JsonConvert.SerializeObject(registration));

        await _lock.WaitAsync(ct);
        try
        {
            var tmp = _path + ".tmp";
            await File.WriteAllTextAsync(tmp, protectedText, ct);
            File.Move(tmp, _path, overwrite: true);
        }
        finally { _lock.Release(); }
    }

    public async Task<WorkerRegistration?> LoadAsync(CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (!File.Exists(_path)) return null;

            var protectedText = await File.ReadAllTextAsync(_path, ct);
            try
            {
                var json = _protector.Unprotect(protectedText);
                return JsonConvert.DeserializeObject<WorkerRegistration>(json);
            }
            catch (CryptographicException ex)
            {
                _log.LogError(ex, "Registrierung nicht entschlüsselbar (Key-Ring/Zertifikat geändert?)");
                return null;
            }
        }
        finally { _lock.Release(); }
    }
}