using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Grpc.Core;
using paneo_worker_service.Grpc;

namespace paneo_worker_service.Services;

/// <summary>A file in the worker cache, ready to be streamed to a device.</summary>
public sealed record CachedFile(string Path, string Version, long Size);

/// <summary>
/// Local copy of the files devices have downloaded, so a file is transferred from the master only
/// once per version. Every request still goes to the master first, which checks that the device may
/// have the file and tells whether the cached version is current.
/// </summary>
public sealed class ContentCache
{
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan UnusedLifetime = TimeSpan.FromDays(30);

    private readonly MasterGrpcChannel _master;
    private readonly ILogger<ContentCache> _log;
    private readonly string _folder;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new();
    private DateTime _lastCleanup;

    public ContentCache(MasterGrpcChannel master, IConfiguration configuration, IHostEnvironment environment,
        ILogger<ContentCache> log)
    {
        _master = master;
        _log = log;
        // Default: next to the other worker data, which is writable also in the container.
        var configured = configuration["Content:CachePath"];
        if (string.IsNullOrWhiteSpace(configured))
            configured = System.IO.Path.Combine(configuration["Worker:StorageFolder"]
                ?? throw new InvalidOperationException("Worker:StorageFolder fehlt"), "content-cache");
        _folder = System.IO.Path.GetFullPath(configured, environment.ContentRootPath);
    }

    /// <summary>Returns the current version of the file, downloading it from the master if needed.</summary>
    /// <exception cref="RpcException">The master refused or could not be reached.</exception>
    public async Task<CachedFile> GetAsync(int deviceId, string thumbprint, string key, CancellationToken ct)
    {
        var name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        var gate = _locks.GetOrAdd(name, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            Directory.CreateDirectory(_folder);
            RemoveUnused();

            var cached = Find(name);
            using var call = _master.CreateDeviceClient().DownloadDeviceFile(
                new DownloadDeviceFileRequest
                {
                    DeviceId = deviceId,
                    CertThumbprint = thumbprint,
                    FileKey = key,
                    CachedVersion = cached?.Version ?? ""
                },
                deadline: DateTime.UtcNow.Add(DownloadTimeout), cancellationToken: ct);

            if (!await call.ResponseStream.MoveNext(ct))
                throw new RpcException(new Status(StatusCode.Internal, "Master sent no data"));
            var first = call.ResponseStream.Current;

            if (first.NotModified && cached is not null)
            {
                File.SetLastWriteTimeUtc(cached.Path, DateTime.UtcNow);
                return cached;
            }

            var target = System.IO.Path.Combine(_folder, $"{name}.{Convert.ToHexString(Encoding.UTF8.GetBytes(first.Version))}");
            var temp = target + ".part";
            try
            {
                await using (var file = File.Create(temp))
                {
                    while (await call.ResponseStream.MoveNext(ct))
                        await file.WriteAsync(call.ResponseStream.Current.Data.Memory, ct);

                    if (file.Length != first.TotalSize)
                        throw new RpcException(new Status(StatusCode.Unavailable, "Download from the master was incomplete"));
                }
                File.Move(temp, target, overwrite: true);
            }
            finally
            {
                File.Delete(temp);
            }

            if (cached is not null && cached.Path != target) TryDelete(cached.Path);
            _log.LogInformation("Datei {Key} vom Master geladen ({Size} Bytes)", key, first.TotalSize);
            return new CachedFile(target, first.Version, first.TotalSize);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>Cache entries are named {hash of key}.{hex of version}.</summary>
    private CachedFile? Find(string name)
    {
        var path = Directory.EnumerateFiles(_folder, name + ".*").FirstOrDefault(p => !p.EndsWith(".part", StringComparison.Ordinal));
        if (path is null) return null;
        var version = Encoding.UTF8.GetString(Convert.FromHexString(System.IO.Path.GetExtension(path)[1..]));
        return new CachedFile(path, version, new FileInfo(path).Length);
    }

    private void RemoveUnused()
    {
        if (DateTime.UtcNow - _lastCleanup < TimeSpan.FromHours(12)) return;
        _lastCleanup = DateTime.UtcNow;
        foreach (var path in Directory.EnumerateFiles(_folder))
            if (DateTime.UtcNow - File.GetLastWriteTimeUtc(path) > UnusedLifetime)
                TryDelete(path);
    }

    private void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException ex)
        {
            _log.LogDebug(ex, "Cache-Datei {Path} ist noch in Benutzung", path);
        }
    }
}
