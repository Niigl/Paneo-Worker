using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using paneo_worker_service.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddOpenApi();

var keysFolder = builder.Configuration["DataProtection:KeysFolder"]
                 ?? throw new InvalidOperationException("DataProtection:KeysFolder fehlt");
Directory.CreateDirectory(keysFolder);

var dp = builder.Services.AddDataProtection()
    .SetApplicationName("paneo-worker")
    .PersistKeysToFileSystem(new DirectoryInfo(keysFolder));

if (builder.Environment.IsDevelopment() && OperatingSystem.IsWindows())
{
    dp.ProtectKeysWithDpapi();
}
else
{
    var pfxPath = builder.Configuration["DataProtection:CertPath"]
                  ?? throw new InvalidOperationException("DataProtection:CertPath fehlt");
    var pfxPwPath = builder.Configuration["DataProtection:CertPasswordPath"]
                    ?? throw new InvalidOperationException("DataProtection:CertPasswordPath fehlt");

    var pfxPassword = File.ReadAllText(pfxPwPath).Trim();
    var dpCert = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, pfxPassword);

    dp.ProtectKeysWithCertificate(dpCert)
      .UnprotectKeysWithAnyCertificate(dpCert);
}

builder.Services.AddSingleton<IWorkerRegistrationStore, DataProtectionRegistrationStore>();
builder.Services.AddHttpClient<WorkerRegistrationService>();

builder.Services.AddHttpClient<PollService>(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddHostedService<PollServiceBackground>();

// gRPC mTLS to the master: starts once ca.crt + worker.crt exist (after approval), then heartbeats.
builder.Services.AddSingleton<MasterGrpcChannel>();
builder.Services.AddHostedService<GrpcHelloBackground>();
builder.Services.AddHostedService<WorkerCertificateRenewalBackground>();

// --- Device gRPC (mTLS) ---------------------------------------------------------------
// Own HTTPS port that requires a device client certificate (CN=device-{id}) of the Paneo CA.
// The server certificate is issued by the master once this worker is registered.
builder.Services.AddGrpc();
builder.Services.AddSingleton<DeviceTlsCertificates>();
// Files the devices play, kept locally (Content:CachePath).
builder.Services.AddSingleton<ContentCache>();
// Terminal, updates and services of the devices, opened from the management.
builder.Services.AddSingleton<DeviceSessions>();
builder.Services.AddHostedService<ManagementSessionBackground>();
builder.Services.AddHostedService<DeviceServerCertificateBackground>();

var deviceGrpcPort = builder.Configuration.GetValue<int?>("Device:GrpcPort")
                     ?? throw new InvalidOperationException("Device:GrpcPort fehlt");

// As soon as one endpoint is configured in code, Kestrel ignores ASPNETCORE_URLS / launchSettings.
// So re-create those REST endpoints here and add the device gRPC port next to them.
var restUrls = (builder.Configuration["urls"] ?? string.Empty)
    .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
restUrls.AddRange((builder.Configuration["http_ports"] ?? string.Empty)
    .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(p => $"http://*:{p}"));
restUrls.AddRange((builder.Configuration["https_ports"] ?? string.Empty)
    .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(p => $"https://*:{p}"));
if (restUrls.Count == 0) restUrls.Add("http://localhost:5000");

builder.WebHost.ConfigureKestrel(kestrel =>
{
    foreach (var url in restUrls.Distinct(StringComparer.OrdinalIgnoreCase))
    {
        var address = BindingAddress.Parse(url);
        var https = string.Equals(address.Scheme, "https", StringComparison.OrdinalIgnoreCase);
        Action<ListenOptions> configure = lo => { if (https) lo.UseHttps(); };

        if (address.Host is "*" or "+" or "0.0.0.0" or "[::]")
            kestrel.ListenAnyIP(address.Port, configure);
        else if (string.Equals(address.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            kestrel.ListenLocalhost(address.Port, configure);
        else
            kestrel.Listen(IPAddress.Parse(address.Host.Trim('[', ']')), address.Port, configure);
    }

    kestrel.ListenAnyIP(deviceGrpcPort, lo =>
    {
        lo.Protocols = HttpProtocols.Http2;
        lo.UseHttps(tls =>
        {
            // Null until the master issued the certificate -> handshake fails, device retries.
            tls.ServerCertificateSelector = (_, _) =>
                kestrel.ApplicationServices.GetRequiredService<DeviceTlsCertificates>().ServerCertificate;
            tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            tls.CheckCertificateRevocation = false;
            tls.ClientCertificateValidation = (cert, _, _) =>
                kestrel.ApplicationServices.GetRequiredService<DeviceTlsCertificates>().ValidateClientCertificate(cert);
        });
    });
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var registration = scope.ServiceProvider.GetRequiredService<WorkerRegistrationService>();

    var certFolder = app.Configuration["Cert:CertPath"];
    if (string.IsNullOrEmpty(certFolder) || !Directory.Exists(certFolder))
        throw new Exception("Bitte starte die Anwendung nochmals neu, oder pruefe den Cert Seeder");

    await registration.ReadCsrAsync();
    await registration.EnsureRegisteredAsync();
}

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();

// Only reachable on the device mTLS port.
app.MapGrpcService<DeviceGrpcService>().RequireHost($"*:{deviceGrpcPort}");

app.Run();