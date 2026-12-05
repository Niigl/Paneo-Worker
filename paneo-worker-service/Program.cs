using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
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

app.Run();