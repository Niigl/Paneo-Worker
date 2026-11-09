namespace paneo_worker_service.Services;

public sealed class PollServiceBackground : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<PollServiceBackground> _log;

    public PollServiceBackground(IServiceScopeFactory scopeFactory,
        ILogger<PollServiceBackground> log)
    {
        _scopeFactory = scopeFactory;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));

        do
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var svc = scope.ServiceProvider.GetRequiredService<PollService>();

                if (await svc.PollOnceAsync(ct))
                {
                    _log.LogInformation("Polling abgeschlossen");
                    return;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Nicht werfen, sonst stirbt der Dienst. Nächster Tick versucht es erneut.
                _log.LogWarning(ex, "Poll fehlgeschlagen, nächster Versuch in 5s");
            }
        }
        while (await timer.WaitForNextTickAsync(ct));
    }
}