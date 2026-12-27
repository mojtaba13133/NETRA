using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Monitoring;

// Runs off the UI and ETW threads. The nightly cutoff is local wall time,
// while all archived hour keys are UTC. A missed run catches up on startup.
internal sealed class HistoryMaintenance(Database db, Func<StorageSettings> settings) : IDisposable
{
    private readonly CancellationTokenSource stop = new();
    private Task? worker;

    internal void Start() => worker = Task.Run(async () =>
    {
        using var interval = new PeriodicTimer(TimeSpan.FromMinutes(10));
        try
        {
            do
            {
                try { Run(DateTimeOffset.Now, stop.Token); }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    try { db.Health("warning", "History maintenance · " + e.Message); } catch (Exception) { }
                }
            } while (await interval.WaitForNextTickAsync(stop.Token));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    });

    internal void Run(DateTimeOffset clock, CancellationToken token = default)
    {
        var o = settings();
        if (!o.AutoRetention) return;
        var now = clock.ToUnixTimeMilliseconds();
        long Last(string key) => long.TryParse(db.GetMeta(key), out var value) ? value : 0;
        var cutoff = clock.Date.AddHours(o.MaintenanceHour);
        if (clock.DateTime < cutoff) cutoff = cutoff.AddDays(-1);
        if (Last("series_maintenance") < new DateTimeOffset(cutoff, clock.Offset).ToUnixTimeMilliseconds())
            db.Retain(o, now, token);
        token.ThrowIfCancellationRequested();
        if (o.WeeklyVacuum && clock.Hour == o.MaintenanceHour && now - Last("series_vacuum") >= 7 * Database.Day)
            db.VacuumHistory(now);
    }

    public void Dispose()
    {
        stop.Cancel();
        try { worker?.Wait(2000); } catch (AggregateException) { }
    }
}
