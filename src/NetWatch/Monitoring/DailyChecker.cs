using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Models;

namespace NetWatch.Monitoring;

public enum NotifyLevel { Success, Warning, Error }

/// <summary>
/// Continuously checks destinations (IP or domain) against VirusTotal, paced to
/// stay under the free limits (4/min, 500/day): about one check every 3 minutes,
/// capped at 480/day. Quota slots prioritise open findings, new peers and rechecks.
/// </summary>
public sealed class DailyChecker : IDisposable
{
    public const string AlertActiveKey = "alert_active";
    public const string AlertMsgKey = "alert_msg";
    public const string AlertTimeKey = "alert_time";
    public const string AlertDestKey = "alert_dest";
    public const string AlertLinkKey = "alert_link";
    public const string AlertAppsKey = "alert_apps";
    private const string BudgetDayKey = "vt_budget_day";
    private const string BudgetCountKey = "vt_budget_count";

    private const int DailyCap = 480;                                  // < 500/day
    private static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(180); // ~480/day, well under 4/min

    private readonly Database _db;
    private readonly SettingsStore _settings;
    private readonly VirusTotalService _vt;
    private readonly Action<NotifyLevel, string, string> _notify;
    private readonly Action<string, VtResult> _onMalicious;

    private System.Threading.Timer? _timer;
    private volatile bool _running;
    private DateTime _lastRequest = DateTime.MinValue;

    public DailyChecker(Database db, SettingsStore settings, VirusTotalService vt,
                        Action<NotifyLevel, string, string> notify, Action<string, VtResult> onMalicious)
    {
        _db = db; _settings = settings; _vt = vt; _notify = notify; _onMalicious = onMalicious;
    }

    public void Start()
        => _timer = new System.Threading.Timer(_ => Tick(), null,
            TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(30));

    public void Stop() { _timer?.Dispose(); _timer = null; }
    public void Dispose() => Stop();

    /// <summary>Manual "check one now" (bypasses the interval, still honors the daily cap).</summary>
    public void RunNow() => _ = CheckOneAsync(manual: true);

    private void Tick()
    {
        var s = _settings.Current;
        if (!s.DailyCheckEnabled || _running) return;
        if (DateTime.Now - _lastRequest < MinInterval) return;
        _ = CheckOneAsync(manual: false);
    }

    private async Task CheckOneAsync(bool manual)
    {
        if (_running) return;
        _running = true;
        try
        {
            var s = _settings.Current;
            if (!s.EnableOnlineLookups || string.IsNullOrWhiteSpace(s.VirusTotalApiKey))
            {
                if (manual) _notify(NotifyLevel.Warning, "NETRA", "Set your VirusTotal API key in Settings first.");
                return;
            }
            if (TodayCount() >= DailyCap)
            {
                if (manual) _notify(NotifyLevel.Warning, "NETRA", "Daily VirusTotal limit reached — try again tomorrow.");
                return;
            }

            var candidates = _db.GetCheckCandidates(20, s.ExcludedDomains,s.Detectors,TodayCount());
            WhitelistEntry? target = null;
            foreach (var c in candidates)
            {
                bool isIp = IPAddress.TryParse(c.Dest, out var addr);
                if (isIp && (!NetUtil.IsRecordableRemote(addr) || NetUtil.IsPrivate(addr!)))
                {
                    _db.RecordChecked(c.Dest); // un-checkable — skip it for 24h so it doesn't block the queue
                    continue;
                }
                c.IsIp = isIp;
                target = c;
                break;
            }

            if (target == null)
            {
                if (manual) _notify(NotifyLevel.Success, "NETRA", "Nothing new to check right now.");
                return;
            }

            _lastRequest = DateTime.Now;
            VtResult res;
            try { res = await _vt.CheckAsync(target.Dest).ConfigureAwait(false); }
            catch (Exception ex)
            {
                if (manual) _notify(NotifyLevel.Warning, "NETRA", "Check failed: " + ex.Message);
                return;
            }

            bool analyzed = res.Total > 0;
            bool problem = res.Malicious >= s.Detectors.VtLevels[2];
            bool notFound = res.Note != null && (res.Note.Contains("Not found") || res.Note.Contains("No engine results"));

            if (analyzed || problem || notFound)
            {
                IncBudget();
                _db.RecordChecked(target.Dest);
            }

            if (problem)
            {
                // Central handler records the malicious history, honors any "not malicious"
                // verdict the user set, and raises the persistent alert + notification.
                _onMalicious(target.Dest, res);
            }
            else if (res.Malicious > 0 || res.Suspicious > 0)
            {
                if (manual) _notify(NotifyLevel.Warning, "NETRA — Review", $"{target.Dest} has a signal in Connections.");
            }
            else if (analyzed && res.Harmless > 0)
            {
                target.Country = res.Country;
                target.Owner = res.IsIp ? res.Owner : "";   // domain "owner" (registrar) is misleading — leave blank
                target.Added = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
                target.LastChecked = target.Added;
                _db.AddToWhitelist(target);
                if (manual) _notify(NotifyLevel.Success, "NETRA", $"{target.Dest} has no detections. Recheck in {s.Detectors.AllowlistDays} days.");
            }
            else if (manual)
            {
                _notify(NotifyLevel.Warning, "NETRA", $"{target.Dest}: {(string.IsNullOrEmpty(res.Note) ? "no VirusTotal data" : res.Note)}");
            }
        }
        finally { _running = false; }
    }

    private int TodayCount()
    {
        var today = DateTime.Now.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        if (_db.GetMeta(BudgetDayKey) != today) return 0;
        return int.TryParse(_db.GetMeta(BudgetCountKey), out var n) ? n : 0;
    }

    private void IncBudget()
    {
        var today = DateTime.Now.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        int n = _db.GetMeta(BudgetDayKey) == today && int.TryParse(_db.GetMeta(BudgetCountKey), out var c) ? c : 0;
        _db.SetMeta(BudgetDayKey, today);
        _db.SetMeta(BudgetCountKey, (n + 1).ToString());
    }
}
