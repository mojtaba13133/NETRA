using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetWatch.Collector;

namespace NetWatch;

/// <summary>User-editable settings, persisted as JSON next to the database.</summary>
public sealed class Settings
{
    /// <summary>Exclude the well-known private / internal ranges (RFC1918, loopback, link-local, CGNAT).</summary>
    public bool ExcludePrivateRanges { get; set; } = true;

    /// <summary>Record loopback traffic such as 127.0.0.1 and ::1. Off by default to reduce noise.</summary>
    public bool IncludeLoopback { get; set; } = false;

    /// <summary>Extra CIDR ranges to exclude, e.g. "203.0.113.0/24" or "2001:db8::/32".</summary>
    public List<string> ExcludedCidrs { get; set; } = new();

    /// <summary>Domains to hide. Suffix match: "example.com" also hides "cdn.example.com".</summary>
    public List<string> ExcludedDomains { get; set; } = new();

    /// <summary>Allow on-demand online lookups (VirusTotal).</summary>
    public bool EnableOnlineLookups { get; set; }

    public string UiLanguage {get;set;}="en";
    public bool HideIran {get;set;}=true;
    public bool SimpleMode {get;set;}=true;
    public bool SetupComplete {get;set;}
    [JsonIgnore] internal bool CachedKeyedFeeds {get;set;}
    public bool PurposeSeen {get;set;}
    public bool TourSeen {get;set;}
    public bool AnalystTools {get;set;}=true;
    public bool LiveMap {get;set;}=true;
    public List<string> SavedSearches {get;set;}=[];
    public bool RefreshTranco {get;set;}
    public int TrancoLimit {get;set;} = 100000;

    [JsonPropertyName("detectors")]
    public Detect.DetectorSettings Detectors { get; set; } = new();

    /// <summary>VirusTotal API key (v3). Kept in memory only; persisted with Windows DPAPI.</summary>
    [JsonIgnore]
    public string VirusTotalApiKey { get; set; } = "";

    /// <summary>Read only for migration from older settings files.</summary>
    [JsonPropertyName("VirusTotalApiKeyProtected")]
    public string VirusTotalApiKeyProtected { get; set; } = "";

    /// <summary>AbuseIPDB API key. Kept in memory only; persisted with Windows DPAPI.</summary>
    [JsonIgnore]
    public string AbuseIpDbApiKey { get; set; } = "";

    [JsonPropertyName("AbuseIpDbApiKeyProtected")]
    public string AbuseIpDbApiKeyProtected { get; set; } = "";

    /// <summary>Optional IP-DB API key for a second, free IP reputation source.</summary>
    [JsonIgnore]
    public string IpDbApiKey { get; set; } = "";

    [JsonPropertyName("IpDbApiKeyProtected")]
    public string IpDbApiKeyProtected { get; set; } = "";

    /// <summary>Domains registered within this many days are tagged as BABY.</summary>
    public int BabyDomainDays { get; set; } = 30;

    /// <summary>Run a daily VirusTotal check of the top destination IPs.</summary>
    public bool DailyCheckEnabled { get; set; }

    /// <summary>Automatically resolve country + owner for every destination IP via an HTTPS
    /// geo lookup (free, no key). Fills the Country/Owner columns and the Overview owner/country charts —
    /// including for domain traffic — without using VirusTotal quota.</summary>
    public bool AutoGeoLookup { get; set; }

    public Response.ResponseOptions Response {get;set;}=new();
    public Capture.PacketOptions Packets {get;set;}=new();
    public Enrich.FeedOptions Feeds {get;set;}=new();
    [JsonIgnore] public string FeedKey {get;set;}="";
    public string FeedKeyProtected {get;set;}="";
    internal Settings Copy() => (Settings)MemberwiseClone();
    [JsonIgnore] public string HecToken {get;set;}="";
    public string HecTokenProtected {get;set;}="";
    public string DailyCheckTime { get; set; } = "12:00";
}

/// <summary>Loads/saves <see cref="Settings"/> and exposes a compiled <see cref="ExclusionFilter"/>.</summary>
public sealed class SettingsStore
{
    private readonly string _path;
    private readonly CredentialVault _vault;
    private static readonly string[] LegacySecretFields = [
        nameof(Settings.VirusTotalApiKeyProtected), nameof(Settings.AbuseIpDbApiKeyProtected),
        nameof(Settings.IpDbApiKeyProtected), nameof(Settings.FeedKeyProtected), nameof(Settings.HecTokenProtected)
    ];
    internal bool CredentialError => _vault.Blocked || _migrationFailed;
    private bool _migrationFailed;
    private readonly object _lock = new();

    public Settings Current { get; private set; }

    /// <summary>Recompiled whenever settings change; safe to read from any thread.</summary>
    public volatile ExclusionFilter Filter;

    /// <summary>Raised after a successful save (on the caller's thread).</summary>
    public event Action? Changed;

    public SettingsStore(string? path = null)
    {
        _path = path ?? DefaultPath();
        _vault = new CredentialVault(_path);
        Current = Load(_path);
        Filter = ExclusionFilter.FromSettings(Current);
        if (_vault.Restore(Current))
        {
            try { Save(Current); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                // Leave the legacy settings intact if migration cannot be committed.
                _migrationFailed = true;
            }
        }
    }

    public static string DefaultPath()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetWatch");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "settings.json");
    }

    private static Settings Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var json = File.ReadAllText(path, Encoding.UTF8);
                var s = JsonSerializer.Deserialize<Settings>(json);
                if (s != null)
                {
                    if(s.Detectors is not {SeverityThresholds.Length:4,VtLevels.Length:3,VtWeights.Length:3,
                        PriorityWeights.Length:6,QuotaPercent.Length:3,Export:not null,Weights:not null,FrequentApps:not null,DisabledRules:not null})
                        s.Detectors=new();
                    if(s.Detectors.Behaviour==null || s.Detectors.Behaviour.Validate()!=null)s.Detectors.Behaviour=new();
                    if(s.Detectors.Storage==null || s.Detectors.Storage.Validate()!=null)s.Detectors.Storage=new();
                    if(s.Detectors.AgeDays is not {Length:3} || s.Detectors.AgeWeights is not {Length:3})
                    {s.Detectors.AgeDays=[7,30,90];s.Detectors.AgeWeights=[25,15,5];}
                    if(s.Packets==null || s.Packets.Validate()!=null)s.Packets=new();
                    if(!Loc.Codes.Contains(s.UiLanguage))s.UiLanguage="en";
                    s.Response ??= new();
                    s.Feeds ??= new();
                    s.Detectors.Calibration ??= new();
                    s.FeedKey=SettingsCrypto.Unprotect(s.FeedKeyProtected);
                    s.HecToken=SettingsCrypto.Unprotect(s.HecTokenProtected);
                    s.VirusTotalApiKey = SettingsCrypto.Unprotect(s.VirusTotalApiKeyProtected);
                    s.AbuseIpDbApiKey = SettingsCrypto.Unprotect(s.AbuseIpDbApiKeyProtected);
                    s.IpDbApiKey = SettingsCrypto.Unprotect(s.IpDbApiKeyProtected);

                    // Migrate the pre-DPAPI format once. It is intentionally read
                    // only for compatibility and is removed on the next save.
                    using var doc = JsonDocument.Parse(json);
                    if (s.VirusTotalApiKey.Length == 0 &&
                        doc.RootElement.TryGetProperty("VirusTotalApiKey", out var legacy) &&
                        legacy.ValueKind == JsonValueKind.String)
                    {
                        s.VirusTotalApiKey = legacy.GetString() ?? "";
                    }
                    return s;
                }
            }
        }
        catch { /* fall back to defaults on any parse error */ }
        return new Settings();
    }

    internal void ApplyInMemory(Settings settings)
    {
        Filter=ExclusionFilter.FromSettings(settings);
        Current=settings;
        Changed?.Invoke();
    }

    public void Save(Settings settings)
    {
        lock (_lock)
        {
            var filter = ExclusionFilter.FromSettings(settings);
            var temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                var document = JsonSerializer.SerializeToNode(settings)!.AsObject();
                foreach (string field in LegacySecretFields) document.Remove(field);
                File.WriteAllText(temp, document.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
                _vault.Save(settings);
                File.Move(temp, _path, true);
                _migrationFailed = false;
                Current = settings;
                Filter = filter;
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        Changed?.Invoke();
    }
}
