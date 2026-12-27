using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using NetWatch.Enrich;

namespace NetWatch.Detect;

public sealed record ProcessContext(string Path, int Pid = 0, long CreatedMs = 0, string? Sha256 = null,
    string? Signer = null, string Signature = "Unknown", string? Thumbprint = null, int ParentPid = 0,
    string? Parent = null, long ParentCreatedMs = 0, string? CommandLine = null, string? User = null,
    long FileCreatedMs = 0, long FileModifiedMs = 0, int? Zone = null, long Size = 0,
    string? SignatureSource = null, bool ParentUnverified = false, string? OriginalFilename = null,
    string? InternalName = null, string? ProductName = null)
{
    public string Name => System.IO.Path.GetFileName(Path);
    public string ImageKey => Path.ToLowerInvariant() + "#" + (Thumbprint ?? Sha256 ?? "");
}

[JsonConverter(typeof(JsonStringEnumConverter<FlowKind>))]
public enum FlowKind { Transfer, Connect, Accept, Disconnect, Reconnect, Fail }

public record FlowEvent(long TimeMs, ProcessContext Process, string RemoteIp, int Port,
    string Protocol = "TCP", string? Domain = null, long Sent = 0, long Received = 0,
    string LocalIp = "", int LocalPort = 0, bool Internal = false, string? Country = null, string? Owner = null)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public BaselineFacts Facts { get; init; } = new();
    public FlowKind Kind { get; init; }
    public long FlowId { get; init; }
    public long LastMs { get; init; } = TimeMs;
    [JsonIgnore] internal bool Existing {get;init;}
    public int SmallTurns {get;init;}
    public bool Inbound {get;init;}
    public bool ShortFailed { get; init; }
    public bool Closed { get; init; }
    [JsonIgnore] internal bool ClosureOnly { get; init; }
    public string? ProtoHint => Protocol == "UDP" && Port == 443 ? "quic" : null;
    public string Destination => PublicSuffixList.Current.Registered(Domain) ?? RemoteIp;
}

public record BaselineFacts(bool NewPair = false, bool FirstImage = false, bool NewHost = false, bool NewCountry = false,
    bool Changed = false, bool LostSignature = false, int Days = 0);

public record DnsEvent(long TimeMs, ProcessContext? Process, string QName, int QType, string? Rcode,
    string[] Answers, int? TtlSeconds = null)
{
    public string? RegisteredDomain { get; init; }
    public int EventId { get; init; } // 0 for an already-decoded offline query.
    public long? QueryStatus { get; init; }
    public string? QueryOptions { get; init; }
    public string? Fields { get; init; }
    public Guid ActivityId { get; init; }
}
public record Signal(string Detector, int Weight, string Title, string[] Reasons, JsonObject Evidence,
    long TimeMs, ProcessContext Process, string? Destination = null, string? Ip = null, int? Port = null,
    string? Country = null, string? Owner = null, bool Baseline = false, bool Ioc = false)
{
    public string? ObservedDomain { get; init; }
    public string Family { get; init; } = Detector switch
    {
        "first_seen" or "unsigned_first" or "rare" or "domain_age" => "rarity",
        "DROP" or "ioc" or "abused_service" => "reputation",
        _ when Detector.StartsWith("vt_") => "reputation",
        _ when Detector.StartsWith("dns_") => "dns",
        _ when Detector.StartsWith("tls_") => "tls",
        _ when Detector.StartsWith("R-") || Detector=="binary_changed" => "process_context",
        _ => "behaviour"
    };
    public string Subject => $"proc:{Process.ImageKey}" + (Destination == null ? "" : $"|dest:{Destination}");
    public static Signal From(FlowEvent f, string id, int weight, string reason, JsonObject evidence,
        bool baseline = false, bool ioc = false) => new(id, weight, reason, [reason], evidence, f.TimeMs,
            f.Process, f.Destination, f.RemoteIp, f.Port, f.Country, f.Owner, baseline, ioc)
        { ObservedDomain = string.IsNullOrWhiteSpace(f.Domain) || f.Domain == f.RemoteIp ? null : f.Domain.TrimEnd('.').ToLowerInvariant() };
}

public record RawEvent(FlowEvent? Flow = null, DnsEvent? Dns = null, Signal? Signal = null,
    ProcessContext? Start = null, int? StopPid = null, long? StopMs = null);

public interface ISourcedDetector
{
    string[] AttackIds { get; }
    string[] References { get; }
}
public interface IStreamingDetector : ISourcedDetector
{
    string Id { get; }
    IEnumerable<Signal> Evaluate(FlowEvent flow);
    IEnumerable<Signal> Evaluate(DnsEvent dns) => [];
}
public interface IDataWindow
{
    IEnumerable<FlowEvent> Flows(long from, long to);
    IEnumerable<DnsEvent> Dns(long from, long to);
}
public interface IBatchDetector : ISourcedDetector
{
    string Id { get; }
    TimeSpan Interval { get; }
    Task<IEnumerable<Signal>> RunAsync(long now, IDataWindow data);
}

public sealed class DetectorSettings
{
    public BehaviourOptions Behaviour {get;set;}=new();
    public StorageSettings Storage { get; set; } = new();
    public Export.ExportSettings Export { get; set; } = new();
    public bool Enabled { get; set; } = true;
    public bool Notifications { get; set; } = true;
    public bool ProcessContext { get; set; } = true;
    public bool CaptureCommandLine { get; set; } = true;
    public bool CheckCachedRevocation { get; set; } = true;
    public bool ProcessRules { get; set; } = true;
    public bool Baseline { get; set; } = true;
    public bool InternalTraffic { get; set; } = true;
    public bool HealthMonitoring { get; set; } = true;
    public bool TimedBlocks { get; set; } = true;
    public bool PriorityChecks { get; set; } = true;
    public bool HashLookup { get; set; }
    public bool LocalDrop { get; set; } = true;
    public bool LearningMode { get; set; } = true;
    public bool PreliminaryBanner { get; set; } = true;
    public bool TrustCatalog { get; set; } = true;
    public bool ApplyDecisions { get; set; } = true;
    public bool ReviewWizard { get; set; } = true;
    public bool DailyDigest { get; set; } = true;
    public bool DoNotDisturb { get; set; }
    public int QuietStart { get; set; } = 22;
    public int QuietEnd { get; set; } = 7;
    public int DigestHour { get; set; } = 18;
    public int DigestMinute { get; set; }
    public int ToastBudget { get; set; } = 5;
    public int ReviewBudget { get; set; } = 20;
    public int RampHours { get; set; } = 48;
    public int DnsProofMinutes { get; set; } = 10;
    public int PeriodMinimum { get; set; } = 10;
    public int PeriodReviewScore { get; set; } = 70;
    public int Sensitivity { get; set; } = 100;
    public int TrustBehaviourPercent { get; set; } = 30;
    public int AbusedServiceWeight { get; set; } = 10;
    public int FeedbackMinimum { get; set; } = 10;
    public int FeedbackPercent { get; set; } = 70;
    public int AppLogKiB { get; set; } = 512;
    public int LogLevel { get; set; } = 1;
    public int LearningDays { get; set; } = 7;
    public int CooldownMinutes { get; set; } = 15;
    public int WindowHours { get; set; } = 24;
    public int CloseDays { get; set; } = 7;
    public int QueueCapacity { get; set; } = 8192;
    public int BatchSeconds { get; set; } = 60;
    public int ToastThreshold { get; set; } = 70;
    public int[] SeverityThresholds { get; set; } = [30, 50, 70, 85];
    public int NewFileHours { get; set; } = 24;
    public int RareDays { get; set; } = 1;
    public int NameDistance { get; set; } = 1;
    public int AllowlistDays { get; set; } = 14;
    public int[] PriorityWeights { get; set; } = [100, 40, 30, 20, 15, 2];
    public int[] QuotaPercent { get; set; } = [50, 30, 20];
    public int[] VtLevels { get; set; } = [1, 3, 6];
    public int[] VtWeights { get; set; } = [20, 40, 70];
    public int HashPositiveMin { get; set; } = 3;
    public int HashNewDays { get; set; } = 7;
    public int HeartbeatSeconds { get; set; } = 30;
    public int SilenceSeconds { get; set; } = 120;
    public double LossPercent { get; set; } = 1;
    public int JanitorSeconds { get; set; } = 30;
    public Dictionary<string,int> Calibration { get; set; } = new();
    public int[] AgeDays {get;set;} = [7,30,90];
    public int[] AgeWeights {get;set;} = [25,15,5];
    public int AgePopularityLimit {get;set;} = 100000;
    public int UrlPopularityLimit {get;set;} = 10000;
    public int TorWeight {get;set;} = 30;
    public int TorNonBrowserBonus {get;set;} = 30;
    public int WeakHostWeight {get;set;} = 30;
    public int UrlContextWeight {get;set;} = 20;
    public int SuggestionDays {get;set;} = 7;
    public string[] DisabledRules { get; set; } = [];
    public string[] FrequentApps { get; set; } = ["chrome", "firefox", "msedge", "brave", "opera", "update", "googleupdate", "microsoftedgeupdate"];
    public Dictionary<string, int> Weights { get; set; } = new()
    {
        ["first_seen"] = 10,
        ["unsigned"] = 15,
        ["writable"] = 15,
        ["bare_ip"] = 10,
        ["first_host"] = 10,
        ["country"] = 5,
        ["hosting"] = 5,
        ["new_image"] = 10,
        ["changed"] = 25,
        ["lost_signature"] = 45,
        ["unsigned_first"] = 30,
        ["rare_bonus"] = 25,
        ["invalid"] = 35,
        ["vendor"] = 15,
        ["vt_unknown"] = 15,
        ["hash_positive"] = 50,
        ["hash_unknown"] = 15,
        ["session_stopped"] = 100,
        ["lost"] = 55,
        ["silence"] = 75
    };
    public int Weight(string key) => Weights.TryGetValue(key, out var w) ? w : new DetectorSettings().Weights[key];
    public DetectorSettings Copy() => JsonSerializer.Deserialize<DetectorSettings>(JsonSerializer.Serialize(this))!;
}
