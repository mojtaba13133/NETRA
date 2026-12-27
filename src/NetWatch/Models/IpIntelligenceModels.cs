namespace NetWatch.Models;

public sealed class IpProviderResult
{
    public string Provider { get; set; } = "";
    public string Ip { get; set; } = "";
    public int AbuseScore { get; set; } = -1;
    public int TotalReports { get; set; }
    public int DistinctReporters { get; set; }
    public string Country { get; set; } = "";
    public string Organization { get; set; } = "";
    public string NetworkType { get; set; } = "";
    public string LastReported { get; set; } = "";
    public string Verdict { get; set; } = "";
    public string Link { get; set; } = "";
    public string Note { get; set; } = "";
}

public sealed class ReverseDomainRecord
{
    public string Domain { get; set; } = "";
    public string Ip { get; set; } = "";
    public DateTimeOffset? FirstSeen { get; set; }
    public DateTimeOffset? LastSeen { get; set; }
    public DateTimeOffset? RegistrationDate { get; set; }
    public string LocalFirst { get; set; } = "";
    public string LocalLast { get; set; } = "";
    public int ActiveDays { get; set; }
    public string FirstDisplay => LocalFirst.Length > 0 ? LocalFirst[..10] : FirstSeen?.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "—";
    public string LastDisplay => LocalLast.Length > 0 ? LocalLast[..10] : LastSeen?.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "—";
    public bool IsCurrent { get; set; }
    public bool IsBaby { get; set; }
    public bool IsNewOnIp { get; set; }
    public string Source { get; set; } = "Robtex passive DNS";
    public string Tag => IsBaby ? "BABY" : Source == "Local history" ? "LOCAL" : IsNewOnIp ? "NEW ON IP" : IsCurrent ? "CURRENT" : "HISTORIC";
}

public sealed class IpIntelligenceSnapshot
{
    public string Ip { get; set; } = "";
    public List<IpProviderResult> Providers { get; set; } = new();
    public List<ReverseDomainRecord> Domains { get; set; } = new();
    public string Note { get; set; } = "";
}
