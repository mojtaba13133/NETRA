namespace NetWatch.Detect;

public sealed class StorageSettings
{
    public bool TrackFlows { get; set; } = true;
    public bool DnsEvents { get; set; } = true;
    public bool DnsDebug { get; set; }
    public bool AutoRetention { get; set; } = true;
    public bool WeeklyVacuum { get; set; } = true;
    public int TcpIdleSeconds { get; set; } = 120;
    public int UdpIdleSeconds { get; set; } = 60;
    public int ShortFailureMs { get; set; } = 3000;
    public int DnsDedupMs { get; set; } = 1000;
    public int RawDays { get; set; } = 14;
    public int RollupDays { get; set; } = 180;
    public int MaintenanceHour { get; set; } = 3;
    public string? Validate()
    {
        if (RawDays is < 1 or > 3650 || RollupDays < RawDays || RollupDays > 3650)
            return "Raw retention must be 1–3650 days. Hourly retention must be at least as long, up to 3650 days.";
        if (MaintenanceHour is < 0 or > 23) return "Choose a local maintenance hour from 0 to 23.";
        if (TcpIdleSeconds is < 1 or > 86400 || UdpIdleSeconds is < 1 or > 86400 ||
           ShortFailureMs is < 1 or > 60000 || DnsDedupMs is < 0 or > 60000)
            return "Idle timeouts must be 1–86400 seconds. Millisecond windows must be at most 60000.";
        return null;
    }
}
