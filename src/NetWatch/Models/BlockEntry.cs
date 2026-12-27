namespace NetWatch.Models;

/// <summary>A Windows Firewall block created by NetWatch (a whole app, or a remote IP).</summary>
public sealed class BlockEntry
{
    public string Kind { get; set; } = "";      // "app" or "ip"
    public string Key { get; set; } = "";        // exe path or IP address
    public string Label { get; set; } = "";
    public string RuleName { get; set; } = "";    // the netsh rule name
    public string Created { get; set; } = "";

    public string? Addresses {get;set;}
    public long? Next {get;set;}
    public bool Shared {get;set;}
    public string? Issue {get;set;}
    internal string? Restore {get;set;}
    public string Refresh=>Next is long t?DateTimeOffset.FromUnixTimeMilliseconds(t).LocalDateTime.ToString("g"):"—";
    public string Warning=>string.Join(" · ",new[]{Shared?"Shared IP / CDN":null,Issue}.Where(x=>x!=null));
    public long? Expires {get;set;}
    public bool Reboot {get;set;}
    public long Boot {get;set;}
    public long? AlertId {get;set;}
    public string? State {get;set;}
    public string Remaining => Reboot?"Until reboot":Expires is long t
        ?TimeSpan.FromMilliseconds(Math.Max(0,t-Data.Database.Now)).ToString(@"d\.hh\:mm\:ss"):"Permanent";
    public string KindDisplay => Kind == "app" ? "Application" : Kind=="domain"?"Domain":"IP address";
}
