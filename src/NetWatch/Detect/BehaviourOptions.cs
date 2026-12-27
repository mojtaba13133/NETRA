namespace NetWatch.Detect;

// Phase 3 thresholds are local, editable priors. Byte thresholds use binary units.
public sealed class BehaviourOptions
{
    public bool Enabled {get;set;}=true;
    public BeaconOptions Beacon {get;set;}=new();
    public UploadOptions Upload {get;set;}=new();
    public LongOptions Duration {get;set;}=new();
    public SweepOptions Sweep {get;set;}=new();
    public LateralOptions Lateral {get;set;}=new();
    public TunnelOptions Tunnel {get;set;}=new();
    public DgaOptions Dga {get;set;}=new();
    public FluxOptions Flux {get;set;}=new();
    public ResolverOptions Resolver {get;set;}=new();
    public int PublisherDiscountPercent {get;set;}=30;
    public string[] Browsers {get;set;}=["chrome","firefox","msedge","brave","opera","vivaldi"];
    public bool UsePopularityList {get;set;}
    public string? Validate()
    {
        if(Browsers==null || PublisherDiscountPercent is <0 or >99)return "Publisher reduction must be 0–99%.";
        foreach(var p in GetType().GetProperties())
        {
            if(p.GetValue(this) is not BehaviourRule rule)
            {
                if(p.GetValue(this)==null)return "Missing "+p.Name;
                continue;
            }
            foreach(var setting in rule.GetType().GetProperties())
            {
                var value=setting.GetValue(rule);
                if(value is null || value is string[] names && names.Any(string.IsNullOrWhiteSpace) ||
                    value is int[] numbers && numbers.Any(x=>x<1 || setting.Name=="Ports" && x>65535) ||
                    value is int n && (setting.Name.Contains("HourOfDay")? n is <0 or >23 :
                        setting.Name.Contains("Weight") || setting.Name.Contains("Bonus") || setting.Name.Contains("Penalty") || setting.Name.Contains("Score") ?
                        n is <0 or >100 : n is <1 or >10000000) ||
                    value is double d && (!double.IsFinite(d) || d<=0 || d>100000 || setting.Name.Contains("Fraction") && d>1))
                    return $"Check {p.Name} · {setting.Name}.";
            }
        }
        if(Resolver.ClearPort>65535 || Resolver.HttpsPort>65535 || Resolver.TlsPort>65535 ||
            Resolver.Configured.Concat(Resolver.DohIps).Any(s=>!System.Net.IPAddress.TryParse(s,out _)) ||
            Beacon.Minimum<3 || Beacon.SlowMinimum<3 || Beacon.ShortHours>=Beacon.LongHours || Beacon.LongHours>168 ||
            Beacon.LowScore>=Beacon.MediumScore || Beacon.MediumScore>=Beacon.HighScore || Beacon.Buckets>240 ||
            Beacon.IntervalMinutes>60 || Upload.HistoryDays>365 || Upload.MinDays>Upload.HistoryDays ||
            Upload.BurstMinutes>60 || Duration.Hours>Duration.ExtendedHours || Sweep.Seconds>3600 || Sweep.SprayMinutes>60 ||
            Dga.Minutes>60 || Flux.Minutes>60 || Tunnel.HistoryDays>365 || Dga.HistoryDays>365)
            return "Check sample counts, ordered thresholds and analysis windows.";
        return null;
    }
}
public abstract class BehaviourRule
{
    public bool Enabled {get;set;}=true;
}
public sealed class BeaconOptions : BehaviourRule
{
    public bool Dns {get;set;}=true;
    public int IntervalMinutes {get;set;}=5;
    public int ShortHours {get;set;}=4;
    public int LongHours {get;set;}=24;
    public int Minimum {get;set;}=10;
    public int SlowMinimum {get;set;}=6;
    public int SlowSeconds {get;set;}=3600;
    public double MadLimit {get;set;}=.30;
    public double GateFraction {get;set;}=.5;
    public int SmallBytes {get;set;}=1024;
    public double SmallBonusFraction {get;set;}=.1;
    public int ActiveHours {get;set;}=12;
    public int Buckets {get;set;}=24;
    public int FreshDays {get;set;}=7;
    public int EstablishedDays {get;set;}=7;
    public int CommonImages {get;set;}=3;
    public int FreshBonus {get;set;}=10;
    public int BareBonus {get;set;}=5;
    public int CommonPenalty {get;set;}=10;
    public int EstablishedPenalty {get;set;}=15;
    public int LowScore {get;set;}=50;
    public int MediumScore {get;set;}=70;
    public int HighScore {get;set;}=90;
    public int LowWeight {get;set;}=25;
    public int MediumWeight {get;set;}=45;
    public int HighWeight {get;set;}=70;
}
public sealed class UploadOptions : BehaviourRule
{
    public int HistoryDays {get;set;}=14;
    public int MinDays {get;set;}=3;
    public int BurstMinutes {get;set;}=5;
    public int QuietKiB {get;set;}=100;
    public int QuietMiB {get;set;}=1;
    public int SingleMiB {get;set;}=50;
    public int FreshDays {get;set;}=7;
    public int SpikeMiB {get;set;}=10;
    public double ZScore {get;set;}=6;
    public double Ratio {get;set;}=10;
    public int RatioMiB {get;set;}=20;
    public int StartHourOfDay {get;set;}=8;
    public int EndHourOfDay {get;set;}=18;
    public int StagingMinutes {get;set;}=30;
    public string[] Tools {get;set;}=["7z","7za","rar","tar","compress-archive","rclone","megacmd","winscp","curl","scp"];
    public int QuietWeight {get;set;}=40;
    public int SingleWeight {get;set;}=40;
    public int ProcessWeight {get;set;}=35;
    public int PairWeight {get;set;}=25;
    public int RatioWeight {get;set;}=25;
    public int OffHoursBonus {get;set;}=10;
    public int CountryBonus {get;set;}=5;
    public int StagingBonus {get;set;}=15;
}
public sealed class LongOptions : BehaviourRule
{
    public int Hours {get;set;}=4;
    public int ExtendedHours {get;set;}=12;
    public int MaxBytesPerSecond {get;set;}=2048;
    public int SmallBytes {get;set;}=1024;
    public int Turns {get;set;}=4;
    public int BaseWeight {get;set;}=20;
    public int ExtendedWeight {get;set;}=30;
    public int InteractiveBonus {get;set;}=10;
}
public sealed class SweepOptions : BehaviourRule
{
    public int Seconds {get;set;}=60;
    public int Ports {get;set;}=15;
    public int Hosts {get;set;}=30;
    public int SprayMinutes {get;set;}=5;
    public int SprayHosts {get;set;}=100;
    public double FailureFraction {get;set;}=.7;
    public int PortWeight {get;set;}=45;
    public int InternalWeight {get;set;}=55;
    public int ExternalWeight {get;set;}=40;
    public int SprayWeight {get;set;}=50;
}
public sealed class LateralOptions : BehaviourRule
{
    public int[] Ports {get;set;}=[445,135,139,3389,5985,5986,22,5900,1433,3306,88,389,636];
    public string[] Clients {get;set;}=["svchost","explorer","mstsc","system"];
    public int NewWeight {get;set;}=10;
    public int UnexpectedWeight {get;set;}=40;
    public int RiskWeight {get;set;}=55;
}
public sealed class TunnelOptions : BehaviourRule
{
    public int HistoryDays {get;set;}=7;
    public int UniqueNames {get;set;}=50;
    public double UniqueFraction {get;set;}=.8;
    public int FractionMinimum {get;set;}=30;
    public int MeanLength {get;set;}=30;
    public int MaxLength {get;set;}=50;
    public double Entropy {get;set;}=3.5;
    public double EncodedFraction {get;set;}=.5;
    public int EncodedLength {get;set;}=16;
    public int Volume {get;set;}=200;
    public int BaselineMultiple {get;set;}=5;
    public double TypeFraction {get;set;}=.3;
    public int PopularMinimum {get;set;}=4;
    public double BrowserFraction {get;set;}=.6;
    public string[] DnsServices {get;set;}=["svchost","dns","dnscrypt-proxy"];
    public int OneWeight {get;set;}=10;
    public int TwoWeight {get;set;}=30;
    public int ThreeWeight {get;set;}=55;
    public int FourWeight {get;set;}=75;
}
public sealed class DgaOptions : BehaviourRule
{
    public int Minutes {get;set;}=10;
    public int HistoryDays {get;set;}=7;
    public int Failures {get;set;}=20;
    public double FailureFraction {get;set;}=.3;
    public int Distinct {get;set;}=10;
    public int LabelLength {get;set;}=10;
    public double Entropy {get;set;}=3.8;
    public int TrainingNames {get;set;}=30;
    public double LowerTailFraction {get;set;}=.05;
    public int CompoundLength {get;set;}=14;
    public double NovelFraction {get;set;}=.5;
    public int FailedWeight {get;set;}=35;
    public int RandomWeight {get;set;}=45;
    public int CompoundWeight {get;set;}=35;
    public int NovelBonus {get;set;}=20;
}
public sealed class FluxOptions : BehaviourRule
{
    public int Minutes {get;set;}=10;
    public int Addresses {get;set;}=5;
    public int Networks {get;set;}=3;
    public int HourlyAddresses {get;set;}=10;
    public int YoungDays {get;set;}=30;
    public int TtlSeconds {get;set;}=300;
    public int[] CdnAsns {get;set;}=[13335,20940,16509,15169,8075];
    public int BaseWeight {get;set;}=25;
    public int RiskBonus {get;set;}=20;
    public int CdnPenalty {get;set;}=20;
    public int TtlBonus {get;set;}=15;
    public int AloneWeight {get;set;}=30;
    public int CorroborationWeight {get;set;}=30;
}
public sealed class ResolverOptions : BehaviourRule
{
    public string[] Configured {get;set;}=[];
    public string[] DohNames {get;set;}=["dns.google","cloudflare-dns.com","mozilla.cloudflare-dns.com","dns.quad9.net"];
    public string[] DohIps {get;set;}=["8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1","9.9.9.9","149.112.112.112","2001:4860:4860::8888","2606:4700:4700::1111","2620:fe::fe"];
    public int ClearPort {get;set;}=53;
    public int TlsPort {get;set;}=853;
    public int HttpsPort {get;set;}=443;
    public int RogueWeight {get;set;}=30;
    public int DotWeight {get;set;}=25;
    public int DohWeight {get;set;}=35;
    public int BrowserWeight {get;set;}=5;
}
