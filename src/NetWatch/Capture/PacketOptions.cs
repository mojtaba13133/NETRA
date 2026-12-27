namespace NetWatch.Capture;

public sealed class PacketOptions
{
    public bool Enabled {get;set;}
    public bool NoticeAccepted {get;set;}
    public string Backend {get;set;}="Npcap";
    public bool Evidence {get;set;}
    public bool Tls {get;set;}=true;
    public bool Icmp {get;set;}=true;
    public bool Dns {get;set;}=true;
    public bool Protocol {get;set;}=true;
    public int SnapLength {get;set;}=512;
    public int FirstPackets {get;set;}=10;
    public int MaxPacketsSecond {get;set;}=8000;
    public int CpuPercent {get;set;}=15;
    public int RingSeconds {get;set;}=60;
    public int RingMiB {get;set;}=20;
    public int FileMiB {get;set;}=5;
    public int KeepDays {get;set;}=30;
    public int[] PktmonComponents {get;set;}=[];
    public int[] TlsPorts {get;set;}=[443,465,636,853,989,990,992,993,994,995,8443];
    public string[] AllowedProcesses {get;set;}=[];
    public int ShortValidityDays {get;set;}=7;
    public int LongValidityYears {get;set;}=5;
    public int RecentDays {get;set;}=7;
    public int IcmpMinutes {get;set;}=5;
    public int MeanBytes {get;set;}=64;
    public int PeakBytes {get;set;}=512;
    public double Entropy {get;set;}=6.5;
    public double Rate {get;set;}=1;
    public int SustainedSeconds {get;set;}=30;
    public string[] BadFingerprints {get;set;}=[];
    public string[] ClientProfiles {get;set;}=[];
    public string? Validate()
    {
        if(Backend is not ("Npcap" or "pktmon") || Enabled && !NoticeAccepted)return "Choose a capture source and review the notice.";
        if(SnapLength is <512 or >16384 || FirstPackets is <1 or >64 || MaxPacketsSecond is <50 or >50000 ||
            CpuPercent is <1 or >95)return "Check packet size, packet budget and CPU limit.";
        if(RingSeconds is <1 or >300 || RingMiB is <1 or >20 || FileMiB is <1 or >5 || KeepDays is <1 or >365)
            return "Evidence is limited to 20 MiB in memory, 5 MiB per alert and 365 days.";
        if(PktmonComponents==null || PktmonComponents.Length>16 || PktmonComponents.Any(id=>id<1) ||
           PktmonComponents.Distinct().Count()!=PktmonComponents.Length)return "Use up to 16 distinct positive pktmon component IDs.";
        if(TlsPorts==null || TlsPorts.Any(x=>x is <1 or >65535) || AllowedProcesses==null ||
            ShortValidityDays is <1 or >365 || LongValidityYears is <1 or >50 || RecentDays is <1 or >365)
            return "Check ports and certificate windows.";
        if(IcmpMinutes is <1 or >60 || MeanBytes<1 || PeakBytes<1 || Entropy is <=0 or >8 ||
           Rate is <=0 or >10000 || SustainedSeconds<1 || SustainedSeconds>IcmpMinutes*60)return "Check ICMP thresholds.";
        if(BadFingerprints==null || ClientProfiles==null || BadFingerprints.Length+ClientProfiles.Length>10000 ||
            BadFingerprints.Concat(ClientProfiles).Any(x=>string.IsNullOrEmpty(x) || !System.Text.RegularExpressions.Regex.IsMatch(x,
                @"\A(?:[a-fA-F0-9]{32}|[tqd][a-z0-9]{2}[di][0-9]{4}[A-Za-z0-9]{2}_[a-fA-F0-9]{12}_[a-fA-F0-9]{12})\z")))
            return "Use full JA3, JA3S or JA4 client fingerprints, one per line.";
        return null;
    }
}

internal readonly record struct SocketKey(string Local,int LocalPort,string Remote,int Port,string Protocol);
internal record Frame(long Time,int Link,byte[] Bytes,int Original,int Component=0);
internal record Segment(SocketKey Socket,bool Outbound,int Offset,int Length,int WireLength,uint Sequence,bool Syn);
internal record DnsReply(string Name,int Type,int? Ttl,string Code,string[] Answers);
internal record Echo(bool Reply,int Id,int Sequence,int Bytes,double? Entropy);
internal record Hello(string? Ja3=null,string? Ja3S=null,string? Ja4=null,string? ServerHash=null,
    string? Sni=null,string? Alpn=null,int Version=0,string? Profile=null);
internal record CertificateInfo(string Sha256,string Subject,string Issuer,long From,long Until,
    int SanCount,bool SelfSigned,int KeyBits);
internal record Observation(long Time,SocketKey Key,bool Outbound,string? Protocol=null,Hello? Hello=null,
    CertificateInfo? Certificate=null,DnsReply? Dns=null,Echo? Echo=null,int? Owner=null);
