using System.IO;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Alerts;

namespace NetWatch.Detect;

internal sealed record BehaviourAllowlist
{
    public string[] ImageKeys {get;init;}=[];
    public string[] Domains {get;init;}=[];
    public int[] Ports {get;init;}=[];
    public Dictionary<string,int[]> PublisherAsns {get;init;}=[];
}

internal record NetworkInfo(string? Country=null,string? Owner=null,int? Asn=null);
internal sealed class BehaviourPolicy
{
    internal const long Minute=60000,Hour=Database.Hour,DayMs=Database.Day;
    internal readonly Database? Store;
    readonly Func<DetectorSettings> settings;
    internal BehaviourOptions O=>settings().Behaviour;
    internal bool Enabled=>settings().Enabled && O.Enabled;
    internal bool Internal=>settings().InternalTraffic;
    internal bool Disabled(string id)=>!Enabled || settings().DisabledRules.Contains(id);
    internal readonly BehaviourAllowlist Allow;
    internal readonly HashSet<string> Popular=new(StringComparer.OrdinalIgnoreCase),Words=new(StringComparer.OrdinalIgnoreCase),
        Quiet=new(StringComparer.OrdinalIgnoreCase);
    internal readonly PopularityService? Ranking;
    readonly Func<Catalog>? catalog;
    internal bool Restricted(string host)
    {
        var list=catalog?.Invoke();
        return list==null || list.Version==0 || list.Restricted(host);
    }
    internal BehaviourPolicy(Func<DetectorSettings> settings,Database? store=null,BehaviourAllowlist? allow=null,
        Func<Catalog>? active=null,PopularityService? ranking=null)
    {
        this.settings=settings;
        Store=store;
        Ranking=ranking??store?.Popularity;
        var fallback=new Lazy<Catalog>(()=>store==null?new Catalog(0,[]):Catalog.Load(store));
        catalog=active??(()=>fallback.Value);
        var folder=Path.Combine(AppContext.BaseDirectory,"rules");
        T Read<T>(string name,T fallback)
        {
            try{return JsonSerializer.Deserialize<T>(File.ReadAllText(Path.Combine(folder,name)),JsonSerializerOptions.Web)??fallback;}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or JsonException)
            {store?.Health("warning","Check rules/"+name);return fallback;}
        }
        var rules=allow??Read("allowlist.json",new BehaviourAllowlist());
        Allow=rules is {ImageKeys:not null,Domains:not null,Ports:not null,PublisherAsns:not null} &&
            rules.Domains.All(x=>!string.IsNullOrWhiteSpace(x)) && rules.PublisherAsns.Values.All(x=>x!=null)
            ?rules:new();
        Words.UnionWith(Read("words.json",Array.Empty<string>()));
        Quiet.UnionWith(Read("never_network.json",Array.Empty<string>()));
        var list=Path.Combine(folder,"popularity.txt");
        if(O.UsePopularityList && File.Exists(list))
        {
            try
            {
                foreach(var line in File.ReadLines(list).Take(100000))
                    if(PublicSuffixList.Current.Registered(line.Split(',').Last()) is { } d)Popular.Add(d);
            }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException){store?.Health("warning","Popularity file unavailable");}
        }
    }

    internal static bool Named(ProcessContext p,string[] names)=>names.Contains(ProcessRules.Stem(p.Path),StringComparer.OrdinalIgnoreCase);
    internal bool Browser(ProcessContext p)=>Named(p,O.Browsers);
    internal bool Ignored(ProcessContext p,string? host,int port)
    {
        if(Allow.Ports.Contains(port) || Allow.ImageKeys.Contains(p.ImageKey,StringComparer.OrdinalIgnoreCase))return true;
        if(string.IsNullOrEmpty(host))return false;
        host=host.TrimEnd('.');
        foreach(string domain in Allow.Domains)
        {
            var name=domain.Trim().TrimStart('*','.').TrimEnd('.');
            if(host.Equals(name,StringComparison.OrdinalIgnoreCase) || host.EndsWith("."+name,StringComparison.OrdinalIgnoreCase))return true;
        }
        return false;
    }
    internal bool Flow(FlowEvent f,bool internalAllowed=false)=>!f.Inbound && f.Kind!=FlowKind.Accept &&
        (f.Internal?internalAllowed && Internal:!Private(f.RemoteIp)) && !Ignored(f.Process,f.Domain??f.RemoteIp,f.Port);
    internal static bool Private(string ip)=>!IPAddress.TryParse(ip,out var address) || Collector.NetUtil.IsPrivate(address);
    internal bool Query(DnsEvent d)
    {
        if(d.Process==null || d.RegisteredDomain==null || Ignored(d.Process,d.QName,53) ||
            d.Answers.Length>0 && d.Answers.All(Private))return false;
        return !new[]{"local","internal","lan","home.arpa","in-addr.arpa","ip6.arpa","localhost","corp"}.Any(x=>
            d.QName.EndsWith("."+x,StringComparison.OrdinalIgnoreCase));
    }
    internal NetworkInfo Geo(string? ip)
    {
        if(Store==null || string.IsNullOrEmpty(ip))return new();
        using var c=Store.Open();
        using var q=c.Query("""
            SELECT nullif(i.country_code,''),coalesce(nullif(i.whois_org,''),nullif(i.org,'')),n.asn
            FROM ip_info i LEFT JOIN ip_network n ON n.ip=i.ip WHERE i.ip=$p0
            """,ip);
        using var r=q.ExecuteReader();
        return r.Read()?new(r[0] as string,r[1] as string,r.IsDBNull(2)?null:r.GetInt32(2)):new();
    }
    internal int Adjust(Signal s,int weight)
    {
        if(weight<=0 || s.Process.Signature!="Valid" || s.Ip==null ||
            !Allow.PublisherAsns.TryGetValue(CatalogEntry.CommonName(s.Process.Signer),out var ranges) ||
            Geo(s.Ip).Asn is not int asn || !ranges.Contains(asn))return weight;
        s.Evidence["publisher_asn"]=asn;
        s.Evidence["publisher_reduction_percent"]=O.PublisherDiscountPercent;
        return Math.Max(1,(int)Math.Round(weight*(100-O.PublisherDiscountPercent)/100d,MidpointRounding.AwayFromZero));
    }
    internal static FlowEvent ForDns(DnsEvent d)=>new(d.TimeMs,d.Process!,d.Answers.FirstOrDefault(x=>!Private(x))??"",53,
        "DNS",d.QName){LastMs=d.TimeMs};
    internal static double Quantile(double[] sorted,double p)
    {
        if(sorted.Length==0)return 0;
        double index=(sorted.Length-1)*p;
        int i=(int)index;
        return sorted[i]+(sorted[(int)Math.Ceiling(index)]-sorted[i])*(index-i);
    }
    internal static double Median(IEnumerable<double> numbers)=>Quantile(numbers.Order().ToArray(),.5);
    internal static int[] Bins(IEnumerable<long> times,long start,long stop,int count)
    {
        var result=new int[count];
        foreach(long t in times)result[Math.Clamp((int)((t-start)*count/Math.Max(1,stop-start)),0,count-1)]++;
        return result;
    }
}

internal abstract class BehaviourDetector(BehaviourPolicy policy) : ISourcedDetector
{
    protected readonly BehaviourPolicy P=policy;
    public abstract string[] AttackIds {get;}
    public abstract string[] References {get;}
    protected static string Mitre(string id)=>"https://attack.mitre.org/"+(id.StartsWith("DET")?"detectionstrategies/":"techniques/")+id.Replace('.','/')+"/";
    protected Signal Emit(FlowEvent f,long now,string id,int weight,string reason,object facts,bool baseline=false,
        bool processOnly=false,string? family=null)
    {
        var evidence=JsonSerializer.SerializeToNode(facts)!.AsObject();
        evidence["behavioural"]=true;
        evidence["observation_ms"]=f.TimeMs;
        var s=Signal.From(f,id,weight,reason,evidence,baseline);
        if(string.IsNullOrEmpty(s.Ip))s=s with{Ip=null};
        if(processOnly)s=s with{Destination=null,ObservedDomain=null,Ip=null,Port=null};
        s=s with{TimeMs=now,Family=family??s.Family,Weight=P.Adjust(s,weight)};
        return s.WithSources(AttackIds,References);
    }
}
