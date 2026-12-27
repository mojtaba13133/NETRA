using System.Net;
using System.Net.NetworkInformation;
using NetWatch.Data;
using static NetWatch.Detect.BehaviourPolicy;

namespace NetWatch.Detect;

// The collector has already identified flow lifetimes. Count only their starts.
// A late disconnect may revise failure evidence, but can never count as a second start.
internal sealed class FanoutDetector(BehaviourPolicy policy) : BehaviourDetector(policy),IStreamingDetector
{
    public string Id=>"fanout";
    public override string[] AttackIds=>["T1046"];
    public override string[] References=>[Mitre("T1046")];
    sealed class Sample(FlowEvent flow)
    {
        public readonly FlowEvent Flow=flow;
        public bool Failed=flow.ShortFailed;
    }
    sealed class Window
    {
        internal readonly Queue<Sample> Items=[];
        internal readonly Dictionary<string,int> Ip=[];
        internal readonly Dictionary<int,int> Port=[];
        internal int Failures;
        static void Change<T>(Dictionary<T,int> counts,T key,int delta) where T:notnull
        {
            int value=counts.GetValueOrDefault(key)+delta;
            if(value<=0)counts.Remove(key);else counts[key]=value;
        }
        void Add(Sample row,int delta)
        {
            Change(Ip,row.Flow.RemoteIp,delta);Change(Port,row.Flow.Port,delta);
            if(row.Failed)Failures+=delta;
        }
        internal bool Raised;
        internal void Push(FlowEvent f,long from,int threshold,bool ports)
        {
            while(Items.TryPeek(out var old) && old.Flow.TimeMs<from)Add(Items.Dequeue(),-1);
            if((ports?Port.Count:Ip.Count)<threshold)Raised=false;
            if(f.Existing)
            {
                if(f.ShortFailed && Items.FirstOrDefault(x=>x.Flow.FlowId==f.FlowId) is {Failed:false} match)
                {match.Failed=true;Failures++;}
                return;
            }
            var item=new Sample(f);Items.Enqueue(item);Add(item,1);
        }
    }
    readonly Dictionary<(string Image,string Rule,string Endpoint),Window> windows=[];
    long cleanup;
    public IEnumerable<Signal> Evaluate(FlowEvent f)
    {
        var o=P.O.Sweep;
        if(!o.Enabled || P.Disabled(Id) || !P.Flow(f,true) || f.Existing && !f.ShortFailed)yield break;
        long now=f.Existing?f.LastMs:f.TimeMs;
        if(now>=cleanup)
        {
            long cutoff=now-Math.Max(o.SprayMinutes*Minute,o.Seconds*1000L);
            foreach(var pair in windows.Where(p=>!p.Value.Items.Any() || p.Value.Items.Last().Flow.TimeMs<cutoff).ToArray())
                windows.Remove(pair.Key);
            cleanup=now+Minute;
        }
        Signal? Check(string id,string endpoint,long duration,int min,int weight,string title)
        {
            if(P.Disabled(id) || weight==0)return null;
            var key=(f.Process.ImageKey,id,endpoint);
            if(!windows.TryGetValue(key,out var w))windows[key]=w=new();
            long start=now-duration;
            w.Push(f,start,min,id=="port_scan");
            int count=id=="port_scan"?w.Port.Count:w.Ip.Count;
            double ratio=(double)w.Failures/Math.Max(1,w.Items.Count);
            bool triggered=count>=min && (id!="spray" || ratio>=o.FailureFraction);
            if(!triggered){w.Raised=false;return null;}
            if(w.Raised)return null;
            w.Raised=true;
            var targets=w.Items.Select(r=>r.Flow).DistinctBy(x=>(x.RemoteIp,x.Port)).Take(20)
                .Select(x=>new {time=x.TimeMs,ip=x.RemoteIp,port=x.Port,protocol=x.Protocol}).ToArray();
            var ev=new {window_start=start,window_end=now,count,ports=w.Port.Keys.Order().ToArray(),targets,
                attempts=w.Items.Count,failures=w.Failures,failure_ratio=ratio,internal_network=f.Internal,
                per_minute=Bins(w.Items.Select(x=>x.Flow.TimeMs),start,now,(int)Math.Ceiling(duration/(double)Minute))};
            return Emit(f,now,id,weight,$"{title} · {count} distinct {(id=="port_scan"?"ports":"hosts")} in {duration/1000} s",ev,
                processOnly:id!="port_scan") with{Destination=id=="port_scan"?f.RemoteIp:null,ObservedDomain=null};
        }
        if(Check("port_scan",f.RemoteIp,o.Seconds*1000L,o.Ports,o.PortWeight,"Many ports on one host") is {} port)yield return port;
        if(Check("host_sweep",$"{f.Internal}/{f.Port}",o.Seconds*1000L,o.Hosts,f.Internal?o.InternalWeight:o.ExternalWeight,
            $"Many hosts on port {f.Port}") is {} host)yield return host;
        if(!f.Internal && Check("spray","*",o.SprayMinutes*Minute,o.SprayHosts,o.SprayWeight,"Frequent short failed connections") is {} spray)
            yield return spray;
    }
}

internal sealed class LateralDetector(BehaviourPolicy policy) : BehaviourDetector(policy),IStreamingDetector
{
    public string Id=>"lateral";
    public override string[] AttackIds=>["T1021","T1071"];
    public override string[] References=>[Mitre("T1021"),Mitre("T1071")];
    readonly HashSet<(string,string)> peers=[];
    public IEnumerable<Signal> Evaluate(FlowEvent f)
    {
        var o=P.O.Lateral;
        if(P.Disabled(Id) || !o.Enabled || !f.Internal || f.Existing || f.ClosureOnly || !P.Flow(f,true) || !o.Ports.Contains(f.Port))yield break;
        bool first;
        if(P.Store!=null)
        {
            using var c=P.Store.Open();
            first=c.Exec("INSERT OR IGNORE INTO internal_peers VALUES($p0,$p1,$p2)",f.Process.ImageKey,f.RemoteIp,f.TimeMs)>0;
        }
        else first=peers.Add((f.Process.ImageKey,f.RemoteIp));
        bool expected=Named(f.Process,o.Clients);
        bool risky=f.Process.Signature is "Unsigned" or "Invalid" or "Revoked" || ProcessRules.Writable(f.Process.Path);
        if(expected && !first && !risky)yield break;
        var weight=risky?o.RiskWeight:expected?o.NewWeight:o.UnexpectedWeight;
        if(weight==0)yield break;
        var reason=risky?"Unsigned or user-writable image on an internal admin port":
            expected?"New internal administration peer":"Unexpected client on an internal admin port";
        yield return Emit(f,f.TimeMs,Id,weight,$"{reason} · {f.RemoteIp}:{f.Port}",new{
            count=1,new_host=first,expected_client=expected,user_path_or_unsigned=risky,
            targets=new[]{new{time=f.TimeMs,ip=f.RemoteIp,host=f.Domain,port=f.Port,protocol=f.Protocol}}
        },baseline:expected && !risky) with{Destination=f.RemoteIp};
    }
}

internal sealed class ResolverDetector(BehaviourPolicy policy,bool offline) : BehaviourDetector(policy),IStreamingDetector
{
    public string Id=>"resolver";
    public override string[] AttackIds=>["T1071.004"];
    public override string[] References=>[Mitre("T1071.004"),Mitre("T1071")+"#AN1228"];
    long refresh;
    string[] local=[];
    readonly Dictionary<(string,string,string),(int Count,long First)> counts=[];
    internal static string[] Configured()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up)
                .SelectMany(n=>n.GetIPProperties().DnsAddresses).Select(x=>x.ToString()).Distinct().ToArray();
        }
        catch(Exception ex) when(ex is NetworkInformationException or PlatformNotSupportedException){return [];}
    }
    public IEnumerable<Signal> Evaluate(FlowEvent f)
    {
        var o=P.O.Resolver;
        if(P.Disabled(Id) || !o.Enabled || f.Existing || f.ClosureOnly || !P.Flow(f))yield break;
        string id,title;
        int weight;
        if(f.Port==o.ClearPort && f.Protocol is "UDP" or "TCP")
        {
            if(!offline && f.TimeMs>=refresh){local=Configured();refresh=f.TimeMs+Minute;}
            // Missing adapter data is not evidence that the endpoint is rogue.
            if(local.Length+o.Configured.Length==0 || local.Concat(o.Configured).Contains(f.RemoteIp,StringComparer.OrdinalIgnoreCase))yield break;
            id="dns_rogue";title="External DNS server outside configured resolvers";weight=o.RogueWeight;
        }
        else if(f.Port==o.TlsPort && f.Protocol=="TCP")
        {id="dns_dot";title="Connection on the DNS over TLS port";weight=o.DotWeight;}
        else if(f.Port==o.HttpsPort && (o.DohNames.Contains(f.Domain?.TrimEnd('.'),StringComparer.OrdinalIgnoreCase) ||
                o.DohIps.Contains(f.RemoteIp,StringComparer.OrdinalIgnoreCase)))
        {id="dns_doh";title="HTTPS connection to a known DNS provider";weight=P.Browser(f.Process)?o.BrowserWeight:o.DohWeight;}
        else yield break;
        if(P.Disabled(id) || weight==0)yield break;
        if(counts.Count>4096)counts.Clear();
        var key=(f.Process.ImageKey,f.RemoteIp,id);
        var previous=counts.GetValueOrDefault(key);
        int n=f.TimeMs-previous.First>=Hour?1:previous.Count+1;
        counts[key]=(n,n==1?f.TimeMs:previous.First);
        yield return Emit(f,f.TimeMs,id,weight,$"{title} · {f.RemoteIp}:{f.Port}",new{
            resolver=f.RemoteIp,protocol=f.Protocol,port=f.Port,process=f.Process.Name,count=n,
            browser=P.Browser(f.Process),window_start=counts[key].First,window_end=f.TimeMs,
            targets=new[]{new{time=f.TimeMs,ip=f.RemoteIp,host=f.Domain,port=f.Port,protocol=f.Protocol}}});
    }
}
