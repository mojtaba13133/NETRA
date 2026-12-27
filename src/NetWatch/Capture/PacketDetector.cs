using System.Text.Json;
using System.Text.Json.Nodes;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;

namespace NetWatch.Capture;

internal sealed class PacketDetector(Database db,PacketOptions options,Func<DetectorSettings> detectors):ISourcedDetector
{
    public string[] AttackIds=>["T1571","T1095","T1573","T1071"];
    public string[] References=>["https://attack.mitre.org/detectionstrategies/DET0227/",
        "https://attack.mitre.org/detectionstrategies/DET0457/","https://github.com/salesforce/ja3",
        "https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md","https://www.rfc-editor.org/rfc/rfc8446",
        "https://go.dev/src/crypto/tls/defaults.go"];
    internal static readonly Dictionary<string,int> Weights=new(){
        ["tls_list"]=70,["tls_new"]=25,["tls_profile"]=45,["tls_self_signed"]=25,
        ["tls_lifetime"]=10,["tls_recent"]=15,["tls_sni"]=15,["port_tls"]=20,
        ["port_http"]=25,["port_ssh"]=40,["port_dns"]=40,["icmp_echo"]=55};
    readonly HashSet<string> bad=new(options.BadFingerprints,StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> profiles=new(options.ClientProfiles,StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,EchoWindow> windows=[];

    internal IEnumerable<Signal> Evaluate(FlowEvent original,Observation e,bool novel)
    {
        var f=original with{TimeMs=e.Time};
        var process=f.Process;
        Signal Emit(string id,string text,object data,bool learning=false)
        {
            var evidence=JsonSerializer.SerializeToNode(data)!.AsObject();
            evidence["flow_id"]=original.FlowId;evidence["transport"]=e.Key.Protocol;
            evidence["local_port"]=e.Key.LocalPort;
            var signal=Signal.From(f,id,Weights[id],text,evidence,learning) with{
                Family=id.StartsWith("tls_")?"tls":"behaviour"};
            return id=="icmp_echo"?signal.WithSources(["T1095"],[References[1]]):
                id.StartsWith("port_")?signal.WithSources(["T1571"],[References[0]]):
                signal.WithSources(["T1573","T1071"],References[2..]);
        }
        if(e.Echo is {} echo && options.Icmp)
        {
            var result=EchoStats(f,echo);
            if(result!=null)yield return Emit("icmp_echo","Unusual ICMP echo activity · "+result.Reason,result);
            yield break;
        }
        if(options.Protocol && e.Protocol is {} proto && !f.Internal && !f.Inbound &&
           !options.AllowedProcesses.Any(s=>s.Equals(process.Name,StringComparison.OrdinalIgnoreCase) ||
                s.Equals(process.Path,StringComparison.OrdinalIgnoreCase)))
        {
            var context=new{protocol=proto,port=f.Port};
            if(proto=="TLS" && e.Outbound && !options.TlsPorts.Contains(f.Port) && process.Signature=="Unsigned" &&
               !BehaviourPolicy.Named(process,detectors().Behaviour.Browsers))
                yield return Emit("port_tls",$"Unsigned application using TLS on port {f.Port}",context);
            if(proto=="HTTP" && f.Port==443)yield return Emit("port_http","Cleartext HTTP on port 443",context);
            if(proto=="SSH" && f.Port is 443 or 53)yield return Emit("port_ssh",$"SSH banner on port {f.Port}",context);
            if(proto!="DNS" && f.Port==53)yield return Emit("port_dns","Non-DNS data on port 53",context);
        }
        if(!options.Tls)yield break;
        if(e.Hello is {} h)
        {
            bool Listed(HashSet<string> set)=>new[]{h.Ja3,h.Ja3S,h.Ja4}.Any(x=>x!=null && set.Contains(x));
            if(Listed(bad))yield return Emit("tls_list","Fingerprint on the local TLS watchlist",h);
            if(novel)yield return Emit("tls_new","New client fingerprint for this image",h,true);
            string? publisher=Alerts.CatalogEntry.CommonName(process.Signer);
            if(process.Signature=="Valid" && publisher is "Microsoft Corporation" or "Microsoft Windows" or "Microsoft Windows Publisher" &&
               process.Path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows)+@"\",StringComparison.OrdinalIgnoreCase) &&
               (h.Profile!=null || Listed(profiles)))
                yield return Emit("tls_profile","System image with "+(h.Profile??"user-labelled")+" client profile",h);
            if(h.Sni is {} name && e.Outbound && !f.Internal)
            {
                string? expected=PublicSuffixList.Normalize(f.Domain);
                if(expected!=name && !db.Resolved(name,f.RemoteIp,e.Time))
                    yield return Emit("tls_sni",expected==null?"SNI without an observed DNS answer":"SNI differs from the observed destination",
                        new{sni=name,expected,ip=f.RemoteIp});
            }
        }
        if(e.Certificate is {} cert && !f.Internal && !e.Outbound && !f.Inbound)
        {
            if(cert.SelfSigned)yield return Emit("tls_self_signed","External TLS certificate appears self-signed",cert);
            var first=DateTimeOffset.FromUnixTimeMilliseconds(cert.From);
            if(cert.Until-cert.From<options.ShortValidityDays*Database.Day ||
                first.Year<=9999-options.LongValidityYears && cert.Until>first.AddYears(options.LongValidityYears).ToUnixTimeMilliseconds())
                yield return Emit("tls_lifetime","Unusual certificate validity window",cert);
            if(e.Time>=cert.From && e.Time-cert.From<options.RecentDays*Database.Day)
                yield return Emit("tls_recent","Recently issued external TLS certificate",cert);
        }
    }

    sealed class EchoWindow
    {
        internal readonly Queue<(long Time,int Size,double Entropy)> Requests=[];
        internal readonly Dictionary<(int,int),(long Time,int Size)> Pending=[];
        internal long Last,Reported,Saved;
    }
    internal record EchoSummary(string Reason,int Count,double Mean,int Peak,double Entropy,double Rate,bool Mismatch,int Minutes);
    internal EchoSummary? EchoStats(FlowEvent f,Echo echo)
    {
        long now=f.TimeMs,cut=now-options.IcmpMinutes*60000L;
        string key=f.Process.ImageKey+"|"+f.RemoteIp;
        if(!windows.TryGetValue(key,out var w))
        {
            if(windows.Count>=256)
            {
                foreach(var k in windows.Where(x=>x.Value.Last<cut).Select(x=>x.Key).ToArray())windows.Remove(k);
                if(windows.Count>=256)return null;
            }
            windows[key]=w=new();
        }
        w.Last=now;
        while(w.Requests.TryPeek(out var old) && (old.Time<cut || w.Requests.Count>=2048))w.Requests.Dequeue();
        var id=(echo.Id,echo.Sequence);
        bool mismatch=false;
        if(echo.Reply)
        {
            if(w.Pending.Remove(id,out var request) && request.Time>=cut)mismatch=request.Size!=echo.Bytes;
            if(!mismatch)return null;
        }
        else
        {
            w.Requests.Enqueue((now,echo.Bytes,echo.Entropy??0));
            if(w.Pending.Count>=512)w.Pending.Clear();
            w.Pending[id]=(now,echo.Bytes);
        }
        var events=w.Requests;
        if(events.Count==0 || w.Reported>cut && !mismatch)return null;
        double mean=events.Average(x=>x.Size),seconds=(now-events.Peek().Time)/1000d;
        double rate=(events.Count-1)/Math.Max(1,seconds),entropy=events.Max(x=>x.Entropy);
        int peak=events.Max(x=>x.Size);
        if(w.Saved==0 || now-w.Saved>=60000)
        {
            using var c=db.Open();
            c.Exec("INSERT OR REPLACE INTO packet_icmp VALUES($p0,$p1,$p2,$p3,$p4)",key,now,mean,peak,rate);
            w.Saved=now;
        }
        string? reason=mismatch?"unequal request and reply sizes":peak>options.PeakBytes?"large payload":
            mean>options.MeanBytes?"high mean size":entropy>=options.Entropy?"high payload entropy":
            seconds>=options.SustainedSeconds && rate>options.Rate?"sustained echo rate":null;
        if(reason==null)return null;
        w.Reported=now;
        return new(reason,events.Count,mean,peak,entropy,rate,mismatch,options.IcmpMinutes);
    }
}
