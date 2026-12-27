using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Enrich;

namespace NetWatch.Detect;

internal sealed class IndicatorDetector(Database db,Func<DetectorSettings> options,Func<Catalog> catalog) : IStreamingDetector
{
    public string Id=>"ioc";
    public string[] AttackIds=>["T1071"];
    public string[] References=>[Sources.Network,"https://feodotracker.abuse.ch/blocklist/",
        "https://threatfox.abuse.ch/export/","https://urlhaus.abuse.ch/api/",
        "https://blog.torproject.org/changes-tor-exit-list-service/"];

    public IEnumerable<Signal> Evaluate(FlowEvent flow)
    {
        if(flow.Internal || flow.ClosureOnly || db.Feeds.Index.Empty)yield break;
        var f=flow.Existing?flow with{TimeMs=flow.LastMs}:flow;
        foreach(var entry in db.Feeds.Index.Address(f.RemoteIp,f.Port))
            foreach(var s in Hit(f,entry,null))yield return s;
        if(PublicSuffixList.Normalize(f.Domain) is {} name)
            foreach(var entry in db.Feeds.Index.Domain(name))
                foreach(var s in Hit(f,entry,name))yield return s;
    }
    public IEnumerable<Signal> Evaluate(DnsEvent d)
    {
        if(db.Feeds.Index.Empty || PublicSuffixList.Normalize(d.QName) is not {} name)yield break;
        foreach(var e in db.Feeds.Index.Domain(name))
        {
            var f=new FlowEvent(d.TimeMs,d.Process??new("Unattributed DNS"),name,0,Domain:name);
            foreach(var s in Hit(f,e,name))yield return s with{Ip=null,Port=null};
        }
    }

    private IEnumerable<Signal> Hit(FlowEvent f,IocEntry e,string? host)
    {
        if(!db.Feeds.Enabled(e.Source) || e.Expires<=f.TimeMs || e.Added>f.TimeMs)yield break;
        var o=options();
        bool tor=e.Source=="Tor",url=e.Type=="url";
        bool restricted=e.Type=="domain" && (catalog().Restricted(e.Value) || host!=null && catalog().Restricted(host));
        bool strong=!tor && !url && !restricted;
        if(url && host!=null && (catalog().SharedHost(host) ||
            o.Behaviour.UsePopularityList && db.Popularity.Rank(PublicSuffixList.Current.Registered(host))<=o.UrlPopularityLimit))yield break;
        string detector=tor?"tor_exit":url?"url_host":restricted?"shared_ioc":"ioc";
        if(o.DisabledRules.Contains(detector))yield break;
        string day=DateTimeOffset.FromUnixTimeMilliseconds(e.Added).UtcDateTime.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture);
        string reason=$"Matches {e.Source} ({e.Tag}), listed {day}"+
            (restricted?" · shared hosting — low confidence":url?" · host only, URL path unknown":"");
        int weight=strong?100:tor?o.TorWeight+(BehaviourPolicy.Named(f.Process,o.Behaviour.Browsers)?0:o.TorNonBrowserBonus):o.WeakHostWeight;
        var signal=Signal.From(f,detector,weight,reason,new(){
            ["source"]=e.Source,["date"]=day,["tag"]=e.Tag,["indicator"]=e.Value,["match_type"]=e.Type,
            ["indicator_port"]=e.Port,["confidence"]=e.Confidence,["entry_link"]=e.Link,
            ["expires_ms"]=e.Expires,["host_only"]=url,["shared"]=restricted
        },ioc:strong) with{Family="reputation"};
        yield return signal.WithSources(AttackIds,References);
        if(url && (f.Process.Signature=="Unsigned" || ProcessRules.Writable(f.Process.Path)))
            yield return (Signal.From(f,"url_process",o.UrlContextWeight,
                f.Process.Signature=="Unsigned"?"Unsigned process contacting a listed host":"User-writable process contacting a listed host",
                new(){["signature"]=f.Process.Signature,["path"]=f.Process.Path}) with{Family="process_context"})
                .WithSources(AttackIds,References);
    }
}
