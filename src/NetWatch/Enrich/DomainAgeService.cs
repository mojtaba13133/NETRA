using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Channels;
using NetWatch.Alerts;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Enrich;

internal record DomainAge(string Name,long? Created,string? Registrar,long Checked)
{
    internal int Days(long now)=>(int)((now-Created!.Value)/Database.Day);
    internal string? Label(long now)=>Created==null || Created>now?null:
        $"Domain age: {Days(now)} days"+(Registrar==null?"":$" (registrar {Registrar})");
}

// Consent applies to manual and automatic queries. A single bounded worker keeps
// slow registries off the event reader. Replay never starts this worker.
internal sealed class DomainAgeService(Database db):ISourcedDetector
{
    public string[] AttackIds=>["T1568.001","T1568.002"];
    public string[] References=>["https://attack.mitre.org/detectionstrategies/DET0485/",
        "https://attack.mitre.org/detectionstrategies/DET0419/","https://www.rfc-editor.org/rfc/rfc9083.html"];
    private static readonly HttpClient Client=new(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false});
    private readonly Dictionary<string,Uri> servers=new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim gate=new(1);
    private readonly ConcurrentDictionary<string,long> pending=new();
    private readonly Channel<Signal> queue=Channel.CreateBounded<Signal>(128);
    private long next,bootstrapUntil;
    private int failures;
    private volatile SettingsStore? store;
    internal Task Start(SettingsStore settings,AlertEngine engine,CancellationToken stop,HttpClient? client=null)
    {
        store=settings;
        engine.Changed+=(a,_)=>{
            if(a.Status is "New" or "Updated" && a.Evidence.Any(k=>k.Key!="domain_age") && a.ObservedDomain!=null &&
                !(IPAddress.TryParse(a.Ip,out var ip) && NetUtil.IsPrivate(ip)))
                Offer(new("context",0,"",[],new(),a.TimeMs,a.Process,a.Destination,a.Ip,a.Port,a.Country,a.Owner)
                    {ObservedDomain=a.ObservedDomain});
        };
        return Task.Run(async ()=>{
            try
            {
                await foreach(var s in queue.Reader.ReadAllAsync(stop))
                {
                    try
                    {
                        var age=await LookupAsync(s.ObservedDomain!,settings,stop,client);
                        long now=Database.Now;
                        if(age!=null && Eligible(settings,s.ObservedDomain!) &&
                            Evaluate(s with{TimeMs=now},age,settings.Current.Detectors) is {} signal)
                            engine.Submit(signal);
                    }
                    catch(Exception) { /* Optional, unavailable offline. */ }
                }
            }
            catch(OperationCanceledException){}
        });
    }
    internal static bool Eligible(SettingsStore settings,string host)=>settings.Current is
        {EnableOnlineLookups:true,Feeds.DomainAge:true,Detectors.Enabled:true} &&
        !settings.Current.Detectors.DisabledRules.Contains("domain_age") &&
        !settings.Filter.IsDomainExcluded(host) && !host.EndsWith(".local",StringComparison.OrdinalIgnoreCase);
    internal void Consider(FlowEvent flow)
    {
        if(store==null || !store.Current.Feeds.DomainAge || flow.Domain==null || flow.Internal || flow.ClosureOnly)return;
        var facts=flow.Facts;
        if(facts.NewHost || facts.NewPair || facts.Days<=store.Current.Detectors.RareDays)
            Offer(Signal.From(flow,"context",0,"",new()));
    }
    private void Offer(Signal s)
    {
        if(store==null || s.ObservedDomain is not {} host || !Eligible(store,host))return;
        long now=Database.Now;
        if(pending.TryGetValue(s.Subject,out var until) && until>now)return;
        if(pending.Count>=4096)
        {
            foreach(var pair in pending.Where(x=>x.Value<=now))pending.TryRemove(pair.Key,out _);
            if(pending.Count>=4096)return;
        }
        if(queue.Writer.TryWrite(s))pending[s.Subject]=now+900000;
    }
    internal DomainAge? Cached(string? host,long now)
    {
        if(PublicSuffixList.Current.Registered(host) is not {} domain)return null;
        using var c=db.Open();
        using var q=c.Query("SELECT created_ms,registrar,checked_ms FROM domain_age WHERE registered_domain=$p0 AND checked_ms>$p1",domain,now-30*Database.Day);
        using var r=q.ExecuteReader();
        return r.Read()?new(domain,r.IsDBNull(0)?null:r.GetInt64(0),r[1] as string,r.GetInt64(2)):null;
    }
    internal Signal? Evaluate(Signal s,DomainAge age,DetectorSettings o)
    {
        if(age.Label(s.TimeMs) is not {} text || age.Checked<=s.TimeMs-30*Database.Day)return null;
        int days=age.Days(s.TimeMs),band=Array.FindIndex(o.AgeDays,x=>days<x);
        if(band<0 || band>=o.AgeWeights.Length)return null;
        return new Signal("domain_age",o.AgeWeights[band],text,[text],new(){
            ["domain"]=age.Name,["days"]=days,["registrar"]=age.Registrar,["created_ms"]=age.Created,
            ["checked_ms"]=age.Checked,["source"]="Registry RDAP"
        },s.TimeMs,s.Process,s.Destination,s.Ip,s.Port,s.Country,s.Owner,Baseline:true)
        {ObservedDomain=s.ObservedDomain}.WithSources(AttackIds,References);
    }

    private static async Task<JsonDocument> Get(HttpClient http,Uri uri,CancellationToken ct)
    {
        using var req=new HttpRequestMessage(HttpMethod.Get,uri);
        req.Headers.UserAgent.ParseAdd(Feed.Agent);
        using var res=await http.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,ct);
        if(res.StatusCode==HttpStatusCode.TooManyRequests)
        {
            var retry=res.Headers.RetryAfter;
            throw new FeedFailure("Rate limited",retry?.Delta??(retry?.Date-DateTimeOffset.UtcNow));
        }
        res.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await Feed.Limited(await res.Content.ReadAsStreamAsync(ct),2*1024*1024,ct));
    }
    internal async Task<DomainAge?> LookupAsync(string host,SettingsStore settings,CancellationToken token,HttpClient? client=null)
    {
        if(!Eligible(settings,host) || PublicSuffixList.Current.Registered(host) is not {} domain ||
            !Eligible(settings,domain) || Uri.CheckHostName(domain)!=UriHostNameType.Dns)return null;
        var o=settings.Current.Detectors;
        if(o.Behaviour.UsePopularityList && db.Popularity.Rank(domain)<=o.AgePopularityLimit)return null;
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if(Cached(domain,Database.Now) is {} age)return age;
            if(next>Database.Now+2000)return null;
            if(next>Database.Now)await Task.Delay((int)Math.Max(0,next-Database.Now),token);
            if(!Eligible(settings,host))return null;
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var ct=timeout.Token;
            var http=client??Client;
            if(bootstrapUntil<Database.Now)
            {
                using var doc=await Get(http,new("https://data.iana.org/rdap/dns.json"),ct);
                servers.Clear();
                foreach(var service in doc.RootElement.GetProperty("services").EnumerateArray())
                {
                    foreach(var u in service[1].EnumerateArray())
                    {
                        if(!Uri.TryCreate(u.GetString(),UriKind.Absolute,out var root) ||
                            root.Scheme!="https" || !root.IsDefaultPort || root.UserInfo!="" || root.IsLoopback ||
                            root.HostNameType!=UriHostNameType.Dns)continue;
                        foreach(var t in service[0].EnumerateArray())servers[t.GetString()!]=root;
                        break;
                    }
                }
                if(servers.Count==0)throw new InvalidDataException();
                bootstrapUntil=Database.Now+7*Database.Day;
            }
            if(!servers.TryGetValue(domain.Split('.')[^1],out var server) || !Eligible(settings,host))return null;
            next=Database.Now+2000;
            using var result=await Get(http,new Uri(server.AbsoluteUri.TrimEnd('/')+"/domain/"+domain),ct);
            var data=result.RootElement;
            if(data.TryGetProperty("ldhName",out var returned) &&
               !string.Equals(returned.GetString(),domain,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
            long now=Database.Now;
            long? created=null;
            string? registrar=null;
            if(data.TryGetProperty("events",out var events))
                foreach(var e in events.EnumerateArray())
                    if(e.GetProperty("eventAction").GetString()=="registration")
                        created=Feed.Date(e.GetProperty("eventDate").GetString()!);
            if(created>now || created<0)return null;
            if(data.TryGetProperty("entities",out var entities))
                foreach(var entity in entities.EnumerateArray())
                    if(entity.TryGetProperty("roles",out var roles) && roles.EnumerateArray().Any(x=>x.GetString()=="registrar")
                       && entity.TryGetProperty("vcardArray",out var card))
                        foreach(var field in card[1].EnumerateArray())
                            if(field[0].GetString()=="fn" && field[3].GetString() is {Length:>0 and <=120} name && !name.Any(char.IsControl))
                                registrar=name;
            failures=0;
            using var c=db.Open();
            c.Exec("INSERT OR REPLACE INTO domain_age VALUES($p0,$p1,$p2,$p3)",domain,created,registrar,now);
            if(created!=null)db.Remember(domain,"RDAP",created.Value/1000);
            return new(domain,created,registrar,now);
        }
        catch(Exception ex)
        {
            next=Database.Now+(long)Math.Max(30000*Math.Pow(2,Math.Min(7,failures++)),
                (ex as FeedFailure)?.RetryAfter?.TotalMilliseconds??0);
            return null;
        }
        finally{gate.Release();}
    }
}
