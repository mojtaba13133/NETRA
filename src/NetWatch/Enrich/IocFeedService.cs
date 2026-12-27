using System.IO;
using System.Net;
using System.Net.Http;
using Microsoft.Data.Sqlite;
using NetWatch.Data;

namespace NetWatch.Enrich;

internal record FeedStatus(string Source,long Updated=0,long Next=0,int Failures=0,string? Error=null,
    string? Etag=null,string? Modified=null,string? Endpoint=null,long Count=0);

// Readers only see complete generations. Prefix lookups are bounded by address width,
// independent of feed size. The source remains part of each match for attribution.
internal sealed class IocIndex
{
    private readonly Dictionary<(string,string,int?),List<IocEntry>> rows=[];
    private readonly HashSet<int> prefixes=[];
    internal bool Empty=>rows.Count==0;
    internal void Add(IocEntry e)
    {
        if(e.Type=="cidr")prefixes.Add(IPNetwork.Parse(e.Value).PrefixLength);
        var key=(e.Type,e.Value,e.Port);
        if(!rows.TryGetValue(key,out var list))rows[key]=list=[];
        list.Add(e);
    }
    private IEnumerable<IocEntry> Find(string type,string value,int? port=null)=>
        rows.TryGetValue((type,value,port),out var list)?list:[];
    internal IEnumerable<IocEntry> Address(string ip,int port)
    {
        foreach(var e in Find("ip",ip))yield return e;
        foreach(var e in Find("ip",ip,port))yield return e;
        foreach(var e in Find("url",ip))yield return e;
        if(prefixes.Count==0 || !IPAddress.TryParse(ip,out var address))yield break;
        foreach(int length in prefixes)
        {
            var bytes=address.GetAddressBytes();
            if(length>bytes.Length*8)continue;
            for(int i=length/8;i<bytes.Length;i++)
                bytes[i]&=(byte)(255<<(8-Math.Clamp(length-i*8,0,8)));
            foreach(var e in Find("cidr",new IPAddress(bytes)+"/"+length))yield return e;
        }
    }
    internal IEnumerable<IocEntry> Domain(string host)
    {
        foreach(var e in Find("url",host))yield return e;
        for(string name=host;;)
        {
            int dot=name.IndexOf('.');
            if(dot<0)yield break;
            foreach(var e in Find("domain",name))yield return e;
            name=name[(dot+1)..];
        }
    }
}

internal sealed class IocFeedService(Database db)
{
    internal static readonly IFeed[] Remote=[new FeodoFeed(),new ThreatFoxFeed(),new UrlhausFeed(),new TorFeed()];
    private static readonly HttpClient Client=new(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false});
    private readonly SemaphoreSlim writer=new(1);
    private volatile IocIndex index=new();
    private volatile Settings current=new();
    internal IocIndex Index=>index;
    internal Task Ready {get;private set;}=Task.CompletedTask;
    private static bool Active(Settings s,string name)=>s.CachedKeyedFeeds && (name=="ThreatFox" && s.Feeds.ThreatFox || name=="URLhaus" && s.Feeds.Urlhaus) || s.Feeds.Active(name,s.FeedKey);
    internal bool Enabled(string name)=>Active(current,name);
    internal void Configure(Settings settings)
    {
        Interlocked.Exchange(ref nextCheck,0);
        var old=current;
        current=settings;
        if(Remote.Select(f=>f.Name).Append("Local").Any(n=>Active(old,n)!=Enabled(n)))
            Ready=Task.Run(async ()=>{
                await writer.WaitAsync();
                try { Reload(); }
                catch(Exception){db.Health("warning","Could not load the offline indicator cache");}
                finally {writer.Release();}
            });
    }
    internal FeedStatus Status(string source,long now)
    {
        using var c=db.Open();
        long count=c.Number("SELECT count(*) FROM ioc_entries WHERE source=$p0 AND (expires_ms IS NULL OR expires_ms>$p1)",source,now);
        using var q=c.Query("SELECT updated_ms,next_ms,failures,error,etag,modified,endpoint FROM feed_status WHERE source=$p0",source);
        using var r=q.ExecuteReader();
        string? Read(int i)=>r.IsDBNull(i)?null:r.GetString(i);
        return r.Read()?new(source,r.GetInt64(0),r.GetInt64(1),r.GetInt32(2),Read(3),Read(4),Read(5),Read(6),count):new(source,Count:count);
    }
    internal void Reload()
    {
        var next=new IocIndex();
        using var c=db.Open();
        foreach(var name in Remote.Select(f=>f.Name).Append("Local").Where(Enabled))
        {
            using var q=c.Query("SELECT type,value,port,tag,confidence,added_ms,expires_ms,link FROM ioc_entries WHERE source=$p0",name);
            using var r=q.ExecuteReader();
            while(r.Read())next.Add(new(r.GetString(0),r.GetString(1),r.IsDBNull(2)?null:r.GetInt32(2),
                name,r.GetString(3),r.GetInt32(4),r.GetInt64(5),r.IsDBNull(6)?null:r.GetInt64(6),r.IsDBNull(7)?null:r.GetString(7)));
        }
        index=next;
    }
    private static void Save(SqliteConnection c,FeedStatus s)=>c.Exec(
        "INSERT OR REPLACE INTO feed_status VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7)",
        s.Source,s.Updated,s.Next,s.Failures,s.Error,s.Etag,s.Modified,s.Endpoint);

    private int Store(FeedStatus status,List<IocEntry>? items,CancellationToken token)
    {
        string source=status.Source;
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        if(items!=null)
        {
            if(source!="Local")c.Exec("DELETE FROM ioc_entries WHERE source=$p0",source);
            using var insert=c.Query("INSERT OR REPLACE INTO ioc_entries VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8)",new object?[9]);
            insert.Prepare();
            foreach(var e in items.OrderBy(i=>i.Added))
            {
                token.ThrowIfCancellationRequested();
                object?[] values=[e.Type,e.Value,e.Port,e.Source,e.Tag,e.Confidence,e.Added,e.Expires,e.Link];
                for(int i=0;i<values.Length;i++)insert.Parameters[i].Value=values[i]??DBNull.Value;
                insert.ExecuteNonQuery();
            }
            if(source=="Local")Database.Audit(c,"import indicators",null,new{count=items.Count});
        }
        else if(source!="ThreatFox")
            c.Exec("UPDATE ioc_entries SET expires_ms=$p1 WHERE source=$p0",source,
                status.Updated+(source=="Tor"?1:2)*86400000L);
        int purged=c.Exec("DELETE FROM ioc_entries WHERE source=$p0 AND expires_ms<=$p1",source,status.Updated);
        Save(c,status);
        tx.Commit();
        if(items!=null || source!="ThreatFox" || purged>0)Reload();
        return items?.Count??0;
    }
    internal async Task<int> ImportAsync(string text,long now)
    {
        if(text.Length>8*1024*1024)throw new InvalidDataException();
        var rows=await Task.Run(()=>new LocalFeed().Read(text,now).ToList()).ConfigureAwait(false);
        if(rows.Count==0)throw new InvalidDataException();
        await writer.WaitAsync().ConfigureAwait(false);
        try{return Store(new("Local",now),rows,default);}
        finally{writer.Release();}
    }
    internal async Task ClearAsync(string name)
    {
        await writer.WaitAsync().ConfigureAwait(false);
        try
        {
            using var c=db.Open();
            using var tx=c.BeginTransaction();
            int removed=c.Exec("DELETE FROM ioc_entries WHERE source=$p0",name);
            // Clearing must not bypass a server's Retry-After.
            c.Exec("UPDATE feed_status SET updated_ms=0,etag=NULL,modified=NULL WHERE source=$p0",name);
            Database.Audit(c,"clear indicators",new{name,removed},null);
            tx.Commit();
            Reload();
        }
        finally{writer.Release();}
    }

    private long nextCheck;
    internal async Task RefreshAsync(CancellationToken token,string? requested=null,HttpClient? http=null,long? time=null)
    {
        long now=time??Database.Now;
        if(requested==null && (now<Interlocked.Read(ref nextCheck) || !Remote.Any(f=>Enabled(f.Name))))return;
        if(!await writer.WaitAsync(requested==null?0:-1,token).ConfigureAwait(false))return;
        try
        {
            long next=now+3600000;
            foreach(var f in Remote.Where(f=>Enabled(f.Name) && (requested==null || requested==f.Name)))
            {
                var state=Status(f.Name,now);
                if(state.Updated>now)continue;
                if(state.Next>now && (state.Failures>0 || requested==null &&
                    state.Endpoint==current.Feeds.Endpoint(f.Name) && state.Updated>0 &&
                    now-state.Updated<Math.Clamp(current.Feeds.Hours,1,24)*3600000L)){next=Math.Min(next,state.Next);continue;}
                var s=current;
                var endpoint=s.Feeds.Endpoint(f.Name);
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(90));
                try
                {
                    var response=await f.FetchAsync(http??Client,state,endpoint,s.FeedKey,now,timeout.Token).ConfigureAwait(false);
                    var items=response.Entries?.ToList();
                    if(!Enabled(f.Name) || current.Feeds.Endpoint(f.Name)!=endpoint || current.FeedKey!=s.FeedKey)continue;
                    Store(new(f.Name,now,now+Math.Clamp(s.Feeds.Hours,1,24)*3600000L,0,null,
                        response.Etag,response.Modified,endpoint),items,timeout.Token);
                }
                catch(Exception ex)
                {
                    if(token.IsCancellationRequested)return;
                    var failure=ex as FeedFailure;
                    var delay=Math.Max(Math.Pow(2,Math.Min(8,state.Failures))*300000,
                        failure?.RetryAfter?.TotalMilliseconds??0);
                    next=Math.Min(next,now+(long)delay);
                    string reason=failure?.Message??(ex is HttpRequestException or OperationCanceledException?"Network unavailable":"Invalid or incomplete feed");
                    using var c=db.Open();
                    Save(c,state with{Failures=state.Failures+1,Next=now+(long)delay,Error=reason});
                    db.Health("warning",f.Name+" · "+reason+" · retry scheduled");
                }
            }
            if(requested==null)Interlocked.Exchange(ref nextCheck,next);
        }
        finally {writer.Release();}
    }
    internal void Schedule(CancellationToken token)
    {
        _=Task.Run(async ()=>{
            try{await RefreshAsync(token);}
            catch(OperationCanceledException){}
            catch(Exception){db.Health("warning","Indicator update unavailable");}
        });
    }
}
