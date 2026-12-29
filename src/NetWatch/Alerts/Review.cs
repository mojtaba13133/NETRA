using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Alerts;

internal sealed class ReviewPair(FlowEvent flow)
{
    internal FlowEvent Flow=>flow;
    internal CatalogEntry? Entry;
    internal bool RetryProof;
    internal long NextProof;
    internal FlowEvent? VerifiedFlow;
    internal bool Matched,NeedsReview,RequireHash;
    internal string? Choice;
    internal string? InitialChoice;
    internal bool InitialHash;
    internal long Bytes,Count;
    internal int PeriodScore;
    internal double Interval;
    internal readonly HashSet<string> Reasons=[];
    internal string Host=>flow.Domain??flow.RemoteIp;
    internal string Key=>flow.Process.ImageKey+"|"+flow.Destination;
    internal string Label=>flow.Process.Name+"   →   "+Host;
    internal bool CanTrustHash=>flow.Process.Sha256 is {Length:64} h && h.All(Uri.IsHexDigit);
    internal string Caption=>$"{flow.Process.Signer??flow.Process.Signature}   ·   {Count:N0} flows   ·   {Bytes/1024d:N1} KiB";
    internal TrustDecision? Decision(long? expires)
    {
        if(Choice==null || Choice=="trusted" && (NeedsReview || RequireHash) && !CanTrustHash)return null;
        return new(flow.Process.ImageKey,Host,Choice,
            Choice=="trusted" && Matched && !NeedsReview && !RequireHash?Entry?.Id:null,
            Choice=="trusted" && (NeedsReview || RequireHash)?flow.Process.Sha256:null,expires,"Trust review");
    }
}
internal record ReviewSession(LearningState Window,ReviewPair[] Pairs,long Through)
{
    internal VendorPreference[] Vendors { get; init; } = [];
    internal IEnumerable<TrustDecision> VendorChanges(long? expiry) =>
        Vendors.Select(v => v.Change(expiry)).OfType<TrustDecision>();
    internal IEnumerable<TrustDecision> Changes(long? expiry) =>
        VendorChanges(expiry).Concat(Pairs.Where(p => p.InitialChoice != p.Choice || p.InitialHash != p.RequireHash)
            .Select(p => p.Decision(expiry)).OfType<TrustDecision>());
    public int Days=>Math.Max(1,(int)Math.Ceiling((Through-Window.Start)/86400000d));
    public int Risks=>Pairs.Count(x=>x.NeedsReview);
    public int Automatic=>Vendors.Count(v=>v.Enabled);
    public long Flows=>Pairs.Sum(x=>x.Count);
}
internal record Projection(int[] Tiers,int Notifications,Dictionary<string,int> ByDetector)
{
    public int Alerts=>Tiers[2]+Tiers[3];
}

internal sealed partial class AlertEngine
{
    // Remaining groups are evaluated at the end of learning, including a
    // short final batch. Stronger findings from earlier windows take priority.
    internal static void ScreenIntervals(SqliteConnection c,LearningState state,DetectorSettings o)
    {
        if(!o.Enabled || !o.Behaviour.Enabled || !o.Behaviour.Beacon.Enabled || o.DisabledRules.Contains("beacon"))return;
        var policy=new BehaviourPolicy(()=>o);
        var b=o.Behaviour.Beacon;
        using var q=c.Query("""
            SELECT image_key,dest_key,ts_start_ms,bytes_sent,bytes_recv,remote_port,domain
            FROM flow_events WHERE ts_start_ms BETWEEN $p0 AND $p1 AND is_internal=0 AND inbound=0
            ORDER BY image_key,dest_key,ts_start_ms
            """,Math.Max(state.Start,state.End-b.LongHours*Database.Hour),state.End);
        var results=new List<(string image,string dest,double period,int score)>();
        using(var reader=q.ExecuteReader())
        {
            string image="",dest="";
            List<Pulse> samples=[];
            void Evaluate()
            {
                if(samples.Count<Math.Min(b.Minimum,b.SlowMinimum))return;
                var best=new[]{b.ShortHours,b.LongHours}.Select(hours=>BeaconDetector.Score(
                    samples.Where(f=>f.Time>=state.End-hours*Database.Hour).ToArray(),state.End,hours,b))
                    .OfType<Pattern>().Where(x=>x.Weight>0).MaxBy(x=>x.Score);
                if(best!=null)results.Add((image,dest,best.Timing.Median,best.Score));
            }
            while(reader.Read())
            {
                if(reader.IsDBNull(0)||reader.IsDBNull(1))continue;
                var key=reader.GetString(0);
                var target=reader.GetString(1);
                var domain=reader[6] as string??target;
                if(policy.Allow.Ports.Contains(reader.GetInt32(5)) || policy.Allow.ImageKeys.Contains(key,StringComparer.OrdinalIgnoreCase)
                    || policy.Allow.Domains.Any(x=>domain.Equals(x,StringComparison.OrdinalIgnoreCase) || domain.EndsWith("."+x,StringComparison.OrdinalIgnoreCase)))continue;
                if(key!=image || dest!=target){Evaluate();image=key;dest=target;samples.Clear();}
                samples.Add(new(reader.GetInt64(2),reader.GetInt64(3),reader.GetInt64(4)));
            }
            Evaluate();
        }
        foreach(var (image,dest,period,score) in results)
        {
            bool reject=score>=o.PeriodReviewScore;
            c.Exec("""
                INSERT OR IGNORE INTO review_items(kind,subject_key,facts_json,status) VALUES('periodic',$p0,$p1,$p2)
                """,image+"|"+dest,JsonSerializer.Serialize(new{period,score}),reject?"needs_review":"pending");
            if(reject)c.Exec("UPDATE seen_pairs SET needs_review=1 WHERE image_key=$p0 AND dest_key=$p1",image,dest);
        }
    }

    internal ReviewSession Review(long now)
    {
        var state=State(now);
        var end=Math.Min(state.End,now);
        var o=options();
        using var c=db.Display();
        var pairs=new Dictionary<(string,string,string?),ReviewPair>();
        var rejected=new HashSet<string>();
        using(var q=c.Query("SELECT image_key,dest_key FROM seen_pairs WHERE needs_review=1"))
        using(var r=q.ExecuteReader())while(r.Read())rejected.Add(r.GetString(0)+"|"+r.GetString(1));
        foreach(var f in db.Flows(state.Start,end,null,null,true))
        {
            if(f.Internal)continue;
            var key=(f.Process.ImageKey,f.Domain??f.RemoteIp,f.Process.Sha256);
            if(!pairs.TryGetValue(key,out var p))
            {
                p=pairs[key]=new(f);
                p.RetryProof = o.TrustCatalog && f.Domain != null &&
                    Trust.Active.FindHost(VendorServices.Host(f.Domain)) != null;
                p.NeedsReview=rejected.Contains(p.Key);
                if(f.Process.Signature is "Invalid" or "Unsigned" or "Revoked")p.Reasons.Add("Signature · "+f.Process.Signature);
                if(ProcessRules.Writable(f.Process.Path))p.Reasons.Add("User-writable path");
            }
            // The first retained flow may predate the first retained DNS answer.
            // Limit retries for a busy destination with no provable ownership.
            if (p.RetryProof && f.TimeMs >= p.NextProof)
            {
                p.NextProof = f.TimeMs + 60000;
                p.Entry = Trust.Active.Match(c,Signal.From(f,"first_seen",0,"",new()),o.DnsProofMinutes);
                if (p.Entry != null)
                {
                    p.RetryProof = false;
                    p.VerifiedFlow = f;
                    p.Matched = p.Entry.Tenancy != "dual_use" && p.Entry.Accepts(f.Process);
                    if (!p.Matched && !VendorServices.Official(p.Entry,VendorServices.Host(p.Host)))
                        p.Reasons.Add(p.Entry.Tenancy=="dual_use" ? "Dual-use service" : "Shared service used by another application");
                }
            }
            p.Count++;
            p.Bytes+=f.Sent+f.Received;
        }
        var groups=pairs.Values.ToLookup(x=>x.Key);
        using(var q=c.Query("SELECT kind,subject_key,facts_json,status FROM review_items"))
        using(var r=q.ExecuteReader())while(r.Read())
        {
            foreach(var p in groups[r.GetString(1)])
            {
                if(r.GetString(0)=="periodic")
                {
                    using var data=JsonDocument.Parse(r.GetString(2));
                    p.Interval=data.RootElement.GetProperty("period").GetDouble();
                    p.PeriodScore=data.RootElement.GetProperty("score").GetInt32();
                    if(p.PeriodScore>=o.PeriodReviewScore)p.Reasons.Add($"Repeated intervals · {p.Interval:N1} s · score {p.PeriodScore}");
                }
                else if(JsonSerializer.Deserialize<Signal>(r.GetString(2)) is { } s)p.Reasons.Add(s.Title);
                if(r.GetString(3)=="needs_review")p.NeedsReview=true;
            }
        }
        var saved=Trust.Profile(now).Where(d => d.Detector == null).GroupBy(d=>d.Scope).ToDictionary(g=>g.Key,g=>g.Last());
        foreach(var p in pairs.Values)
        {
            if(p.Matched && !p.NeedsReview)p.Choice="trusted";
            if(saved.TryGetValue(p.Flow.Process.ImageKey+"|"+p.Host,out var choice) ||
                saved.TryGetValue("sha256:"+p.Flow.Process.Sha256?.ToUpperInvariant()+"|"+p.Host,out choice))
                {p.Choice=choice.Decision;p.RequireHash=choice.Hash!=null;}
            p.InitialChoice = p.Choice;
            p.InitialHash = p.RequireHash;
        }
        var rows = pairs.Values.OrderByDescending(x=>x.NeedsReview).ThenBy(x=>x.Host).ToArray();
        return new(state,rows,end) { Vendors = VendorPreference.Create(rows, saved) };
    }

    // Replay into a separate SQLite store. No ETW, outbound lookups, firewall,
    // command execution or external export in this path.
    internal Projection Preview(ReviewSession review,int sensitivity,long? expiry)
    {
        var local=options().Copy();
        local.LearningMode=false;
        local.Export=new();
        local.Sensitivity=sensitivity;
        var path=Path.Combine(Path.GetDirectoryName(db.DbPath)!,"preview-"+Guid.NewGuid().ToString("N")+".db");
        var tmp=new Database(path);
        try
        {
            tmp.Initialize();
            var engine=new AlertEngine(tmp,()=>local);
            using(var src=db.Open())
            using(var dst=tmp.Open())
            using(var cmd=src.Query("SELECT version,body,manifest,signature FROM trust_catalog ORDER BY version DESC LIMIT 1"))
            using(var reader=cmd.ExecuteReader())
                if(reader.Read())dst.Exec("INSERT INTO trust_catalog VALUES($p0,$p1,$p2,$p3)",reader[0],reader[1],reader[2],reader[3]);
            int notifications=0;
            engine.Changed+=(_,n)=>{if(n)notifications++;};
            var start=review.Window.Start;
            var end=review.Through;
            engine.Trust.SaveAll(Trust.Profile(Database.Now).Concat(review.Changes(expiry)),"wizard",start);
            foreach(var batch in db.Dns(start,end,true).Chunk(500))tmp.StoreEvents([],batch);
            // Use the original minute deltas for retained data. Assigning all
            // bytes to the first minute would move long uploads into the past.
            bool minuteHistory=false;
            if(local.Behaviour is {Enabled:true,Upload.Enabled:true})
            {
                using var c=tmp.Open();
                foreach(var batch in db.Transfers(start,end).Chunk(500))
                {
                    using var tx=c.BeginTransaction();
                    var instances=new Dictionary<ProcessContext,long>();
                    Database.RecordMinutes(c,batch,(p,time)=>
                    {
                        if(!instances.TryGetValue(p,out long id))instances[p]=id=Database.RecordProcess(c,p,time);
                        return id;
                    });
                    tx.Commit();minuteHistory=true;
                }
            }
            var rules=new ProcessRules(()=>local);
            var policy=new BehaviourPolicy(()=>local,tmp,active:()=>Trust.Active,ranking:db.Popularity);
            IStreamingDetector[] streaming=[new FanoutDetector(policy),new LateralDetector(policy),new ResolverDetector(policy,true)];
            var behaviour=new BehaviourBatch(policy);
            using(var src=db.Open())
            using(var dst=tmp.Open())
            using(var tx=dst.BeginTransaction())
            {
                foreach(string table in new[]{"ip_info","ip_network","observations","staging_events"})
                {
                    using var cmd=src.Query("SELECT * FROM "+table);
                    using var r=cmd.ExecuteReader();
                    var tags=string.Join(",",Enumerable.Range(0,r.FieldCount).Select(i=>"$p"+i));
                    while(r.Read())
                    {
                        var values=new object[r.FieldCount];r.GetValues(values);
                        dst.Exec("INSERT OR REPLACE INTO "+table+" VALUES("+tags+")",values);
                    }
                }
                tx.Commit();
            }
            var baseline=new FirstSeenDetector(()=>local);
            // Preserve dated reputation and health facts without contacting providers.
            var recorded=List(int.MaxValue,start,end).Where(x=>x.Learning).SelectMany(a=>a.Evidence
                .Where(e=>e.Key is "vt_hash" or "vt_destination" or "DROP" || e.Value?["external"]?.GetValue<bool>()==true && e.Key!="R-MASQ")
                .Select(e=>new Signal(e.Key,e.Value!["original_weight"]?.GetValue<int>()??0,a.Title,a.Reasons,e.Value.AsObject(),
                    e.Value["time_ms"]!.GetValue<long>(),a.Process,a.Destination,a.Ip,a.Port,Ioc:e.Key=="DROP" || e.Value["source"]!=null)
                {ObservedDomain=a.ObservedDomain})).OrderBy(s=>s.TimeMs).ToArray();
            var minutes=new SortedSet<long>();
            if(local.Behaviour.Enabled)
            {
                using var c=tmp.Open();
                using var q=c.Query("SELECT ts_ms/60000 FROM dns_events UNION SELECT minute_ms/60000 FROM traffic_minutes");
                using var r=q.ExecuteReader();
                while(r.Read())minutes.Add(r.GetInt64(0));
            }
            int idx=0;
            void Advance(long through,bool final=false)
            {
                while(minutes.Count>0 && minutes.Min<through)
                {
                    long minute=minutes.Min;
                    minutes.Remove(minute);
                    long at=Math.Min(end,minute*60000+59999);
                    while(idx<recorded.Length && recorded[idx].TimeMs<=at)engine.Submit(recorded[idx++]);
                    foreach(var s in behaviour.Run(at,tmp,final && minutes.Count==0))engine.Submit(s);
                }
            }
            foreach(var batch in db.Flows(start,end,null,null,true).Chunk(500))
                foreach(var f in tmp.StoreEvents(batch,[],includeMinutes:!minuteHistory))
                {
                    if(local.Behaviour.Enabled)
                    {
                        Advance(f.TimeMs/60000);
                        minutes.Add(f.TimeMs/60000);
                        minutes.Add(Math.Min(end,f.LastMs)/60000);
                    }
                    while(idx<recorded.Length && recorded[idx].TimeMs<=f.TimeMs)engine.Submit(recorded[idx++]);
                    if(!f.Internal && local.TrustCatalog && local.AbusedServiceWeight>0 && engine.Trust.Active.IsShared(f.Domain))
                        engine.Submit(SharedService.SignalFor(f,local));
                    foreach(var s in rules.Evaluate(f).Concat(baseline.Evaluate(f)))engine.Submit(s);
                    foreach(var detector in streaming)foreach(var s in detector.Evaluate(f))engine.Submit(s);
                }
            Advance(long.MaxValue,true);
            while(idx<recorded.Length)engine.Submit(recorded[idx++]);
            var rows=engine.List(int.MaxValue);
            return new(Enumerable.Range(0,4).Select(t=>rows.Count(a=>a.Tier==t)).ToArray(),notifications,
                rows.SelectMany(a=>a.Evidence.Select(e=>e.Key)).GroupBy(x=>x).ToDictionary(g=>g.Key,g=>g.Count()));
        }
        finally
        {
            using(var c=tmp.Open())SqliteConnection.ClearPool(c);
            foreach(var ext in new[]{"","-shm","-wal","-journal"})File.Delete(path+ext);
        }
    }
}
