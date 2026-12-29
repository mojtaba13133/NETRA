using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using NetWatch.Detect;
using NetWatch.Data;
using Microsoft.Data.Sqlite;

namespace NetWatch.Alerts;

internal static class EvidencePolicy
{
    internal static bool External(Signal s,DetectorSettings o) => s.Detector switch
    {
        "vt_destination" => (s.Evidence["malicious"]?.GetValue<int>()??0)>=Math.Max(1,o.VtLevels[2]),
        "vt_hash" => (s.Evidence["malicious"]?.GetValue<int>()??0)>=Math.Max(1,o.HashPositiveMin),
        "R-MASQ" => s.Evidence["verified_masquerade"]?.GetValue<bool>()==true,
        _ => s.Ioc && !string.IsNullOrWhiteSpace(s.Evidence["source"]?.ToString()) &&
            DateTimeOffset.TryParse(s.Evidence["date"]?.ToString(),out _)
    };

    // Both the service and the desktop can run from different installation paths.
    // A name, publisher string or parent PID alone must never establish identity.
    internal static readonly string InstalledPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"NETRA","NETRA.exe");
    private static readonly Lazy<string?> MonitorHash=new(()=>
    {
        if(Environment.ProcessPath is not {} path || !Path.GetFileName(path).Equals("NETRA.exe",StringComparison.OrdinalIgnoreCase))return null;
        try
        {
            // .NET's native apphost does not contain the managed application.
            using var local=File.OpenRead(typeof(EvidencePolicy).Assembly.Location);
            using var installed=File.OpenRead(Path.ChangeExtension(InstalledPath,".dll"));
            if(!SHA256.HashData(local).SequenceEqual(SHA256.HashData(installed)))return null;
            using var file=File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(file));
        }
        catch(IOException){return null;}
        catch(UnauthorizedAccessException){return null;}
    });

    internal static bool IsMonitorLookup(Signal signal,string? monitorHash=null) =>
        signal.Detector=="beacon" && signal.Port==443 &&
        signal.ObservedDomain is "www.virustotal.com" or "ipwho.is" &&
        signal.Process.Path.Equals(InstalledPath,StringComparison.OrdinalIgnoreCase) &&
        signal.Process.Sha256 is {Length:64} hash &&
        hash.Equals(monitorHash??MonitorHash.Value,StringComparison.OrdinalIgnoreCase);

    // Older versions emitted "first_seen" again on every pending review. Keep
    // the original journal, but don't carry stale novelty into a fresh decision.
    internal static bool RepeatedFirstContact(long firstObservation,long signalTime)=>
        firstObservation>0 && signalTime-firstObservation>60000;

    // These observations remain in the evidence and score. None independently
    // confirms a second mechanism. Missing DNS is different from a mismatch.
    private static bool ContextOnly(string detector,JsonNode item)=>detector switch
    {
        "vt_destination" => item["malicious"]?.GetValue<int>() is 0 or 1,
        "abused_service" or "tls_recent" => true,
        "tls_sni" => string.IsNullOrWhiteSpace(item["expected"]?.ToString()),
        "dns_tunnel" => item["suspicion_score"]?.GetValue<int>()==1,
        "beacon" => item["monitor_lookup"]?.GetValue<bool>()==true,
        _ => false
    };

    internal static (int Tier,string[] Families) Grade(JsonObject factors,int score,DetectorSettings options)
    {
        HashSet<string> families=[];
        HashSet<string> independent=[];
        // A class-C script host already receives the rarity bonus for zero
        // prior days. A new pair with an otherwise familiar destination is
        // the same observation, unless there is additional process evidence.
        bool repeatedRarity=factors["R-LOLBIN-C"]?["prior_days"]?.GetValue<int>()==0 &&
            factors["first_seen"]?["factors"] is JsonArray {Count:1} flags && flags[0]?.ToString()=="first_seen" &&
            !factors.Any(k=>k.Key!="R-LOLBIN-C" && k.Value?["family"]?.ToString()=="process_context" &&
                k.Value?["weight"]?.GetValue<int>()>0);
        bool verified=false;
        foreach(var (detector,item) in factors)
        {
            if(item==null || (item["weight"]?.GetValue<int>()??0)<=0)continue;
            item.AsObject().Remove("context_only");
            var family=item["family"]?.ToString()??"behaviour";
            families.Add(family);
            if(item["verified"]?.GetValue<bool>()==true)verified=true;
            else if(ContextOnly(detector,item) || detector=="first_seen" && repeatedRarity)item["context_only"]=true;
            else independent.Add(family);
        }
        int tier=verified?3:independent.Count>=2?2:score>=options.SeverityThresholds[0]?1:0;
        return (tier,families.Order().ToArray());
    }
    internal static string Verdict(int tier,bool learning)=>learning?"Observed during learning — not evaluated.":tier switch
    {
        3=>"Confirmed indicator. Verify the evidence and its context.",
        2=>"Suspicious activity across independent detector families.",
        1=>"Unusual activity without independent corroboration.",
        _=>"Observed activity with limited evidence."
    };

    internal static string Day(long time)=>DateTimeOffset.FromUnixTimeMilliseconds(time).LocalDateTime.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture);
    internal static bool Reserve(SqliteConnection c,long now,DetectorSettings o,bool digest=false)
    {
        var local=DateTimeOffset.FromUnixTimeMilliseconds(now).LocalDateTime;
        var h=local.Hour;
        bool quiet=o.QuietStart<o.QuietEnd?h>=o.QuietStart && h<o.QuietEnd:h>=o.QuietStart || h<o.QuietEnd;
        if(!o.Enabled || !o.Notifications || o.DoNotDisturb || o.ToastBudget<=0 || quiet && o.QuietStart!=o.QuietEnd)return false;
        if(digest && (!o.DailyDigest || 60*h+local.Minute<60*o.DigestHour+o.DigestMinute))return false;
        return c.Exec("""
            INSERT INTO interruptions(day,count,digest) VALUES($p0,1,$p1)
            ON CONFLICT(day) DO UPDATE SET count=count+1,digest=max(digest,excluded.digest)
            WHERE count<$p2 AND (excluded.digest=0 OR digest=0)
            """,Day(now),digest,o.ToastBudget)==1;
    }
}

internal record LearningState(long Start,long End,string Status,long RampUntil)
{
    internal bool Learning=>Status=="learning";
    internal bool Pending=>Status=="review";
    internal bool Ramping(long now)=>Status=="ramp" && now<RampUntil;
    internal int Days=>Math.Max(1,(int)Math.Ceiling((End-Start)/86400000d));
    internal int Remaining(long now)=>Learning?Math.Clamp((int)Math.Ceiling((End-now)/86400000d),0,Days):0;
    internal string Caption(long now)=>Learning?$"Learning  ·  day {Math.Min(Days,Days-Remaining(now)+1)} / {Days}":
        Pending?"Review ready":Ramping(now)?$"Ramp-up  ·  {Math.Ceiling((RampUntil-now)/3600000d)} h left":"Monitoring";
}

internal sealed partial class AlertEngine
{
    internal TrustService Trust {get;}=new(db,options);
    internal LearningState State(long now)
    {
        using var c=db.Open();
        return State(c,now);
    }
    private LearningState State(SqliteConnection c,long now)
    {
        var o=options();
        LearningState? current=null;
        using(var q=c.Query("SELECT start_ms,end_ms,status,ramp_until FROM learning_state WHERE id=1"))
        using(var r=q.ExecuteReader())
            if(r.Read())current=new(r.GetInt64(0),r.GetInt64(1),r.GetString(2),r.GetInt64(3));
        if(!o.LearningMode)return new(current?.Start??now,now,"monitoring",0);
        if(current==null)
        {
            long start=c.Number("SELECT coalesce((SELECT CAST(value AS INTEGER) FROM meta WHERE key='learning_start'),$p0)",now);
            current=new(start,start+Math.Clamp(o.LearningDays,3,365)*Day,"learning",0);
            c.Exec("INSERT OR IGNORE INTO learning_state VALUES(1,$p0,$p1,'learning',0,0)",start,current.End);
        }
        if(current.Learning && now>=current.End)
        {
            ScreenIntervals(c,current,o);
            current=o.ReviewWizard?current with{Status="review"}:
                current with{Status="ramp",RampUntil=current.End+o.RampHours*3600000L};
            c.Exec("UPDATE learning_state SET status=$p0,ramp_until=$p1 WHERE id=1 AND status='learning'",current.Status,current.RampUntil);
        }
        if(current.Status=="ramp" && now>=current.RampUntil)
        {
            c.Exec("UPDATE learning_state SET status='monitoring' WHERE id=1 AND status='ramp' AND ramp_until<=$p0",now);
            current=current with{Status="monitoring"};
        }
        return current;
    }
    public int LearningLeft(long now)=>State(now).Remaining(now);
    public void Reset(long now)
    {
        db.SetMeta("learning_start",now.ToString());
        db.ResetBaseline();
        State(now);
        db.Audit("baseline reset",null,now);
        db.SetMeta(Monitoring.DailyChecker.AlertActiveKey,"");
    }
    internal void ChangeLearning(long now,int extraDays)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        if(State(c,now).Learning)
        {
            if(extraDays==0)c.Exec("UPDATE learning_state SET end_ms=$p0 WHERE id=1",now);
            else if(extraDays is >0 and <=365)c.Exec("UPDATE learning_state SET end_ms=end_ms+$p0,extended_days=extended_days+$p1 WHERE id=1",extraDays*Day,extraDays);
            else throw new ArgumentOutOfRangeException(nameof(extraDays));
            Database.Audit(c,"change learning window",now,extraDays);
        }
        tx.Commit();
    }
    internal void Finish(long now,IEnumerable<TrustDecision> decisions,bool skip=false)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        var state=State(c,now);
        if(!skip)foreach(var d in decisions)
        {
            TrustService.Save(c,d,now,"wizard");
            if (d.Entry == VendorServices.Switch) continue;
            c.Exec("UPDATE review_items SET status=$p0 WHERE subject_key=$p1",d.Decision,d.Image+"|"+d.Destination);
        }
        if(state.Pending)c.Exec("UPDATE learning_state SET status='ramp',ramp_until=$p0 WHERE id=1",now+options().RampHours*3600000L);
        Database.Audit(c,skip?"skip review":"finish review",state.Status,now);
        tx.Commit();
    }
    internal static void Quarantine(SqliteConnection c,Signal s)
    {
        if(s.Destination==null)return;
        c.Exec("UPDATE seen_pairs SET needs_review=1 WHERE image_key=$p0 AND dest_key=$p1",s.Process.ImageKey,s.Destination);
        c.Exec("""
            INSERT INTO review_items(kind,subject_key,facts_json,status) VALUES('risk',$p0,$p1,'needs_review')
            ON CONFLICT(kind,subject_key) DO UPDATE SET facts_json=excluded.facts_json,status='needs_review'
            """,s.Process.ImageKey+"|"+s.Destination,System.Text.Json.JsonSerializer.Serialize(s));
    }
}
