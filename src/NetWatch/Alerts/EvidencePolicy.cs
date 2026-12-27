using System.Globalization;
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

    internal static (int Tier,string[] Families) Grade(JsonObject factors,int score,DetectorSettings options)
    {
        var items=factors.Where(k=>(k.Value?["weight"]?.GetValue<int>()??0)>0).Select(k=>k.Value!).ToArray();
        var families=items.Select(x=>x["family"]?.ToString()??"behaviour").Distinct().Order().ToArray();
        int tier=items.Any(x=>x["verified"]?.GetValue<bool>()==true)?3:
            families.Length>=2?2:score>=options.SeverityThresholds[0]?1:0;
        return (tier,families);
    }
    internal static string Verdict(int tier,bool learning)=>learning?"Observed during learning — not evaluated.":tier switch
    {
        3=>"Confirmed indicator. Verify the evidence and its context.",
        2=>"Suspicious activity across independent detector families.",
        1=>"Unusual activity in one detector family.",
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
