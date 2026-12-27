using System.Text;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Alerts;

internal sealed partial class AlertEngine
{
    internal List<AlertRecord> Page(long now,int view,long first,long last,int page=0,string search="",
        string severity="",string status="",string detector="",string app="")
    {
        var state=State(now);
        if(state.Learning && view!=2 || (state.Ramping(now)||state.Pending) && view is 1 or 3 or 4)return [];
        using var c=db.Display();
        return Read(c,0,101,view==2 && state.Learning?Math.Max(first,state.Start):first,last,view,Math.Max(0,page)*100,search,severity,status,detector,app,options().ReviewBudget);
    }

    internal string? Preliminary(long now)
    {
        if(!options().PreliminaryBanner || !options().Enabled)return null;
        var state=State(now);
        if(!state.Learning)return null;
        using var c=db.Display();
        using var q=c.Query("""
            SELECT title FROM alerts WHERE preliminary=1 AND learning=1 AND updated_ms >= $p0 AND status IN ('New','Updated')
              ORDER BY updated_ms DESC LIMIT 1
            """,state.Start);
        return q.ExecuteScalar() as string;
    }

    internal int Impact(AlertRecord a)
    {
        using var c=db.Display();
        return (int)c.Number("""
            SELECT count(*) FROM alerts WHERE process_image=$p0 AND dest_key IS $p1 AND tier<3 AND learning=0
              AND subject_key=$p2
            """,a.Process.Path,a.Destination,"proc:"+a.Process.ImageKey+(a.Destination==null?"":"|dest:"+a.Destination));
    }

    internal string? Digest(long now,bool automatic=false)
    {
        var o=options();
        if(automatic && (State(now).Learning || !o.DailyDigest))return null;
        if(automatic)
        {
            using var output=db.Open();
            if(!EvidencePolicy.Reserve(output,now,o,true))return null;
        }
        using var c=db.Display();
        var day=EvidencePolicy.Day(now);
        var first=new DateTimeOffset(DateTimeOffset.FromUnixTimeMilliseconds(now).LocalDateTime.Date).ToUnixTimeMilliseconds();
        var counts=new long[4];
        using(var q=c.Query("SELECT tier,count(*) FROM alerts WHERE learning=0 AND updated_ms BETWEEN $p0 AND $p1 GROUP BY tier",first,now))
        using(var r=q.ExecuteReader())while(r.Read())counts[r.GetInt32(0)]=r.GetInt64(1);
        var sb=new StringBuilder(day+"    ·    "+string.Join("    ·    ",counts.Select((n,t)=>
            (Loc.Simple?Loc.T(new[]{"T0 · Observed","T1 · Unusual","T2 · Suspicious","T3 · Evidence"}[t]):"T"+t)+"   "+n)));
        long total=c.Number("SELECT sum(count) FROM suppressed_log WHERE day=$p0",day);
        var health=c.Number("SELECT count(*) FROM health_log WHERE kind='warning' AND ts BETWEEN $p0 AND $p1",first,now);
        sb.AppendLine().AppendLine(Loc.Pick($"{total:N0} trust adjustments   ·   {health} health warnings",
            $"{total:N0} مورد با تغییر اولویت بر اساس اعتماد   ·   {health} هشدار دربارهٔ وضعیت پایش",
            $"{total:N0} تعديلات ثقة   ·   {health} تنبيهات عن حالة الرصد"));
        sb.AppendLine(Loc.Pick("Highest priority today","مواردی که امروز بهتر است اول بررسی کنید","أهم التنبيهات اليوم"));
        using(var q=c.Query("""
            SELECT tier,title,process_image,dest_key FROM alerts WHERE learning=0 AND updated_ms BETWEEN $p0 AND $p1
            ORDER BY tier DESC,score DESC,updated_ms DESC LIMIT 5
            """,first,now))
        using(var r=q.ExecuteReader())while(r.Read())sb.AppendLine($"{(Loc.Simple?"":"T"+r[0]+"   ")}{System.IO.Path.GetFileName(r.GetString(2))}   ·   {r[3]}   ·   {Loc.T(r.GetString(1))}");
        if(automatic)return sb.ToString();
        if(counts[1]>o.ReviewBudget)
        {
            long extra=counts[1]-o.ReviewBudget;
            sb.AppendLine().AppendLine(Loc.Pick($"{extra} more review items   ·   see All review items",
                $"{extra} مورد دیگر هم در فهرست کامل بررسی وجود دارد.",$"{extra} عناصر أخرى في قائمة المراجعة الكاملة"));
            using var q=c.Query("""
                SELECT title,count(*) FROM (SELECT title FROM alerts WHERE learning=0 AND tier=1 AND updated_ms BETWEEN $p0 AND $p1
                ORDER BY score DESC,updated_ms DESC,id DESC LIMIT -1 OFFSET $p2) GROUP BY title ORDER BY count(*) DESC
                """,first,now,o.ReviewBudget);
            using var r=q.ExecuteReader();
            while(r.Read())sb.AppendLine($"{r[1]} × {Loc.T(r.GetString(0))}");
        }
        sb.AppendLine().AppendLine(Loc.Pick("Why was this not alerted?   ·   Suppressed or scaled today",
            "مواردی که امروز به‌دلیل تنظیمات، هشدارشان نمایش داده نشد یا اولویت کمتری گرفت",
            "تنبيهات أُخفيت أو انخفضت أولويتها اليوم"));
        using(var q=c.Query("SELECT detector,decision_id,count FROM suppressed_log WHERE day=$p0 ORDER BY count DESC",day))
        using(var r=q.ExecuteReader())while(r.Read())sb.AppendLine($"{r[2]} × {r[0]}   ·   "+Loc.Pick("decision","تصمیم","قرار")+" "+r[1]);
        using(var q=c.Query("""
            SELECT s.detector,count(DISTINCT a.id),count(DISTINCT CASE WHEN a.status='FalsePositive' THEN a.id END) AS fp
            FROM alerts a JOIN alert_signals s ON a.id=s.alert_id WHERE a.learning=0 AND a.updated_ms BETWEEN $p0 AND $p1
            GROUP BY s.detector HAVING count(DISTINCT a.id)>=$p2 AND fp*100>=count(DISTINCT a.id)*$p3
            """,now-7*Day,now,o.FeedbackMinimum,o.FeedbackPercent))
        using(var r=q.ExecuteReader())while(r.Read())
            sb.AppendLine().AppendLine(Loc.Pick($"{r[0]}   ·   {r[2]} of {r[1]} marked normal this week. Consider raising its threshold or trusting the exact pair.",
                $"{r[0]}   ·   این هفته {r[2]} مورد از {r[1]} مورد را عادی دانسته‌اید. قبل از تغییر تنظیمات، برنامه و مقصد این موارد را بررسی کنید.",
                $"{r[0]}   ·   اعتبرت {r[2]} من {r[1]} حالات عادية هذا الأسبوع. راجع التطبيق والوجهة قبل تغيير الإعدادات."));
        return sb.ToString();
    }

    internal string Facts(AlertRecord a)
    {
        var p=a.Process;
        var text=new StringBuilder(Verification(p));
        foreach(var (id,node) in a.Evidence)
        {
            if(node==null)continue;
            if(id.StartsWith("vt_"))
            {
                string kind=id=="vt_hash"?"file":System.Net.IPAddress.TryParse(node["lookup"]?.ToString(),out _)?"ip-address":"domain";
                string? item=id=="vt_hash"?p.Sha256:node["lookup"]?.ToString();
                text.AppendLine($"VirusTotal · {node["malicious"]} detections   https://www.virustotal.com/gui/{kind}/{Uri.EscapeDataString(item??"")}");
            }
            if(node["source"]!=null)text.AppendLine($"{node["source"]}   ·   {node["date"]}   ·   {node["range"]}");
        }
        using var c=db.Display();
        long first=c.Number("SELECT first_seen_ms FROM seen_pairs WHERE image_key=$p0 AND dest_key=$p1",p.ImageKey,a.Destination);
        if(first>0)text.AppendLine("First observed   "+DateTimeOffset.FromUnixTimeMilliseconds(first).ToLocalTime().ToString("u"));
        text.AppendLine("Verify in Connections   ·   retained connections in the correlation window");
        foreach(var f in db.Flows(a.TimeMs-options().WindowHours*3600000L,a.TimeMs,p.ImageKey,a.Destination,true).Take(200))
            text.AppendLine($"#{f.FlowId}  {DateTimeOffset.FromUnixTimeMilliseconds(f.TimeMs):u}  {f.Protocol}  {f.LocalIp}:{f.LocalPort} → {f.RemoteIp}:{f.Port}  {f.Sent}/{f.Received} B");
        return text.ToString();
    }
    internal static string Verification(ProcessContext p)
    {
        var literal="'"+p.Path.Replace("'","''")+"'";
        return $"{p.Path}  ·  PID {p.Pid}\n{p.Signature}   {p.Signer}\nGet-AuthenticodeSignature -LiteralPath {literal}\n"+
            $"SHA-256   {p.Sha256??"Unavailable"}\nGet-FileHash -LiteralPath {literal} -Algorithm SHA256\n";
    }
}
