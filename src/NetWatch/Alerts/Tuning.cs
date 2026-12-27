using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Models;

namespace NetWatch.Alerts;

internal record ExceptionRow(long Id,bool Trust,string? Image,string? Destination,string? Detector,string Reason,long? Until)
{
    internal string Scope=>$"{Detector??"All rules"}   ·   {Image?.TrimEnd('#')??"All processes"}   →   {Destination??"All destinations"}";
}
internal record Noise(string Name,int Count,int FalsePositives,bool Hint=false);
internal record Suggestion(string Detector,string Image,string Destination,int Count);
internal record TuningReport(long Time,Noise[] Detectors,Noise[] Processes,Suggestion[] Suggestions)
{
    internal string Export(bool html)
    {
        var sb=new StringBuilder();
        void Line(params string[] data)
        {
            if(html)sb.Append("<tr>").AppendJoin("",data.Select(v=>"<td>"+WebUtility.HtmlEncode(v)+"</td>")).AppendLine("</tr>");
            else sb.AppendLine(string.Join(',',data.Select(ConnectionReview.Cell)));
        }
        var end=DateTimeOffset.FromUnixTimeMilliseconds(Time).UtcDateTime.ToString("u");
        if(html)sb.Append("<!doctype html><meta charset=utf-8><title>NETRA · Tuning</title><style>body{background:#101829;color:#e3efff;font:16px Segoe UI;margin:5%}table{border-collapse:collapse;width:100%}td{padding:10px;border-bottom:1px solid #293d57}tr:first-child{color:#69ddce}h1{font-size:26px}</style><h1>NETRA · Last 7 days ending "+end+"</h1><table>");
        Line("Week ending UTC","Group","Name","Alerts","False positives","Review");
        foreach(var (group,items) in new[]{("Detector",Detectors),("Process",Processes)})
            foreach(var item in items)
                Line(end,group,item.Name,item.Count.ToString(),item.FalsePositives.ToString(),item.Hint?"Consider raising the threshold":"");
        foreach(var s in Suggestions)Line(end,"Pair",s.Detector,s.Count.ToString(),"",s.Image+" → "+s.Destination);
        if(html)sb.AppendLine("</table>");
        return sb.ToString();
    }
}

internal sealed partial class AlertEngine
{
    internal List<ExceptionRow> Exceptions(long now)
    {
        using var c=db.Open();
        using var q=c.Query("""
            SELECT id,0,scope_process_key,scope_dest_key,scope_detector,reason,expires_ms FROM suppressions
            WHERE (expires_ms IS NULL OR expires_ms>$p0)
            UNION ALL
            SELECT id,1,coalesce(json_extract(process_constraint_json,'$.Hash'),json_extract(process_constraint_json,'$.Image')),
                json_extract(dest_match_json,'$.Destination'),json_extract(process_constraint_json,'$.Detector'),note,expires_ms
            FROM trust_decisions WHERE decision='trusted' AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>$p0)
            ORDER BY 7
            """,now);
        using var r=q.ExecuteReader();
        var rows=new List<ExceptionRow>();
        while(r.Read())rows.Add(new(r.GetInt64(0),r.GetBoolean(1),r[2] as string,r[3] as string,
            r[4] as string,r[5] as string??"",r.IsDBNull(6)?null:r.GetInt64(6)));
        return rows;
    }
    internal void EndException(ExceptionRow row,bool delete,long now)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        string sql=(row.Trust,delete) switch{
            (true,true)=>"UPDATE trust_decisions SET revoked_ms=$p1 WHERE id=$p0 AND decision='trusted' AND revoked_ms IS NULL",
            (true,false)=>"UPDATE trust_decisions SET expires_ms=$p1 WHERE id=$p0 AND decision='trusted' AND revoked_ms IS NULL",
            (false,true)=>"DELETE FROM suppressions WHERE id=$p0",
            _=>"UPDATE suppressions SET expires_ms=$p1 WHERE id=$p0"};
        if(c.Exec(sql,row.Id,now)>0)Database.Audit(c,delete?"delete suppression":"expire suppression",row,new{now});
        tx.Commit();
    }
    internal string[] SuppressionAudit()
    {
        using var c=db.Open();
        using var q=c.Query("""
            SELECT ts,actor,action,coalesce(nullif(before_json,'null'),after_json) FROM config_audit
            WHERE action LIKE '%suppress%' OR action LIKE '%trust%' ORDER BY id DESC LIMIT 50
            """);
        using var r=q.ExecuteReader();
        List<string> rows=[];
        while(r.Read())
        {
            var line=$"{DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)).LocalDateTime:g}   ·   {r[1]}   ·   {r[2]}";
            try
            {
                using var doc=JsonDocument.Parse(r[3] as string??"null");
                var value=doc.RootElement;
                if(value.ValueKind==JsonValueKind.Object)
                {
                    if(value.TryGetProperty("s",out var suggestion))value=suggestion;
                    string? Field(string key)=>value.TryGetProperty(key,out var v)?v.GetString():null;
                    var image=Field("Image")??Field("Process");
                    var target=Field("Destination");
                    if(image!=null || target!=null)line+=$"\n{Field("Detector")??"All rules"}   ·   {image?.TrimEnd('#')??"All processes"}   →   {target??"All destinations"}";
                }
            }
            catch(Exception e) when(e is JsonException or InvalidOperationException) { }
            rows.Add(line);
        }
        return rows.ToArray();
    }
    internal TuningReport Tuning(long now)
    {
        var o=options();
        using var c=db.Display();
        Noise[] Top(bool detector)
        {
            string key=detector?"s.detector":"a.process_image";
            using var q=c.Query($"""
                SELECT {key},count(DISTINCT a.id) n,count(DISTINCT CASE WHEN a.status='FalsePositive' THEN a.id END)
                FROM alerts a JOIN alert_signals s ON a.id=s.alert_id
                WHERE s.time_ms BETWEEN $p0 AND $p1 AND a.learning=0
                GROUP BY 1 ORDER BY n DESC,1 LIMIT 20
                """,now-7*Day,now);
            using var r=q.ExecuteReader();
            List<Noise> rows=[];
            while(r.Read())
            {
                int n=r.GetInt32(1),fp=r.GetInt32(2);
                rows.Add(new(r.GetString(0),n,fp,detector && n>=o.FeedbackMinimum && 100L*fp>=o.FeedbackPercent*n));
            }
            return rows.ToArray();
        }
        var detectors=Top(true);
        var processes=Top(false);
        var exceptions=Exceptions(now);
        using var pairs=c.Query("""
            SELECT s.detector,a.process_json,a.dest_key,count(DISTINCT a.id) n
            FROM alerts a JOIN alert_signals s ON s.alert_id=a.id
            WHERE a.learning=0 AND a.dest_key IS NOT NULL AND s.time_ms BETWEEN $p0 AND $p1
            GROUP BY s.detector,a.subject_key,a.dest_key
            HAVING n>=2 AND max(a.tier)<3 AND max(a.status='Confirmed')=0
              AND max(coalesce(json_extract(s.evidence_json,'$.verified'),0))=0
            ORDER BY n DESC,1 LIMIT 100
            """,now-7*Day,now);
        using var reader=pairs.ExecuteReader();
        var suggestions=new List<Suggestion>();
        while(reader.Read() && suggestions.Count<12)
        {
            var image=JsonSerializer.Deserialize<Detect.ProcessContext>(reader.GetString(1))!.ImageKey;
            string dest=reader.GetString(2),id=reader.GetString(0);
            if(!exceptions.Any(x=>(x.Destination==null || x.Destination==dest) &&
                (x.Image==null || x.Image==image) && (x.Detector==null || x.Detector==id)))
                suggestions.Add(new(id,image,dest,reader.GetInt32(3)));
        }
        return new(now,detectors,processes,suggestions.ToArray());
    }
    internal void Suppress(Suggestion s,long now)
    {
        if(string.IsNullOrEmpty(s.Image) || string.IsNullOrEmpty(s.Detector) || string.IsNullOrEmpty(s.Destination))
            throw new InvalidDataException();
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        long until=now+Math.Clamp(options().SuggestionDays,1,365)*Day;
        c.Exec("""
            INSERT INTO suppressions(created_ms,expires_ms,scope_process_key,scope_dest_key,scope_detector,reason)
            VALUES($p0,$p1,$p2,$p3,$p4,'Weekly tuning report')
            """,now,until,s.Image,s.Destination,s.Detector);
        Database.Audit(c,"suppress · tuning",null,new{s,until});
        tx.Commit();
    }
}
