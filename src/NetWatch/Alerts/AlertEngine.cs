using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Alerts;

public sealed record Suppression(string? Process, string? Destination, string? Detector, long? ExpiresMs, string Reason);
public sealed record AlertRecord(long Id,long TimeMs,string Status,string Severity,int Score,string Title,
    ProcessContext Process,string? Destination,string? Ip,int? Port,string? Country,string? Owner,
    string[] Reasons,JsonObject Evidence,string? Note)
{
    public string? SnapshotPath {get;init;}
    public int Tier {get;init;}
    public string[] Families {get;init;}=[];
    public string Verdict {get;init;}="";
    public bool Learning {get;init;}
    public bool Preliminary {get;init;}
    public string Grade=>Learning?"Observed":Tier switch{3=>"T3 · Evidence",2=>"T2 · Suspicious",1=>"T1 · Unusual",_=>"T0 · Observed"};
    public string? ObservedDomain {get;init;}
    public string? Target=>ObservedDomain??Destination;
    public string Time => DateTimeOffset.FromUnixTimeMilliseconds(TimeMs).LocalDateTime.ToString("MM-dd HH:mm");
    public string App => Process.Name;
    public string Headline=>Loc.Simple?FactGuide.Headline(this):Loc.T(Title);
    public string Overview=>FactGuide.Summary(this);
    public string ReasonPreview=>string.Join("\n\n",Evidence.Take(Loc.Simple?2:6).Select(x=>FactGuide.Describe(x.Key,x.Value)));
    public string Why => string.Join("\n", Reasons.Select(x => "•  " + Loc.T(x)));
    public record Factor(string Id,int Weight,string Detail)
    {
        public string Name=>Loc.Simple || Loc.Rtl?FactGuide.Heading(Id):Id.Replace('_',' ');
        public string Explanation=>FactGuide.Explain(Id);
        public System.Windows.GridLength Filled=>new(Weight,System.Windows.GridUnitType.Star);
        public System.Windows.GridLength Remainder=>new(100-Weight,System.Windows.GridUnitType.Star);
    }
    public IEnumerable<Factor> Factors=>Evidence.Select(item=>new Factor(item.Key,
        Math.Clamp(item.Value?["weight"]?.GetValue<int>()??0,0,100),item.Value?.ToJsonString()??""));
    public string Details => Evidence.ToJsonString(new JsonSerializerOptions { WriteIndented=true });
    public string Detectors => string.Join(", ", Evidence.Select(x => x.Key));
    private string[] Values(string key)=>Evidence.SelectMany(k=>k.Value?[key] is JsonArray a
        ?a.Select(n=>n?.ToString()??""):Array.Empty<string>()).Distinct().ToArray();
    public string[] AttackIds=>Values("attack_ids");
    public string[] References=>Values("references");
    public string Mapping=>string.Join(" · ",AttackIds)+"\n"+string.Join("\n",References);
    public string Json() => JsonSerializer.Serialize(new
    {
        schema="netwatch.alert/1",id=$"a-{Id:D6}",time=DateTimeOffset.FromUnixTimeMilliseconds(TimeMs).UtcDateTime,
        snapshot=SnapshotPath==null?null:new{available=true,folder=System.IO.Path.GetFileName(SnapshotPath)},
        tier=Tier,families=Families,verdict_text=Verdict,learning=Learning,preliminary=Preliminary,
        host=Environment.MachineName,severity=Severity.ToLowerInvariant(),score=Score,detector=Evidence.Select(x=>x.Key),
        title=Title,status=Status,process=new { name=App,path=Process.Path,sha256=Process.Sha256,signer=Process.Signer,
            pid=Process.Pid,parent=Process.Parent,cmdline=Process.CommandLine },
        destination=new {ip=Ip,port=Port,domain=Target==Ip?null:Target,dest_key=Destination,country=Country,owner=Owner},
        attack=AttackIds.Select(id=>new{id,technique=id switch{"T1036.005"=>"Match Legitimate Resource Name or Location",
            "T1218"=>"System Binary Proxy Execution","T1105"=>"Ingress Tool Transfer","T1071"=>"Application Layer Protocol",
            "T1048"=>"Exfiltration Over Alternative Protocol","T1041"=>"Exfiltration Over C2 Channel",
            "T1046"=>"Network Service Discovery","T1021"=>"Remote Services","T1071.004"=>"DNS",
            "T1568.001"=>"Fast Flux DNS","T1568.002"=>"Domain Generation Algorithms",
            "T1571"=>"Non-Standard Port","T1095"=>"Non-Application Layer Protocol","T1573"=>"Encrypted Channel",
            "T1059"=>"Command and Scripting Interpreter","T1562.001"=>"Disable or Modify Tools",_=>""},detection=id=="T1036.005"?"DET0347":id switch{"T1571"=>"DET0227","T1095"=>"DET0457","T1071"=>"DET0444","T1071.004"=>"DET0400","T1568.001"=>"DET0485","T1568.002"=>"DET0419","T1048"=>"DET0131","T1041"=>"DET0348",_=>null}}),
        references=References,reasons=Reasons,evidence=Evidence
    });
}

internal sealed partial class AlertEngine(Database db, Func<DetectorSettings> options)
{
    public event Action<AlertRecord,bool>? Changed;
    private const long Day = 86400000;
    internal static int Score(IEnumerable<int> weights)
        => (int)Math.Round(100*(1-weights.Aggregate(1d,(p,w)=>p*(1-Math.Clamp(w,0,100)/100d))),MidpointRounding.AwayFromZero);
    internal string Severity(int score) =>
        new[]{"Info","Low","Medium","High","Critical"}[options().SeverityThresholds.Count(n=>score>=n)];

    public AlertRecord? Submit(Signal signal)
    {
        var o = options();
        if (!o.Enabled || o.DisabledRules.Contains(signal.Detector,StringComparer.OrdinalIgnoreCase)) return null;
        long now = signal.TimeMs;
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        var state=State(c,now);
        bool learning=state.Learning;
        bool external=EvidencePolicy.External(signal,o);
        bool verified=external || signal.Detector=="health_session_stopped" && signal.Evidence["session"]!=null;
        bool periodic=signal.Detector is "beacon" or "dns_beacon";
        int periodicScore=periodic?signal.Evidence["score"]?.GetValue<int>()??signal.Weight:0;
        if(learning && periodic && signal.Destination!=null && signal.Evidence["median_interval_s"] is {} gap)
        {
            c.Exec("""
                INSERT INTO review_items(kind,subject_key,facts_json,status) VALUES('periodic',$p0,$p1,$p2)
                ON CONFLICT(kind,subject_key) DO UPDATE SET facts_json=excluded.facts_json,status=excluded.status
                WHERE json_extract(review_items.facts_json,'$.score') < $p3
                """,signal.Process.ImageKey+"|"+signal.Destination,
                JsonSerializer.Serialize(new{period=gap.GetValue<double>(),score=periodicScore}),
                periodicScore>=o.PeriodReviewScore?"needs_review":"pending",periodicScore);
        }
        if(learning && (signal.Detector is "R-MASQ" or "R-LOLBIN-A" or "R-NEVERNET" ||
            signal.Detector=="R-UNSIGNED" && ProcessRules.Writable(signal.Process.Path) ||
            signal.Ioc || (signal.Evidence["malicious"]?.GetValue<int>()??0)>0 ||
            periodic && periodicScore>=o.PeriodReviewScore))
            Quarantine(c,signal);
        var trust=Trust.Evaluate(c,signal);
        if(signal.Detector=="abused_service" && !trust.Abused){tx.Commit();return null;}
        var suppression=verified || signal.Ioc?0:c.Number("""
            SELECT id FROM suppressions WHERE created_ms<=$p0 AND (expires_ms IS NULL OR expires_ms>$p0)
            AND (scope_process_key IS NULL OR scope_process_key=$p1)
            AND (scope_dest_key IS NULL OR scope_dest_key=$p2)
            AND (scope_detector IS NULL OR scope_detector=$p3) LIMIT 1
            """,now,signal.Process.ImageKey,signal.Destination,signal.Detector);
        if(suppression>0 || trust.Action!="None")
            TrustService.Count(c,signal,suppression>0?"legacy:"+suppression:trust.DecisionId);
        if(suppression>0 || trust.Action=="Skip" || learning && signal.Baseline && !periodic)
        {
            tx.Commit();
            return null;
        }
        int calibrated=verified ? signal.Weight : o.Calibration.GetValueOrDefault(signal.Detector,signal.Weight);
        int weight=signal.Ioc ? 100 : Math.Clamp((int)Math.Round(calibrated*trust.Factor*
            (verified?1:Math.Clamp(o.Sensitivity,25,200)/100d)),0,100);
        string? hostname=signal.ObservedDomain??(signal.Destination==signal.Ip?null:signal.Destination);
        // The baseline tracks registered domains. An alert and its acknowledgement
        // must not spill over to a different tenant or service in the same zone.
        long id=c.Number("""
            SELECT id FROM alerts WHERE subject_key=$p0 AND status IN ('New','Updated') AND learning=$p2
              AND coalesce(dest_domain,'')=$p3 COLLATE NOCASE
              AND updated_ms >= $p1 ORDER BY updated_ms DESC LIMIT 1
            """,signal.Subject,Math.Max(learning?state.Start:0,now-o.WindowHours*3600000L),learning,hostname??"");
        if(!verified && id==0 && c.Number("""
            SELECT EXISTS(SELECT 1 FROM alerts a JOIN alert_signals s ON a.id=s.alert_id
             WHERE a.subject_key=$p0 AND a.status IN ('Acknowledged','Confirmed') AND s.detector=$p1
             AND s.time_ms>$p2 AND s.weight>=$p3 AND coalesce(a.dest_domain,'')=$p4 COLLATE NOCASE)
            """,signal.Subject,signal.Detector,now-o.CooldownMinutes*60000L,weight,hostname??"")>0){tx.Commit();return null;}
        if (id!=0 && c.Number("""
            SELECT count(*) FROM alert_signals WHERE alert_id=$p0 AND detector=$p1 AND time_ms>$p2
              AND weight >= $p3 AND (weight=0)=($p3=0) AND ($p4=0 OR json_extract(evidence_json,'$.verified')=1)
            """,id,signal.Detector,now-o.CooldownMinutes*60000L,weight,verified)>0){tx.Commit();return null;}
        var evidence=(JsonObject)signal.Evidence.DeepClone();
        evidence.Remove("context_only");
        evidence.Remove("monitor_lookup");
        if(EvidencePolicy.IsMonitorLookup(signal))evidence["monitor_lookup"]=true;
        if(hostname!=null)evidence["observed_domain"]=hostname;
        evidence["weight"]=weight;
        evidence["learning"]=learning;
        evidence["family"]=signal.Family;
        evidence["verified"]=verified;
        evidence["external"]=external;
        evidence["original_weight"]=signal.Weight;
        evidence["calibrated_weight"]=calibrated;
        evidence["sensitivity_pct"]=verified?100:Math.Clamp(o.Sensitivity,25,200);
        evidence["trust_factor"]=trust.Factor;
        if(trust.Action=="Scale")evidence["scaled_by"]=trust.DecisionId;
        evidence["time_ms"]=now;
        if(id==0)
            id=c.Number("""
                INSERT INTO alerts(created_ms,updated_ms,status,score,subject_key,process_image,process_sha256,dest_key,
                    dest_ip,dest_domain,process_json,port,country,owner)
                VALUES($p0,$p0,'New',0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10) RETURNING id
                """,now,signal.Subject,signal.Process.Path,signal.Process.Sha256,signal.Destination,signal.Ip,
                hostname,JsonSerializer.Serialize(signal.Process),
                signal.Port,signal.Country,signal.Owner);
        c.Exec("""
            INSERT INTO alert_signals(alert_id,detector,weight,time_ms,reasons_json,evidence_json,title,critical)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7)
            """,id,signal.Detector,weight,now,JsonSerializer.Serialize(signal.Reasons),evidence.ToJsonString(),signal.Title,signal.Ioc);

        var weights=new List<int>();
        var reasons=new List<string>();
        var combined=new JsonObject();
        string? title=null;
        using(var q=c.Query("""
            SELECT detector,weight,reasons_json,evidence_json,title,time_ms,
                CASE WHEN detector='first_seen' THEN
                    (SELECT first_seen_ms FROM seen_pairs WHERE image_key=$p2 AND dest_key=$p3 AND needs_review=1)
                END FROM alert_signals
            WHERE alert_id=$p0 AND time_ms >= $p1 ORDER BY weight DESC,time_ms DESC,id DESC
            """,id,now-o.WindowHours*3600000L,signal.Process.ImageKey,signal.Destination))
        using(var r=q.ExecuteReader())
        {
            while(r.Read())
            {
                string key=r.GetString(0);
                if(combined.ContainsKey(key)) continue;
                if(signal.Detector!="first_seen" && !r.IsDBNull(6) && EvidencePolicy.RepeatedFirstContact(r.GetInt64(6),r.GetInt64(5)))continue;
                weights.Add(r.GetInt32(1));
                reasons.AddRange(JsonSerializer.Deserialize<string[]>(r.GetString(2))!);
                combined[key]=JsonNode.Parse(r.GetString(3));
                title??=r.GetString(4);
            }
        }
        int score=Score(weights);
        if(combined.Any(x=>x.Value?["verified"]?.GetValue<bool>()==true))
            title=combined.First(x=>x.Value?["verified"]?.GetValue<bool>()==true).Key switch
            {
                "R-MASQ"=>"System name outside expected path with mismatched signature",
                "vt_destination"=>"VirusTotal destination detection threshold reached",
                "vt_hash"=>"VirusTotal file hash detection threshold reached",
                _=>title
            };
        var (tier,families)=EvidencePolicy.Grade(combined,score,o);
        bool preliminary=learning && combined.Any(x=>x.Value?["external"]?.GetValue<bool>()==true);
        var verdict=EvidencePolicy.Verdict(tier,learning);
        if(learning)title="Observed · "+signal.Process.Name+" · "+string.Join(", ",combined.Select(k=>k.Key));
        var severity=Severity(score);
        var previous=c.Number("SELECT notified FROM alerts WHERE id=$p0",id);
        if(tier<2 && severity is "High" or "Critical")severity="Medium";
        int level=tier>=2?tier:0;
        bool notify=!learning && level>previous && (tier==3 || tier==2 && score>=o.ToastThreshold) &&
            EvidencePolicy.Reserve(c,now,o);
        c.Exec("""
            UPDATE alerts SET status=CASE WHEN severity IS NOT NULL AND (score<>$p2 OR severity<>$p3)
            THEN 'Updated' ELSE status END, updated_ms=MAX(updated_ms,$p1),score=$p2,severity=$p3,title=$p4,
            reasons_json=$p5,evidence_json=$p6,notified=$p7,process_json=$p8,dest_ip=$p9,port=$p10,dest_domain=$p11,
            tier=$p12,families_json=$p13,verdict_text=$p14,learning=$p15,preliminary=$p16 WHERE id=$p0
            """,id,now,score,severity,title,JsonSerializer.Serialize(reasons.Distinct()),combined.ToJsonString(),
            notify?level:previous,JsonSerializer.Serialize(signal.Process),signal.Ip,signal.Port,hostname,
            tier,JsonSerializer.Serialize(families),verdict,learning,preliminary);
        string? lookup=hostname??signal.Destination;
        if(weight>0 && lookup!=null && !signal.Detector.StartsWith("vt_") &&
           c.Number("SELECT COUNT(*) FROM vt_whitelist WHERE dest=$p0",lookup)>0 &&
           c.Number("SELECT COUNT(*) FROM alert_signals WHERE alert_id=$p0 AND detector=$p1",id,signal.Detector)==1)
            c.Exec("INSERT OR REPLACE INTO vt_recheck VALUES($p0,$p1)",lookup,now);
        var record=Read(c,id,1).Single();
        if(!learning && tier>=2 && o.Export.Active)Export.Delivery.Queue(c,o.Export,record.Json());
        tx.Commit();
        Changed?.Invoke(record,notify);
        return record;
    }

    public List<AlertRecord> List(int limit=1000,long from=0,long to=long.MaxValue)
    {
        using var c=db.Display();
        return Read(c,0,limit,from,to);
    }
    internal AlertRecord? Find(long id){using var c=db.Display();return Read(c,id,1).SingleOrDefault();}
    private static List<AlertRecord> Read(SqliteConnection c,long id,int limit,long from=0,long to=long.MaxValue,
        int view=-1,int offset=0,string match="",string severity="",string status="",string detector="",string app="",int budget=20)
    {
        using var q=c.Query("""
            SELECT id,updated_ms,status,severity,score,title,process_json,dest_key,dest_ip,port,country,owner,
                reasons_json,evidence_json,note,dest_domain,tier,families_json,verdict_text,learning,preliminary,
                (SELECT path FROM response_snapshots WHERE alert_id=alerts.id) FROM alerts WHERE ($p0=0 OR id=$p0) AND updated_ms BETWEEN $p2 AND $p3
                AND ($p4<0 OR ($p4=0 AND learning=0 AND tier>=2)
                   OR ($p4=1 AND learning=0 AND tier=1 AND id IN (
                      SELECT id FROM (SELECT id,row_number() OVER (PARTITION BY date(updated_ms/1000,'unixepoch','localtime')
                       ORDER BY score DESC,updated_ms DESC,id DESC) AS position FROM alerts
                        WHERE learning=0 AND tier=1 AND updated_ms BETWEEN $p2 AND $p3) WHERE position<=$p11))
                   OR ($p4=2 AND learning=1) OR ($p4=3 AND learning=0 AND tier=0)
                   OR ($p4=4 AND learning=0 AND tier=1))
                AND ($p6='' OR instr(lower(title||' '||process_image||' '||coalesce(dest_key,'')||' '||
                   coalesce(dest_domain,'')||' '||coalesce(dest_ip,'')||' '||reasons_json||' '||coalesce(note,'')),$p6)>0)
                AND ($p7='' OR severity=$p7) AND ($p8='' OR status=$p8)
                AND ($p9='' OR EXISTS(SELECT 1 FROM json_each(evidence_json) WHERE key=$p9))
                AND ($p10='' OR substr(process_image,-length($p10))=$p10)
                ORDER BY updated_ms DESC,id DESC LIMIT $p1 OFFSET $p5
            """,id,limit,from,to,view,offset,match.ToLowerInvariant(),severity,status,detector,app,budget);
        using var r=q.ExecuteReader();
        var result=new List<AlertRecord>();
        string? S(int i)=>r.IsDBNull(i)?null:r.GetString(i);
        while(r.Read())
            result.Add(new(r.GetInt64(0),r.GetInt64(1),r.GetString(2),r.GetString(3),r.GetInt32(4),
                r.GetString(5),JsonSerializer.Deserialize<ProcessContext>(r.GetString(6))!,S(7),S(8),
                r.IsDBNull(9)?null:r.GetInt32(9),S(10),S(11),JsonSerializer.Deserialize<string[]>(r.GetString(12))!,
                JsonNode.Parse(r.GetString(13))!.AsObject(),S(14)){ObservedDomain=S(15),Tier=r.GetInt32(16),Families=JsonSerializer.Deserialize<string[]>(r.GetString(17))!,
                    Verdict=r.GetString(18),Learning=r.GetBoolean(19),Preliminary=r.GetBoolean(20),SnapshotPath=S(21)});
        return result;
    }

    public (int Open,int High,int Medium) Counts()
    {
        if(State(Database.Now).Learning || !options().Enabled)return default;
        using var c=db.Display();
        using var q=c.Query("""
            SELECT count(*),count(CASE WHEN tier=3 THEN 1 END),
             count(CASE WHEN tier=2 THEN 1 END) FROM alerts
             WHERE status IN ('New','Updated') AND tier>=2 AND learning=0
            """);
        using var r=q.ExecuteReader();
        r.Read();
        return (r.GetInt32(0),r.GetInt32(1),r.GetInt32(2));
    }

    public void CloseOld(long now)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        var o=options();
        using var q=c.Query("""
            UPDATE alerts SET status='AutoClosed' WHERE learning=0 AND updated_ms<$p0 AND status IN ('New','Updated')
              RETURNING id
            """,now-o.CloseDays*Day);
        var ids=new List<long>();
        using(var reader=q.ExecuteReader())while(reader.Read())ids.Add(reader.GetInt64(0));
        if(o.Export.Active)foreach(var id in ids)
            if(Read(c,id,1).Single() is {Tier:>=2} closed)Export.Delivery.Queue(c,o.Export,closed.Json());
        tx.Commit();
    }

    public void Respond(AlertRecord alert,string status,string note,Suppression? scope=null)
    {
        if(status is not ("Acknowledged" or "Confirmed" or "FalsePositive")) throw new ArgumentException(nameof(status));
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        if(status=="FalsePositive")
        {
            if(scope==null || (scope.Process==null && scope.Destination==null) || string.IsNullOrWhiteSpace(scope.Reason))
                throw new ArgumentException("Choose a scope and enter a reason.");
            if(scope.Process!=null && scope.Destination!=null)
                TrustService.Save(c,new(scope.Process,scope.Destination,"trusted",Expires:scope.ExpiresMs,Note:scope.Reason,Detector:scope.Detector),Database.Now,"alert");
            else c.Exec("""
                INSERT INTO suppressions(created_ms,expires_ms,scope_process_key,scope_dest_key,scope_detector,reason)
                VALUES($p0,$p1,$p2,$p3,$p4,$p5)
                """,Database.Now,scope.ExpiresMs,scope.Process,scope.Destination,scope.Detector,scope.Reason);
            Database.Audit(c,"suppress",null,scope);
        }
        c.Exec("UPDATE alerts SET status=$p1,ack_by=$p2,note=$p3 WHERE id=$p0",alert.Id,status,Environment.UserName,note);
        Database.Audit(c,"alert disposition",new {alert.Id,alert.Status},new {status,note});
        var updated=Read(c,alert.Id,1).Single();
        if(!updated.Learning && updated.Tier>=2 && options().Export.Active)Export.Delivery.Queue(c,options().Export,updated.Json());
        tx.Commit();
        Changed?.Invoke(updated,false);
    }
}
