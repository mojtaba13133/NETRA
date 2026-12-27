using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Detect;
using NetWatch.Collector;

namespace NetWatch.Data;

internal sealed record ExploreFilter(long Start,long End,string Text="",int Network=0,ExclusionFilter? Exclusions=null);
internal sealed record ExploreRow(string Kind,long Id,long Time,ProcessContext? Process,string? Ip,string? Domain,
    int? Port,string Protocol,long? Sent,long? Received,int? Score,int Severity,string Detail,bool Internal,
    string? Key,string? Country,int? Asn)
{
    public string? JA3 {get;init;}
    public string? JA4 {get;init;}
    public string? JA3S {get;init;}
    public string? ServerHash {get;init;}
    public string? Sni {get;init;}
    public string? Alpn {get;init;}
    public string? Version {get;init;}
    public string? Certificate {get;init;}
    public string? Detected {get;init;}
    public string When=>DateTimeOffset.FromUnixTimeMilliseconds(Time).LocalDateTime.ToString("MMM dd  HH:mm:ss.fff");
    public string App=>Process?.Name??"Unattributed";
    public string Signing=>Process?.Signature??"—";
    public string? Hash=>Process?.Sha256;
    public string Network=>Internal?"Internal":"External";
    public string Name=>Domain??Ip??"—";
    public string? Tag=>Score.HasValue?$"{Score} · {Risk(Severity)}":null;
    internal static string Risk(int level)=>level switch{4=>"Critical",3=>"High",2=>"Medium",1=>"Low",_=>"Observed"};
    public string Summary=>$"{Kind}   ·   {When}\n{Process?.Path}\n{Domain}   {Ip}   {Protocol} {Port}\n{Detail}";
}
internal sealed record LinkStat(string Image,string Destination,long Bytes,int Count,int Level,string? Country=null,
    double? Lat=null,double? Lon=null)
{
    internal bool Approximate {get;init;}
    public string Application=>Path.GetFileName(Image.Split('#')[0]);
    public string Traffic=>Size(Bytes);
    internal static string Size(long bytes)=>bytes switch
    {
        >=1073741824=>$"{bytes/1073741824d:N1} GiB",>=1048576=>$"{bytes/1048576d:N1} MiB",
        >=1024=>$"{bytes/1024d:N1} KiB",_=>$"{bytes} B"
    };
    public string Risk=>ExploreRow.Risk(Level);
}
internal sealed record ProcessBranch(ProcessContext Process,long External,int Risk)
{
    public List<ProcessBranch> Children {get;}=[];
    public string Name=>Process.Name;
    public string Pid=>$"PID {Process.Pid}";
    public string Signing=>Process.Signature;
    public string Activity=>$"{External:N0} external";
    public int Severity=>Risk;
    public string Grade=>Risk==0?"—":ExploreRow.Risk(Risk);
    public string Hint=>Process.CommandLine??Process.Path;
}

public sealed partial class Database
{
    internal const int ExploreLimit=500;
    internal const int LinkLimit=20000;
    static CancellationTokenRegistration Interrupt(SqliteConnection connection,CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        return cancel.Register(()=>SQLitePCL.raw.sqlite3_interrupt(connection.Handle!));
    }
    // A union sorted after enrichment carries large process JSON bodies through
    // SQLite's sorter. For an unfiltered page merge narrow indexed IDs first.
    static string PageIds(bool flows)
    {
        const string others="""
            UNION ALL
            SELECT 'DNS' kind,id uid,ts_ms stamp FROM dns_events
            WHERE ts_ms BETWEEN $p0 AND $p1 AND (($p2=0 AND $p3=0) OR
              CASE WHEN json_extract(answers,'$[0]') IS NULL THEN 0 ELSE nw_internal(json_extract(answers,'$[0]')) END
              =CASE WHEN $p3=1 THEN 0 ELSE $p2-1 END)
            UNION ALL
            SELECT 'Alert',id,updated_ms FROM alerts WHERE updated_ms BETWEEN $p0 AND $p1 AND
              (($p2=0 AND $p3=0) OR CASE WHEN dest_ip IS NULL THEN 0 ELSE nw_internal(dest_ip) END
              =CASE WHEN $p3=1 THEN 0 ELSE $p2-1 END)
            """;
        return $"""
            page AS MATERIALIZED (
                SELECT 'Flow' kind,id uid,ts_start_ms stamp FROM flow_events
                WHERE ts_start_ms BETWEEN $p0 AND $p1 AND ($p2=0 OR is_internal=$p2-1) AND ($p3=0 OR is_internal=0)
                {(flows?"":others)}
                ORDER BY stamp DESC,kind,uid DESC LIMIT $limit OFFSET $offset
            ),
            """;
    }
    // Keep filters on the stored event timestamps so each source can use its time index.
    const string FlowSource="""
        SELECT 'Flow' kind,f.id uid,f.ts_start_ms stamp,f.image_key image,f.remote_ip ip,f.domain host,
           f.dest_key destination,f.remote_port port,f.proto protocol,f.bytes_sent sent,f.bytes_recv received,
           f.is_internal local,CASE WHEN f.short_failed=1 THEN 'Short failure' WHEN f.closed=0 THEN 'Open'
           WHEN f.inbound=1 THEN 'Inbound' ELSE 'Closed' END details,
           f.process_instance_id instance, json_extract(f.body,'$.Process') legacy,NULL own_score,NULL own_level
        FROM flow_events f WHERE f.ts_start_ms BETWEEN $p0 AND $p1
        """;
    const string OtherSources="""
        UNION ALL
        SELECT 'DNS',d.id,d.ts_ms,d.image_key,json_extract(d.answers,'$[0]'),d.qname,d.registered_domain,
           NULL,'DNS',NULL,NULL,CASE WHEN json_extract(d.answers,'$[0]') IS NULL THEN 0 ELSE nw_internal(json_extract(d.answers,'$[0]')) END,
           coalesce(d.rcode,'Unknown')||' · '||d.qtype||' · '||d.answers||coalesce(' · TTL '||d.ttl||' s',''),
           d.process_instance_id,json_extract(d.body,'$.Process'),NULL,NULL
        FROM dns_events d WHERE d.ts_ms BETWEEN $p0 AND $p1
        UNION ALL
        SELECT 'Alert',a.id,a.updated_ms,json_extract(a.process_json,'$.ImageKey'),a.dest_ip,a.dest_domain,a.dest_key,
           a.port,NULL,NULL,NULL,CASE WHEN a.dest_ip IS NULL THEN 0 ELSE nw_internal(a.dest_ip) END,
           a.severity||' · '||a.title,NULL,a.process_json,a.score,a.severity
        FROM alerts a WHERE a.updated_ms BETWEEN $p0 AND $p1
        """;

    string Filtered(SqliteConnection c,ExploreFilter filter,List<object?> parameters,bool flows,bool pageFirst=false)
    {
        var query=InvestigationQuery.Parse(filter.Text);
        parameters.AddRange([filter.Start,filter.End,filter.Network,HideInternal?1:0]);
        string where=query.Bind(c,parameters,flows);
        if(filter.Exclusions is {ExcludedDomains.Count:>0} exclusions)
        {
            c.CreateFunction<string?,bool>("nw_visible",host=>!exclusions.IsDomainExcluded(host),true);
            where+=" AND nw_visible(host) AND nw_visible(sni)";
        }
        // Scores on flow/DNS rows refer to the strongest related alert for the
        // same image and registered destination in this time range.
        var source=FlowSource;
        var rest=flows?"":OtherSources;
        if(pageFirst)
        {
            source+=" AND f.id IN (SELECT uid FROM page WHERE kind='Flow')";
            rest=rest.Replace("d.ts_ms BETWEEN $p0 AND $p1","d.id IN (SELECT uid FROM page WHERE kind='DNS')")
                .Replace("a.updated_ms BETWEEN $p0 AND $p1","a.id IN (SELECT uid FROM page WHERE kind='Alert')");
        }
        return $"""
            WITH {(pageFirst?PageIds(flows):"")} sources AS (
            {source}
            {rest}
            ), grades AS (
              SELECT json_extract(process_json,'$.ImageKey') img,dest_key dest,max(score) peak,
                max(CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END) lvl
              FROM alerts WHERE updated_ms BETWEEN $p0 AND $p1 AND learning=0 GROUP BY img,dest
            ), enriched AS (
              SELECT s.*,t.ja3,t.ja4,t.ja3s,t.server_hash,t.sni,t.alpn,t.tls_version,t.certificate_json,
                pp.protocol sniffed,coalesce(p.body,s.legacy) context,coalesce(p.image_path,json_extract(s.legacy,'$.Path')) path,
                coalesce(p.sha256,json_extract(s.legacy,'$.Sha256')) sha,coalesce(p.signer,json_extract(s.legacy,'$.Signer')) signer,
                coalesce(p.sig_status,json_extract(s.legacy,'$.Signature')) signature,
                coalesce(p.pid,json_extract(s.legacy,'$.Pid')) pid,coalesce(p.create_time_ms,json_extract(s.legacy,'$.CreatedMs')) created,
                coalesce(s.own_score,g.peak) risk,
                CASE s.own_level WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE coalesce(g.lvl,0) END level,
                coalesce(nullif(i.country,''),nullif(i.country_code,'')) country,i.latitude lat,i.longitude lon,n.asn asn,i.country_code cc
              FROM sources s LEFT JOIN process_instances p ON p.id=s.instance
                LEFT JOIN tls_fingerprints t ON s.kind='Flow' AND t.flow_id=s.uid
                LEFT JOIN packet_protocol pp ON s.kind='Flow' AND pp.flow_id=s.uid
                LEFT JOIN grades g ON g.img=s.image AND g.dest=s.destination
                LEFT JOIN ip_info i ON i.ip=s.ip LEFT JOIN ip_network n ON n.ip=s.ip
              WHERE ($p2=0 OR s.local=$p2-1) AND ($p3=0 OR s.local=0)
            ), matches AS (SELECT * FROM enriched e WHERE {where})

            """;
    }

    internal List<ExploreRow> Investigate(ExploreFilter f,bool flows=false,int page=0,CancellationToken cancel=default)
    {
        using var c=Display();
        List<object?> args=[];
        bool pageFirst=string.IsNullOrWhiteSpace(f.Text) && f.Exclusions is not {ExcludedDomains.Count:>0};
        if(HideInternal && f.Network==2)return [];
        string sql=Filtered(c,f,args,flows,pageFirst);
        using var q=c.Query(sql+"""
            SELECT kind,uid,stamp,context,ip,host,port,protocol,sent,received,risk,level,details,local,destination,country,asn,instance,
                ja3,ja4,ja3s,server_hash,sni,alpn,tls_version,certificate_json,sniffed
            FROM matches ORDER BY stamp DESC,kind,uid DESC
            """+(pageFirst?"":" LIMIT $limit OFFSET $offset"),[..args]);
        q.Parameters.AddWithValue("$limit",ExploreLimit+1);
        q.Parameters.AddWithValue("$offset",(long)Math.Max(0,page)*ExploreLimit);
        using var registration=Interrupt(c,cancel);
        using var r=q.ExecuteReader();
        var result=new List<ExploreRow>();
        var context=new Dictionary<long,ProcessContext?>();
        while(r.Read())
        {
            cancel.ThrowIfCancellationRequested();
            long? Number(int i)=>r.IsDBNull(i)?null:r.GetInt64(i);
            ProcessContext? process=null;
            long? id=Number(17);
            if((id==null || !context.TryGetValue(id.Value,out process)) && r[3] is string json)
            {
                process=JsonSerializer.Deserialize<ProcessContext>(json);
                if(id!=null)context[id.Value]=process;
            }
            result.Add(new(r.GetString(0),r.GetInt64(1),r.GetInt64(2),process,r[4] as string,r[5] as string,
                (int?)Number(6),r[7] as string??"",Number(8),Number(9),(int?)Number(10),r.GetInt32(11),
                r[12] as string??"",r.GetBoolean(13),r[14] as string,r[15] as string,(int?)Number(16)){
                    JA3=r[18] as string,JA4=r[19] as string,JA3S=r[20] as string,ServerHash=r[21] as string,
                    Sni=r[22] as string,Alpn=r[23] as string,Version=Number(24) is long n?Capture.TlsMetadata.VersionCode((int)n):null,
                    Certificate=r[25] as string,Detected=r[26] as string});
        }
        return result;
    }

    internal List<LinkStat> Connections(ExploreFilter f,bool map,bool byAsn,long minimum,CancellationToken cancel=default)
    {
        using var c=Display();
        List<object?> args=[];
        var sql=Filtered(c,f,args,true);
        const string globe="""
            SELECT '',ip,sum(sent+received) volume,count(*),max(level),country,lat,lon,cc
            FROM matches WHERE local=0 GROUP BY ip
            """;
        const string graph="""
            SELECT image,CASE WHEN $asn=1 AND asn IS NOT NULL THEN 'AS'||asn ELSE coalesce(destination,ip) END endpoint,
                sum(sent+received) volume,count(*),max(level),NULL,NULL,NULL
            FROM matches GROUP BY image,endpoint
            """;
        using var q=c.Query(sql+(map?globe:graph)+" HAVING volume>=$minimum ORDER BY volume DESC,1,2 LIMIT 20001",[..args]);
        q.Parameters.AddWithValue("$minimum",minimum);
        if(!map)q.Parameters.AddWithValue("$asn",byAsn?1:0);
        using var registration=Interrupt(c,cancel);
        using var r=q.ExecuteReader();
        var list=new List<LinkStat>();
        while(r.Read())
        {
            cancel.ThrowIfCancellationRequested();
            var row=new LinkStat(r.GetString(0),r.GetString(1),r.GetInt64(2),r.GetInt32(3),r.GetInt32(4),
                r[5] as string,r.IsDBNull(6)?null:r.GetDouble(6),r.IsDBNull(7)?null:r.GetDouble(7));
            list.Add(map?CountryLabels.Position(row,r[8] as string):row);
        }
        return list;
    }

    internal List<ProcessBranch> Tree(ExploreFilter filter,CancellationToken cancel=default)
    {
        using var c=Display();
        List<object?> args=[];
        var sql=Filtered(c,filter,args,false);
        var terms=InvestigationQuery.Parse(filter.Text);
        bool family=terms.Terms.Count>0 && terms.Terms.All(t=>t.Field is "image" or "pid" or "created" or "hash" or "proc");
        // An explicitly requested parent need not have opened a socket itself.
        // Match it by identity, then include its descendants with their own activity.
        string chosen=family?terms.Bind(c,args,false):"0";
        const string activityOnly="""
            WITH events AS (
                SELECT coalesce(process_instance_id,(SELECT p.id FROM process_instances p
                   WHERE p.pid=json_extract(f.body,'$.Process.Pid') AND p.create_time_ms=json_extract(f.body,'$.Process.CreatedMs')
                    AND p.image_path=json_extract(f.body,'$.Process.Path'))) id,count(*) total,0 worst FROM flow_events f
                 WHERE ts_start_ms BETWEEN $p0 AND $p1 AND is_internal=0 AND $p2!=2 GROUP BY 1
                UNION ALL
                SELECT coalesce(process_instance_id,(SELECT p.id FROM process_instances p
                   WHERE p.pid=json_extract(f.body,'$.Process.Pid') AND p.create_time_ms=json_extract(f.body,'$.Process.CreatedMs')
                    AND p.image_path=json_extract(f.body,'$.Process.Path'))),0,0 FROM flow_events f
                 WHERE $p3=0 AND $p2!=1 AND is_internal=1 AND ts_start_ms BETWEEN $p0 AND $p1 GROUP BY 1
                UNION ALL
                SELECT coalesce(process_instance_id,(SELECT p.id FROM process_instances p
                   WHERE p.pid=json_extract(d.body,'$.Process.Pid') AND p.create_time_ms=json_extract(d.body,'$.Process.CreatedMs')
                    AND p.image_path=json_extract(d.body,'$.Process.Path'))),0,0 FROM dns_events d
                 WHERE ts_ms BETWEEN $p0 AND $p1 AND ($p3=0 AND $p2=0 OR
                    CASE WHEN json_extract(answers,'$[0]') IS NULL THEN 0 ELSE nw_internal(json_extract(answers,'$[0]')) END
                    = CASE WHEN $p3=1 THEN 0 ELSE $p2-1 END)
                 GROUP BY 1
                UNION ALL
                SELECT p.id,0,max(CASE a.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)
                FROM alerts a JOIN process_instances p ON p.pid=json_extract(a.process_json,'$.Pid')
                  AND p.create_time_ms=json_extract(a.process_json,'$.CreatedMs') AND p.image_path=json_extract(a.process_json,'$.Path')
                WHERE a.updated_ms BETWEEN $p0 AND $p1 AND ($p3=0 AND $p2=0 OR
                  CASE WHEN a.dest_ip IS NULL THEN 0 ELSE nw_internal(a.dest_ip) END
                  = CASE WHEN $p3=1 THEN 0 ELSE $p2-1 END)
                GROUP BY p.id
            ), counts AS (SELECT id,sum(total) total,max(worst) worst FROM events GROUP BY id)
            SELECT p.body,a.total,a.worst,a.id IS NOT NULL FROM process_instances p LEFT JOIN counts a ON a.id=p.id
             WHERE p.create_time_ms<=$p1 ORDER BY p.create_time_ms,p.id
            """;
        if(HideInternal && filter.Network==2)return [];
        bool plain=terms.Terms.Count==0 && filter.Exclusions is not {ExcludedDomains.Count:>0};
        using var q=c.Query(plain?activityOnly:sql+$"""
            , activity AS (
              SELECT pid,created,path,sum(CASE WHEN kind='Flow' AND local=0 THEN 1 ELSE 0 END) total,
                 max(CASE WHEN kind='Alert' THEN level ELSE 0 END) worst
              FROM enriched GROUP BY pid,created,path
            ), subjects AS (SELECT DISTINCT pid,created,path FROM matches),
            identities AS (SELECT id,body,pid,create_time_ms created,image_path path,image_key image,sha256 sha
              FROM process_instances WHERE create_time_ms<=$p1)
            SELECT p.body,a.total,a.worst,(s.path IS NOT NULL OR p.id IN (SELECT id FROM identities WHERE {chosen}))
            FROM identities p
            LEFT JOIN activity a ON a.pid=p.pid AND a.created=p.created AND a.path=p.path
            LEFT JOIN subjects s ON s.pid=p.pid AND s.created=p.created AND s.path=p.path
            ORDER BY p.created,p.id
            """,[..args]);
        using var registration=Interrupt(c,cancel);
        using var r=q.ExecuteReader();
        var nodes=new List<ProcessBranch>();
        var selected=new HashSet<ProcessBranch>(ReferenceEqualityComparer.Instance);
        while(r.Read())
        {
            cancel.ThrowIfCancellationRequested();
            var node=new ProcessBranch(JsonSerializer.Deserialize<ProcessContext>(r.GetString(0))!,
                r.IsDBNull(1)?0:r.GetInt64(1),r.IsDBNull(2)?0:r.GetInt32(2));
            nodes.Add(node);
            if(r.GetBoolean(3))selected.Add(node);
        }
        var index=nodes.Where(n=>n.Process.CreatedMs>0 && n.Process.Pid>0)
            .GroupBy(n=>(n.Process.Pid,n.Process.CreatedMs)).Where(g=>g.Count()==1).ToDictionary(g=>g.Key,g=>g.Single());
        ProcessBranch? Parent(ProcessContext p)=>!p.ParentUnverified && p.ParentCreatedMs>0 && p.ParentCreatedMs<p.CreatedMs &&
            index.TryGetValue((p.ParentPid,p.ParentCreatedMs),out var parent) &&
            (string.IsNullOrEmpty(p.Parent) || string.Equals(Path.GetFileName(p.Parent),parent.Name,StringComparison.OrdinalIgnoreCase))
                ?parent:null;
        if(family)
            foreach(var node in nodes)
                if(Parent(node.Process) is {} p && selected.Contains(p))selected.Add(node);
        foreach(var n in selected.ToArray())
            for(var p=Parent(n.Process);p!=null && selected.Add(p);p=Parent(p.Process)){}
        var roots=new List<ProcessBranch>();
        foreach(var n in nodes.Where(selected.Contains))
        {
            if(Parent(n.Process) is {} p)p.Children.Add(n);
            else roots.Add(n);
        }
        return roots;
    }
}
