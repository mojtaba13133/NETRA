using Microsoft.Data.Sqlite;
using NetWatch.Detect;
using System.Text.Json;

namespace NetWatch.Data;

public sealed partial class Database
{
    private const string BehaviourSchema="""
        ALTER TABLE flow_events ADD COLUMN inbound INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE flow_events ADD COLUMN small_turns INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE traffic_minutes(minute_ms INTEGER,instance INTEGER,ip TEXT,port INTEGER,domain TEXT,dest_key TEXT,
            sent INTEGER,recv INTEGER,first_ms INTEGER,last_ms INTEGER,
            PRIMARY KEY(minute_ms,instance,ip,port,domain)) WITHOUT ROWID;
        CREATE TABLE staging_events(ts_ms INTEGER,tool TEXT,PRIMARY KEY(ts_ms,tool)) WITHOUT ROWID;
        CREATE TABLE ip_network(ip TEXT PRIMARY KEY,asn INTEGER NOT NULL);
        CREATE TABLE internal_peers(image_key TEXT,ip TEXT,first_ms INTEGER,PRIMARY KEY(image_key,ip)) WITHOUT ROWID;
        CREATE TABLE periodic_pairs(image_key TEXT,dest_key TEXT,kind TEXT,first_ms INTEGER,last_ms INTEGER,
            PRIMARY KEY(image_key,dest_key,kind)) WITHOUT ROWID;
        CREATE INDEX ix_query_history ON dns_events(image_key,registered_domain,ts_ms);
        """;

    internal static void RecordMinutes(SqliteConnection c,IEnumerable<FlowEvent> transfers,Func<ProcessContext,long,long> instance)
    {
        foreach(var group in transfers.Where(f=>!f.Internal && f.Kind==FlowKind.Transfer && (f.Sent>0||f.Received>0))
            .GroupBy(f=>(minute:f.TimeMs/60000*60000,f.Process,f.RemoteIp,f.Port,domain:f.Domain??"")))
        {
            var k=group.Key;
            c.Exec("""
                INSERT INTO traffic_minutes VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9)
                ON CONFLICT DO UPDATE SET sent=sent+excluded.sent,recv=recv+excluded.recv,
                first_ms=min(first_ms,excluded.first_ms),last_ms=max(last_ms,excluded.last_ms)
                """,k.minute,instance(k.Process,group.First().TimeMs),k.RemoteIp,k.Port,k.domain,group.First().Destination,
                group.Sum(x=>x.Sent),group.Sum(x=>x.Received),group.Min(x=>x.TimeMs),group.Max(x=>x.TimeMs));
        }
    }

    internal IEnumerable<FlowEvent> Transfers(long from,long to,IReadOnlySet<string>? images=null)
    {
        using var c=Open();
        using var q=c.Query("""
            SELECT m.first_ms,m.last_ms,m.ip,m.port,nullif(m.domain,''),m.sent,m.recv,p.body,p.id
            FROM traffic_minutes m JOIN process_instances p ON m.instance=p.id
            WHERE minute_ms BETWEEN $p0 AND $p1 AND m.last_ms>=$p2 AND m.first_ms<=$p1
            """,from-from%60000,to,from);
        if(images!=null)
        {
            q.CommandText+=" AND p.image_key IN (SELECT value FROM json_each($images))";
            q.Parameters.AddWithValue("$images",JsonSerializer.Serialize(images));
        }
        q.CommandText+=" ORDER BY minute_ms";
        using var r=q.ExecuteReader();
        var cache=new Dictionary<long,ProcessContext>();
        while(r.Read())
        {
            var id=r.GetInt64(8);
            if(!cache.TryGetValue(id,out var p))cache[id]=p=JsonSerializer.Deserialize<ProcessContext>(r.GetString(7))!;
            yield return new FlowEvent(r.GetInt64(0),p,r.GetString(2),r.GetInt32(3),Domain:r[4] as string,
                Sent:r.GetInt64(5),Received:r.GetInt64(6)){LastMs=r.GetInt64(1)};
        }
    }

    internal IEnumerable<FlowEvent> Overlapping(long from,long now,bool longOnly,long minAge,long minBytes=0)
    {
        using var c=Open();
        using var q=c.Query("""
            SELECT f.ts_start_ms,f.ts_last_ms,f.remote_ip,f.remote_port,f.domain,f.proto,f.bytes_sent,f.bytes_recv,
                f.small_turns,f.closed,p.body,f.id FROM flow_events f INDEXED BY ix_flow_last JOIN process_instances p ON f.process_instance_id=p.id
            WHERE f.is_internal=0 AND f.inbound=0 AND f.ts_start_ms<=$p0 AND f.ts_last_ms BETWEEN $p1 AND $p0 AND f.bytes_sent>=$p4
            AND ($p2=0 OR f.ts_last_ms-f.ts_start_ms>=$p3)
            """,now,from,longOnly,minAge,minBytes);
        using var r=q.ExecuteReader();
        while(r.Read())yield return new FlowEvent(r.GetInt64(0),JsonSerializer.Deserialize<ProcessContext>(r.GetString(10))!,
            r.GetString(2),r.GetInt32(3),r.GetString(5),r[4] as string,r.GetInt64(6),r.GetInt64(7))
            {LastMs=r.GetInt64(1),SmallTurns=r.GetInt32(8),Closed=r.GetBoolean(9),FlowId=r.GetInt64(11)};
    }

    internal void RememberTools(IEnumerable<(long Time,string Tool)> starts)
    {
        using var c=Open();
        using var tx=c.BeginTransaction();
        foreach(var (time,tool) in starts)c.Exec("INSERT OR IGNORE INTO staging_events VALUES($p0,$p1)",time,tool);
        tx.Commit();
    }
}
