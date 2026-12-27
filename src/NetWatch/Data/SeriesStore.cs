using Microsoft.Data.Sqlite;
using System.Text.Json;
using NetWatch.Detect;
using NetWatch.Models;
using NetWatch.Enrich;

namespace NetWatch.Data;

public sealed partial class Database
{
    // v2 rows are immutable completed observations with a JSON body. Preserve
    // them as-is. New rows reference the process once and store scalar fields.
    private const string SeriesSchema = """
        ALTER TABLE flow_events ADD COLUMN process_instance_id INTEGER;
        ALTER TABLE flow_events ADD COLUMN proto_hint TEXT;
        ALTER TABLE flow_events ADD COLUMN short_failed INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE flow_events ADD COLUMN closed INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE flow_events ADD COLUMN streamed INTEGER NOT NULL DEFAULT 0;
        -- Bare-IP observations do not need a domain index entry.
        DROP INDEX IF EXISTS ix_flow_domain;
        CREATE INDEX ix_flow_domain ON flow_events(domain COLLATE NOCASE,ts_start_ms) WHERE domain IS NOT NULL;
        CREATE INDEX ix_flow_ip ON flow_events(remote_ip,ts_start_ms);
        CREATE INDEX ix_flow_open ON flow_events(ts_start_ms) WHERE closed=0;
        ALTER TABLE dns_events ADD COLUMN process_instance_id INTEGER;
        ALTER TABLE dns_events ADD COLUMN registered_domain TEXT;
        ALTER TABLE dns_events ADD COLUMN query_status INTEGER;
        ALTER TABLE dns_events ADD COLUMN query_options TEXT;
        ALTER TABLE dns_events ADD COLUMN source_event INTEGER;
        CREATE INDEX ix_dns_dom ON dns_events(registered_domain,ts_ms);
        CREATE TABLE dns_debug(id INTEGER PRIMARY KEY,ts_ms INTEGER,event_id INTEGER,pid INTEGER,qname TEXT,
            qtype INTEGER,status INTEGER,fields TEXT);
        CREATE INDEX ix_dns_debug_time ON dns_debug(ts_ms);
        CREATE TABLE flow_rollup_hourly(
            hour_ms INTEGER,image_key TEXT,dest_key TEXT,flows INTEGER,bytes_sent INTEGER,bytes_recv INTEGER,
            uniq_ports INTEGER,failed INTEGER,PRIMARY KEY(hour_ms,image_key,dest_key)) WITHOUT ROWID;
        CREATE TABLE dns_rollup_hourly(
            hour_ms INTEGER,image_key TEXT,registered_domain TEXT,queries INTEGER,nxdomain INTEGER,
            uniq_subdomains INTEGER,PRIMARY KEY(hour_ms,image_key,registered_domain)) WITHOUT ROWID;
        CREATE TABLE flow_export_hourly(
            hour_ms INTEGER,image_key TEXT,dest_key TEXT,proto TEXT,port INTEGER,is_internal INTEGER,
            sent INTEGER,recv INTEGER,observations INTEGER,
            PRIMARY KEY(hour_ms,image_key,dest_key,proto,port,is_internal)) WITHOUT ROWID;
        """;

    // Standalone snapshots, including test fixtures, are already complete.
    internal List<FlowEvent> StoreEvents(IEnumerable<FlowEvent> flows, IEnumerable<DnsEvent> dns,
        IEnumerable<ProcessContext>? parents = null,bool includeMinutes=true) =>
        CommitSeries(flows.Select(f => new FlowSlot(f with { Closed = true, LastMs = Math.Max(f.TimeMs, f.LastMs) })).ToArray(),
            dns.ToArray(), parents ?? [], [], [], [], false,transfers:includeMinutes?null:[]);

    internal List<FlowEvent> CommitSeries(IReadOnlyCollection<FlowSlot> slots, IReadOnlyList<DnsEvent> dns,
        IEnumerable<ProcessContext> parents, IReadOnlyCollection<ConnectionDelta> deltas,
        IReadOnlyList<DnsEvent> debug, IReadOnlyList<FlowEvent> export, bool streamed = true,
        IEnumerable<FlowEvent>? untracked = null,IEnumerable<FlowEvent>? transfers=null)
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        UpsertBatch(c, tx, deltas);
        UpsertSamples(c, tx, deltas);
        var processes = new Dictionary<ProcessContext, long>();
        long Instance(ProcessContext process, long time)
        {
            if (!processes.TryGetValue(process, out long id)) processes[process] = id = RecordProcess(c, process, time);
            return id;
        }
        foreach (var p in parents) Instance(p, Now);
        if(transfers!=null || !streamed)RecordMinutes(c,transfers??slots.Select(s=>s.Snapshot),Instance);
        var updates = new List<(FlowSlot slot, FlowEvent saved)>(slots.Count);
        var observed = new List<FlowEvent>(slots.Count);
        using var flow = c.Query("""
            INSERT INTO flow_events(id,ts_start_ms,ts_last_ms,process_instance_id,image_key,proto,proto_hint,
             local_ip,local_port,remote_ip,remote_port,domain,dest_key,bytes_sent,bytes_recv,is_internal,short_failed,closed,streamed,inbound,small_turns)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10,$p11,$p12,$p13,$p14,$p15,$p16,$p17,$p18,$p19,$p20)
            ON CONFLICT(id) DO UPDATE SET ts_start_ms=excluded.ts_start_ms,ts_last_ms=excluded.ts_last_ms,
             domain=excluded.domain,dest_key=excluded.dest_key,image_key=excluded.image_key,
             process_instance_id=excluded.process_instance_id,bytes_sent=excluded.bytes_sent,bytes_recv=excluded.bytes_recv,
             small_turns=excluded.small_turns,closed=excluded.closed,short_failed=excluded.short_failed RETURNING id
            """, new object?[21]);
        // Consecutive observations of an identical image and destination in a
        // single batch share baseline state. Record the last time once per run.
        FlowEvent? previous = null;
        long previousTime = 0;
        void SaveLast()
        {
            if (previous != null && previousTime > previous.LastMs)
                c.Exec("UPDATE seen_pairs SET last_seen_ms=max(last_seen_ms,$p0) WHERE image_key=$p1 AND dest_key=$p2",
                    previousTime, previous.Process.ImageKey, previous.Destination);
        }
        foreach (var slot in slots)
        {
            var f = slot.Snapshot;
            var instance = Instance(f.Process, f.TimeMs);
            // Do not retrigger detections just because the idle timer expired.
            if (slot.Observed)
            {
                if (previous != null && !f.Internal && previous.Process == f.Process && previous.Domain == f.Domain &&
                   previous.RemoteIp == f.RemoteIp && previous.Port == f.Port && previous.LastMs / Day == f.LastMs / Day &&
                   (f.Country == null || f.Country == previous.Country) && (f.Owner == null || f.Owner == previous.Owner))
                {
                    previousTime = Math.Max(previousTime, f.LastMs);
                    f = f with { Country = previous.Country, Owner = previous.Owner, Facts = new(Days: Math.Max(1, previous.Facts.Days)) };
                }
                else
                {
                    SaveLast();
                    var facts = Observe(c, f with { TimeMs = f.LastMs });
                    f = facts with { TimeMs = f.TimeMs };
                    previous = f;
                    previousTime = f.LastMs;
                }
            }
            Bind(flow, f.FlowId == 0 ? null : f.FlowId, f.TimeMs, f.LastMs, instance, f.Process.ImageKey, f.Protocol, f.ProtoHint,
                f.LocalIp, f.LocalPort, f.RemoteIp, f.Port, f.Domain, f.Destination, f.Sent, f.Received, f.Internal, f.ShortFailed, f.Closed, streamed,f.Inbound,f.SmallTurns);
            var saved = f with { FlowId = (long)flow.ExecuteScalar()! };
            updates.Add((slot, saved));
            observed.Add(saved with { Existing=f.FlowId!=0, ClosureOnly = !slot.Observed });
        }
        SaveLast();
        foreach (var f in untracked ?? [])
        {
            Instance(f.Process, f.TimeMs);
            observed.Add(Observe(c, f));
        }
        using var query = c.Query("""
            INSERT INTO dns_events(ts_ms,process_instance_id,image_key,qname,registered_domain,qtype,
              rcode,answers,ttl,query_status,query_options,source_event)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10,$p11)
            """, new object?[12]);
        foreach (var d in dns)
        {
            Bind(query, d.TimeMs, d.Process == null ? null : Instance(d.Process, d.TimeMs), d.Process?.ImageKey, d.QName,
                d.RegisteredDomain ?? PublicSuffixList.Current.Registered(d.QName), d.QType, d.Rcode,
                JsonSerializer.Serialize(d.Answers), d.TtlSeconds, d.QueryStatus, d.QueryOptions, d.EventId);
            query.ExecuteNonQuery();
        }
        foreach (var e in debug)
            c.Exec("INSERT INTO dns_debug(ts_ms,event_id,pid,qname,qtype,status,fields) VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6)",
                e.TimeMs, e.EventId, e.Process?.Pid, e.QName, e.QType, e.QueryStatus, e.Fields);
        foreach (var e in export)
            c.Exec("""
                INSERT INTO flow_export_hourly VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,1)
                ON CONFLICT DO UPDATE SET sent=sent+excluded.sent,recv=recv+excluded.recv,observations=observations+1
                """, e.TimeMs - e.TimeMs % 3600000, e.Process.ImageKey, e.Destination, e.Protocol, e.Port, e.Internal, e.Sent, e.Received);
        tx.Commit();
        foreach (var (slot, saved) in updates) slot.Snapshot = saved with { Facts = new() };
        return observed;
    }

    private static void Bind(SqliteCommand q, params object?[] values)
    {
        for (int i = 0; i < values.Length; i++) q.Parameters[i].Value = values[i] ?? DBNull.Value;
    }

    internal void CloseOrphans()
    {
        using var c = Open();
        c.Exec("UPDATE flow_events SET closed=1 WHERE closed=0");
    }

    public IEnumerable<FlowEvent> Flows(long from, long to) => Flows(from, to, null, null);

    public IEnumerable<FlowEvent> Flows(long from, long to, string? imageKey, string? destKey,bool display=false)
    {
        using var c = display?Display():Open();
        using var cmd = c.Query("""
            SELECT f.id,f.ts_start_ms,f.ts_last_ms,f.remote_ip,f.remote_port,f.proto,f.domain,f.bytes_sent,
             f.bytes_recv,f.local_ip,f.local_port,f.is_internal,f.short_failed,f.closed,f.body,p.body,f.inbound,f.small_turns
            FROM flow_events f LEFT JOIN process_instances p ON f.process_instance_id=p.id
            WHERE f.ts_start_ms BETWEEN $p0 AND $p1
            """, from, to);
        if (imageKey != null) { cmd.CommandText += " AND f.image_key=$image"; cmd.Parameters.AddWithValue("$image", imageKey); }
        if (destKey != null) { cmd.CommandText += " AND f.dest_key=$dest"; cmd.Parameters.AddWithValue("$dest", destKey); }
        cmd.CommandText += " ORDER BY f.ts_start_ms,f.id";
        using var r = cmd.ExecuteReader();
        var cache=new Dictionary<string,ProcessContext>();
        ProcessContext ReadProcess(string json)
        {
            if(cache.Count>4096)cache.Clear();
            if(!cache.TryGetValue(json,out var p))cache[json]=p=JsonSerializer.Deserialize<ProcessContext>(json)!;
            return p;
        }
        while (r.Read())
        {
            var f = !r.IsDBNull(14) ? JsonSerializer.Deserialize<FlowEvent>(r.GetString(14))! :
                new FlowEvent(r.GetInt64(1), ReadProcess(r.GetString(15)),
                    r.GetString(3), r.GetInt32(4), r.GetString(5), r.IsDBNull(6) ? null : r.GetString(6),
                    r.GetInt64(7), r.GetInt64(8), r.GetString(9), r.GetInt32(10), r.GetBoolean(11));
            yield return f with { FlowId = r.GetInt64(0), LastMs = r.GetInt64(2), ShortFailed = r.GetBoolean(12), Closed = r.GetBoolean(13),Inbound=r.GetBoolean(16),SmallTurns=r.GetInt32(17) };
        }
    }

    public IEnumerable<DnsEvent> Dns(long from,long to)=>Dns(from,to,false);
    internal IEnumerable<DnsEvent> Dns(long from, long to,bool display)
    {
        using var c = display?Display():Open();
        using var cmd = c.Query("""
            SELECT d.ts_ms,d.qname,d.qtype,d.rcode,d.answers,d.ttl,d.registered_domain,d.query_status,d.query_options,
              d.source_event,d.body,p.body FROM dns_events d LEFT JOIN process_instances p ON d.process_instance_id=p.id
              WHERE d.ts_ms BETWEEN $p0 AND $p1 ORDER BY d.ts_ms,d.id
            """, from, to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            if (!r.IsDBNull(10))
            {
                var old = JsonSerializer.Deserialize<DnsEvent>(r.GetString(10))!;
                yield return old with { RegisteredDomain = PublicSuffixList.Current.Registered(old.QName),
                    Answers=display && !r.IsDBNull(4)?JsonSerializer.Deserialize<string[]>(r.GetString(4))!:old.Answers };
                continue;
            }
            yield return new DnsEvent(r.GetInt64(0), r.IsDBNull(11) ? null : JsonSerializer.Deserialize<ProcessContext>(r.GetString(11)),
                r.GetString(1), r.GetInt32(2), r.IsDBNull(3) ? null : r.GetString(3),
                JsonSerializer.Deserialize<string[]>(r.GetString(4))!, r.IsDBNull(5) ? null : r.GetInt32(5))
            {
                RegisteredDomain = r.IsDBNull(6) ? null : r.GetString(6),
                QueryStatus = r.IsDBNull(7) ? null : r.GetInt64(7),
                QueryOptions = r.IsDBNull(8) ? null : r.GetString(8),
                EventId = r.GetInt32(9)
            };
        }
    }
}
