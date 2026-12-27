using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Detect;

namespace NetWatch.Data;

internal static class Sql
{
    internal static SqliteCommand Query(this SqliteConnection c, string sql, params object?[] values)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        for (int i = 0; i < values.Length; i++) cmd.Parameters.AddWithValue("$p" + i, values[i] ?? DBNull.Value);
        return cmd;
    }
    internal static long Number(this SqliteConnection c, string sql, params object?[] values)
    {
        using var q = c.Query(sql, values);
        var r = q.ExecuteScalar();
        return r is null or DBNull ? 0 : Convert.ToInt64(r);
    }
    internal static int Exec(this SqliteConnection c, string sql, params object?[] values)
    {
        using var q = c.Query(sql, values);
        return q.ExecuteNonQuery();
    }
}

public sealed partial class Database : IDataWindow
{
    private static readonly string[] Migrations = [
        """
        CREATE TABLE schema_version(version INTEGER NOT NULL);
        CREATE TABLE alerts(
         id INTEGER PRIMARY KEY, created_ms INTEGER, updated_ms INTEGER, status TEXT, severity TEXT, score INTEGER,
         title TEXT, subject_key TEXT, process_image TEXT, process_sha256 TEXT, dest_key TEXT, dest_ip TEXT,
         dest_domain TEXT, reasons_json TEXT, evidence_json TEXT, ack_by TEXT, note TEXT,
         process_json TEXT, port INTEGER, country TEXT, owner TEXT, notified INTEGER DEFAULT 0);
        CREATE INDEX ix_alert_subject ON alerts(subject_key,updated_ms);
        CREATE INDEX ix_alert_time ON alerts(updated_ms);
        CREATE TABLE alert_signals(id INTEGER PRIMARY KEY,alert_id INTEGER NOT NULL,detector TEXT,weight INTEGER,
          time_ms INTEGER,reasons_json TEXT,evidence_json TEXT,title TEXT,critical INTEGER);
        CREATE INDEX ix_signals ON alert_signals(alert_id,time_ms);
        CREATE TABLE suppressions(id INTEGER PRIMARY KEY,created_ms INTEGER,expires_ms INTEGER,
          scope_process_key TEXT,scope_dest_key TEXT,scope_detector TEXT,reason TEXT);
        CREATE TABLE config_audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,before_json TEXT,after_json TEXT);
        CREATE TABLE health_log(id INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,message TEXT);
        CREATE TABLE flow_events(id INTEGER PRIMARY KEY,ts_start_ms INTEGER,ts_last_ms INTEGER,image_key TEXT,
          proto TEXT,local_ip TEXT,local_port INTEGER,remote_ip TEXT,remote_port INTEGER,domain TEXT,dest_key TEXT,
          bytes_sent INTEGER,bytes_recv INTEGER,is_internal INTEGER,body TEXT);
        CREATE INDEX ix_flow_time ON flow_events(ts_start_ms);
        CREATE INDEX ix_flow_pd ON flow_events(image_key,dest_key,ts_start_ms);
        CREATE TABLE dns_events(id INTEGER PRIMARY KEY,ts_ms INTEGER,image_key TEXT,qname TEXT,qtype INTEGER,
          rcode TEXT,answers TEXT,ttl INTEGER,body TEXT);
        CREATE INDEX ix_dns_time ON dns_events(ts_ms);
        """,
        """
        CREATE TABLE process_instances(
          id INTEGER PRIMARY KEY,pid INTEGER,create_time_ms INTEGER,image_path TEXT,image_key TEXT,sha256 TEXT,signer TEXT,
          sig_status TEXT,sig_source TEXT,parent_pid INTEGER,parent_image TEXT,parent_create_time_ms INTEGER,parent_unverified INTEGER,
          cmdline TEXT,user TEXT,file_created_ms INTEGER,file_modified_ms INTEGER,motw_zone INTEGER,orig_filename TEXT,
          first_seen_ms INTEGER,body TEXT,UNIQUE(pid,create_time_ms,image_path));
        CREATE INDEX ix_process_path ON process_instances(image_path COLLATE NOCASE,first_seen_ms);
        CREATE TABLE seen_pairs(image_key TEXT,dest_key TEXT,first_seen_ms INTEGER,last_seen_ms INTEGER,days_seen INTEGER,
          process_json TEXT,ip TEXT,port INTEGER,country TEXT,owner TEXT,PRIMARY KEY(image_key,dest_key));
        CREATE INDEX ix_seen_dest ON seen_pairs(dest_key);
        CREATE INDEX ix_seen_ip ON seen_pairs(ip);
        CREATE INDEX ix_flow_domain ON flow_events(domain COLLATE NOCASE,ts_start_ms);
        CREATE TABLE seen_host_dest(dest_key TEXT PRIMARY KEY,first_seen_ms INTEGER,procs_count INTEGER);
        CREATE TABLE seen_files(path TEXT PRIMARY KEY COLLATE NOCASE,hash TEXT,signer TEXT,status TEXT);
        CREATE TABLE seen_countries(country TEXT PRIMARY KEY);
        CREATE TABLE timed_blocks(rule_name TEXT PRIMARY KEY,kind TEXT,target TEXT,created_ms INTEGER,expires_ms INTEGER,
          until_reboot INTEGER,boot_ms INTEGER,reason TEXT,alert_id INTEGER,addresses TEXT,state TEXT);
        CREATE TABLE export_queue(id INTEGER PRIMARY KEY,sink TEXT,body TEXT,attempts INTEGER,due_ms INTEGER,bytes INTEGER,kind TEXT);
        CREATE INDEX ix_delivery ON export_queue(sink,due_ms);
        CREATE TABLE export_cursor(through_ms INTEGER);
        INSERT INTO export_cursor VALUES(0);
        CREATE TABLE export_size(bytes INTEGER);
        INSERT INTO export_size VALUES(0);
        CREATE TRIGGER queue_add AFTER INSERT ON export_queue BEGIN UPDATE export_size SET bytes=bytes+new.bytes; END;
        CREATE TRIGGER queue_del AFTER DELETE ON export_queue BEGIN UPDATE export_size SET bytes=bytes-old.bytes; END;
        CREATE TABLE vt_hash_cache(sha256 TEXT PRIMARY KEY,checked_ms INTEGER,result TEXT);
        CREATE INDEX ix_alert_dest ON alerts(dest_key,status);
        CREATE TABLE vt_recheck(dest TEXT PRIMARY KEY,signal_ms INTEGER);
        """,
        SeriesSchema,
        TrustSchema,
        BehaviourSchema,
        """
        CREATE TABLE popular_domains(domain TEXT PRIMARY KEY, rank INTEGER NOT NULL) WITHOUT ROWID;
        CREATE UNIQUE INDEX ix_popular_rank ON popular_domains(rank);
        CREATE TABLE popularity_meta(downloaded_ms INTEGER, list_id TEXT, rows INTEGER, modified TEXT, requested INTEGER);
        """,
        """
        CREATE TABLE IF NOT EXISTS ip_info (
            ip            TEXT PRIMARY KEY,
            country_code  TEXT NOT NULL DEFAULT '',
            country       TEXT NOT NULL DEFAULT '',
            org           TEXT NOT NULL DEFAULT '',
            whois_org     TEXT NOT NULL DEFAULT '',
            whois_country TEXT NOT NULL DEFAULT '',
            whois_net     TEXT NOT NULL DEFAULT '',
            updated       TEXT NOT NULL DEFAULT ''
        );
        ALTER TABLE ip_info ADD COLUMN latitude REAL;
        ALTER TABLE ip_info ADD COLUMN longitude REAL;
        """,
        """
        CREATE TABLE ioc_entries(
          type TEXT NOT NULL, value TEXT NOT NULL, port INTEGER, source TEXT NOT NULL,
          tag TEXT NOT NULL, confidence INTEGER NOT NULL, added_ms INTEGER NOT NULL,
          expires_ms INTEGER, link TEXT);
        CREATE UNIQUE INDEX ioc_source ON ioc_entries(source,type,value,ifnull(port,0));
        CREATE TABLE feed_status(source TEXT PRIMARY KEY, updated_ms INTEGER NOT NULL, next_ms INTEGER NOT NULL,
          failures INTEGER NOT NULL, error TEXT, etag TEXT, modified TEXT, endpoint TEXT);
        CREATE TABLE domain_age(registered_domain TEXT PRIMARY KEY,created_ms INTEGER,registrar TEXT,checked_ms INTEGER NOT NULL);
        """,
        """
        CREATE TABLE tls_fingerprints(id INTEGER PRIMARY KEY,flow_id INTEGER UNIQUE, image_key TEXT NOT NULL,
            observed_ms INTEGER NOT NULL, remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL,
            ja3 TEXT, ja3s TEXT, ja4 TEXT, server_hash TEXT, sni TEXT, alpn TEXT, tls_version INTEGER, certificate_json TEXT);
        CREATE INDEX ix_tls_image ON tls_fingerprints(image_key,observed_ms);
        CREATE TABLE image_fingerprints(image_key TEXT,kind TEXT,value TEXT,first_ms INTEGER,last_ms INTEGER,
            observations INTEGER NOT NULL,PRIMARY KEY(image_key,kind,value));
        CREATE TABLE packet_evidence(alert_id INTEGER PRIMARY KEY,created_ms INTEGER NOT NULL,bytes INTEGER NOT NULL);
        CREATE TABLE packet_protocol(flow_id INTEGER PRIMARY KEY,protocol TEXT NOT NULL);
        CREATE TABLE packet_icmp(subject TEXT PRIMARY KEY,checked_ms INTEGER,mean_bytes REAL,peak_bytes INTEGER,rate REAL);
        """,
        """
        CREATE TABLE response_session(singleton INTEGER PRIMARY KEY CHECK(singleton=1), session_id TEXT NOT NULL,
            mode TEXT NOT NULL, expires_ms INTEGER NOT NULL, state TEXT NOT NULL, plan_json TEXT NOT NULL);
        CREATE TABLE response_snapshots(alert_id INTEGER PRIMARY KEY, created_ms INTEGER NOT NULL, path TEXT NOT NULL,
            image_hash TEXT NOT NULL, archived INTEGER NOT NULL);
        CREATE TABLE domain_refresh(rule_name TEXT PRIMARY KEY, next_ms INTEGER NOT NULL, shared INTEGER NOT NULL,
            error TEXT, pending TEXT);
        """
    ];

    private void Migrate(SqliteConnection c)
    {
        var version = c.Number("SELECT COUNT(*) FROM sqlite_master WHERE name='schema_version'") == 0
            ? 0 : c.Number("SELECT MAX(version) FROM schema_version");
        if (version > Migrations.Length) throw new InvalidDataException("This database requires a newer NetWatch.");
        if (version == Migrations.Length) return;
        if (c.Number("SELECT COUNT(*) FROM sqlite_master WHERE type='table'") > 0)
        {
            var path = DbPath + $".before-v{version + 1}-{DateTime.UtcNow:yyyyMMddHHmmssfff}.bak";
            using var backup = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
            backup.Open();
            c.BackupDatabase(backup);
        }
        foreach (var (table, column) in new[] { ("vt_whitelist", "dest"), ("samples", "protocol") })
            if (c.Number("SELECT COUNT(*) FROM sqlite_master WHERE name=$p0", table) > 0 &&
                c.Number("SELECT COUNT(*) FROM pragma_table_info($p0) WHERE name=$p1", table, column) == 0)
                throw new InvalidDataException($"Unsupported legacy {table} layout. Backup created. Original retained.");
        while (version < Migrations.Length)
        {
            using var tx = c.BeginTransaction();
            c.Exec(Migrations[version++]);
            c.Exec("INSERT INTO schema_version VALUES ($p0)", version);
            tx.Commit();
        }
    }

    internal static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    internal static void Audit(SqliteConnection c, string action, object? before, object? after)
        => c.Exec("INSERT INTO config_audit(ts,actor,action,before_json,after_json) VALUES($p0,$p1,$p2,$p3,$p4)",
            Now, Environment.UserName, action, JsonSerializer.Serialize(before), JsonSerializer.Serialize(after));
    internal Response.ResponseService? Response;
    internal Func<DetectorSettings>? Logging;
    private readonly object logLock=new();
    internal void Health(string kind, string message)
    {
        using var c = Open();
        c.Exec("INSERT INTO health_log(ts,kind,message) VALUES($p0,$p1,$p2)", Now, kind, message);
        if(Logging?.Invoke() is not { AppLogKiB:>0 } o)return;
        int level=kind switch{"error"=>3,"warning"=>2,_=>1};
        if(o.LogLevel==0 || level<o.LogLevel)return;
        try
        {
            lock(logLock)
            {
                var file=Path.Combine(Path.GetDirectoryName(DbPath)!,"health.log");
                int cap=Math.Clamp(o.AppLogKiB,1,10240)*1024;
                var text=$"{DateTimeOffset.UtcNow:O}  {kind}  {message[..Math.Min(200,message.Length)].ReplaceLineEndings(" ")}\n";
                if(File.Exists(file) && new FileInfo(file).Length+System.Text.Encoding.UTF8.GetByteCount(text)>cap)
                    File.Move(file,file+".1",true);
                File.AppendAllText(file,text);
            }
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException){System.Diagnostics.Trace.WriteLine(ex);}
    }
    internal void Audit(string action, object? before, object? after)
    {
        using var c = Open();
        Audit(c, action, before, after);
    }

}
