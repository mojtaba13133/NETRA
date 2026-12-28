using Microsoft.Data.Sqlite;
using System.Text.Json;
using NetWatch.Detect;

namespace NetWatch.Data;

public sealed partial class Database
{
    internal static long RecordProcess(SqliteConnection c, ProcessContext p, long now)
    {
        return c.Number("""
            INSERT INTO process_instances(pid,create_time_ms,image_path,image_key,sha256,signer,sig_status,sig_source,
              parent_pid,parent_image,parent_create_time_ms,parent_unverified,cmdline,user,file_created_ms,file_modified_ms,
              motw_zone,orig_filename,first_seen_ms,body)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10,$p11,$p12,$p13,$p14,$p15,$p16,$p17,$p18,$p19)
            ON CONFLICT(pid,create_time_ms,image_path) DO UPDATE SET body=excluded.body,sig_status=excluded.sig_status,
              sha256=excluded.sha256,signer=excluded.signer,image_key=excluded.image_key,cmdline=excluded.cmdline,
              sig_source=excluded.sig_source,parent_pid=excluded.parent_pid,parent_image=excluded.parent_image,
              parent_create_time_ms=excluded.parent_create_time_ms,parent_unverified=excluded.parent_unverified
            RETURNING id
            """, p.Pid, p.CreatedMs, p.Path, p.ImageKey, p.Sha256, p.Signer, p.Signature, p.SignatureSource, p.ParentPid,
            p.Parent, p.ParentCreatedMs, p.ParentUnverified, p.CommandLine, p.User, p.FileCreatedMs, p.FileModifiedMs, p.Zone,
            p.OriginalFilename, now, JsonSerializer.Serialize(p));
    }

    private static FlowEvent Observe(SqliteConnection c, FlowEvent f)
    {
        var p = f.Process;
        if (f.Internal) return f;
        if (f.Country == null || f.Owner == null)
        {
            using var q = c.Query("SELECT country_code,coalesce(nullif(whois_org,''),org) FROM ip_info WHERE ip=$p0", f.RemoteIp);
            using var r = q.ExecuteReader();
            if (r.Read()) f = f with { Country = f.Country ?? r.GetString(0), Owner = f.Owner ?? r.GetString(1) };
        }
        // Quarantine prevents a pair from earning trust, not from having a history.
        // Keep its effective age at zero for rarity rules, but emit novelty only once.
        long age = c.Number("SELECT CASE WHEN needs_review=1 THEN -1 ELSE days_seen END FROM seen_pairs WHERE image_key=$p0 AND dest_key=$p1", p.ImageKey, f.Destination);
        bool newPair = age == 0;
        bool first = newPair && c.Number("SELECT EXISTS(SELECT 1 FROM seen_pairs WHERE image_key=$p0)", p.ImageKey) == 0;
        bool country = !string.IsNullOrEmpty(f.Country) && c.Exec("INSERT OR IGNORE INTO seen_countries VALUES($p0)", f.Country) > 0;
        bool changed = false, lost = false;
        if (p.Sha256 != null)
        {
            using (var q = c.Query("SELECT hash,signer,status FROM seen_files WHERE path=$p0", p.Path))
            using (var r = q.ExecuteReader())
                if (r.Read())
                {
                    changed = r.GetString(0) != p.Sha256 || (p.Signature != "Unknown" && (r.IsDBNull(1) ? null : r.GetString(1)) != p.Thumbprint);
                    lost = r.GetString(2) == "Valid" && p.Signature == "Unsigned";
                }
            c.Exec("INSERT OR REPLACE INTO seen_files VALUES($p0,$p1,$p2,$p3)", p.Path, p.Sha256, p.Thumbprint, p.Signature);
        }
        bool host = newPair && c.Number("SELECT COUNT(*) FROM seen_host_dest WHERE dest_key=$p0", f.Destination) == 0;
        if (newPair)
            c.Exec("""
                INSERT INTO seen_host_dest VALUES($p0,$p1,1) ON CONFLICT(dest_key)
                  DO UPDATE SET procs_count=procs_count+1,first_seen_ms=min(first_seen_ms,excluded.first_seen_ms)
                """, f.Destination, f.TimeMs);
        c.Exec("""
            INSERT INTO seen_pairs(image_key,dest_key,first_seen_ms,last_seen_ms,days_seen,process_json,ip,port,country,owner) VALUES($p0,$p1,$p2,$p2,1,$p3,$p4,$p5,$p6,$p7)
            ON CONFLICT(image_key,dest_key) DO UPDATE SET
             days_seen=days_seen+(excluded.last_seen_ms/86400000>last_seen_ms/86400000),
             last_seen_ms=max(last_seen_ms,excluded.last_seen_ms),process_json=excluded.process_json,
             ip=excluded.ip,port=excluded.port,country=excluded.country,owner=excluded.owner
            """, p.ImageKey, f.Destination, f.TimeMs, JsonSerializer.Serialize(p), f.RemoteIp, f.Port, f.Country, f.Owner);
        return f with { Facts = new(newPair, first, host, country, changed, lost, (int)Math.Max(0,age)) };
    }

    internal void ResetBaseline()
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        c.Exec("DELETE FROM seen_pairs; DELETE FROM seen_host_dest; DELETE FROM seen_files; DELETE FROM seen_countries; DELETE FROM internal_peers; DELETE FROM periodic_pairs; DELETE FROM review_items; DELETE FROM learning_state;");
        Audit(c, "reset learned pairs", null, null);
        tx.Commit();
    }

    internal List<ProcessContext> Ancestry(string path, int pid = 0, long created = 0)
    {
        var result = new List<ProcessContext>();
        using var c = Open();
        while (result.Count < 5)
        {
            using var q = c.Query("""
                SELECT body FROM process_instances WHERE image_path=$p0 COLLATE NOCASE AND
                ($p1=0 OR (pid=$p1 AND create_time_ms=$p2)) ORDER BY first_seen_ms DESC LIMIT 1
                """, path, pid, created);
            if (q.ExecuteScalar() is not string body) break;
            var p = JsonSerializer.Deserialize<ProcessContext>(body)!;
            result.Add(p);
            if (p.ParentUnverified || p.Parent == null || p.ParentCreatedMs >= p.CreatedMs) break;
            path = p.Parent; pid = p.ParentPid; created = p.ParentCreatedMs;
        }
        return result;
    }
}
