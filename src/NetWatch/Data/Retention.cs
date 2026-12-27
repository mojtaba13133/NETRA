using Microsoft.Data.Sqlite;
using NetWatch.Detect;
using System.IO;

namespace NetWatch.Data;

internal record HistoryStats(long Size, long Flows, long Dns, long Active, long FlowHours, long DnsHours,
    long Failed, long Debug, string? LastMaintenance, string? LastVacuum, bool SuffixList);

public sealed partial class Database
{
    internal const long Hour = 3600000, Day = 24 * Hour;
    private const int Chunk = 2000;
    internal HistoryStats StorageStats()
    {
        using var c = Open();
        long Size(string path) => File.Exists(path) ? new FileInfo(path).Length : 0;
        return new(Size(DbPath) + Size(DbPath + "-wal"), c.Number("SELECT COUNT(*) FROM flow_events"),
            c.Number("SELECT COUNT(*) FROM dns_events"), c.Number("SELECT COUNT(*) FROM flow_events WHERE closed=0"),
            c.Number("SELECT COUNT(DISTINCT hour_ms) FROM flow_rollup_hourly"),
            c.Number("SELECT COUNT(DISTINCT hour_ms) FROM dns_rollup_hourly"),
            c.Number("SELECT COUNT(*) FROM flow_events WHERE short_failed=1"),
            c.Number("SELECT COUNT(*) FROM dns_debug"), GetMeta("series_maintenance"), GetMeta("series_vacuum"),
            Enrich.PublicSuffixList.Current.Available);
    }

    private const string FlowRollup = """
        INSERT INTO flow_rollup_hourly(hour_ms,image_key,dest_key,flows,bytes_sent,bytes_recv,uniq_ports,failed)
        SELECT $p0,image_key,dest_key,COUNT(*),SUM(bytes_sent),SUM(bytes_recv),COUNT(DISTINCT remote_port),SUM(short_failed)
        FROM flow_events WHERE ts_start_ms>=$p0 AND ts_start_ms<$p1 AND closed=1
        GROUP BY image_key,dest_key
        """;
    private const string DnsRollup = """
        INSERT INTO dns_rollup_hourly(hour_ms,image_key,registered_domain,queries,nxdomain,uniq_subdomains)
        SELECT $p0,image,reg,COUNT(*),SUM(CASE WHEN rcode='NXDOMAIN' THEN 1 ELSE 0 END),
               COUNT(DISTINCT CASE WHEN reg<>'' AND qname<>reg THEN qname END)
        FROM (
          SELECT coalesce(image_key,'') image,coalesce(registered_domain,nw_psl(qname),'') reg,
                 lower(rtrim(qname,'.')) qname,rcode FROM dns_events WHERE ts_ms>=$p0 AND ts_ms<$p1
        ) GROUP BY image,reg
        """;

    // A UTC start hour is the unit of atomicity. It is never split across
    // transactions, so retrying cannot double-count or sum distinct counts.
    internal void Retain(StorageSettings o, long now, CancellationToken cancel = default)
    {
        if (!o.AutoRetention) return;
        if (o.Validate() is { } why) throw new ArgumentException(why);
        long end = now - now % Hour;
        long rawCut = end - o.RawDays * Day, rollCut = end - o.RollupDays * Day;
        using var c = Open();
        c.Exec("DELETE FROM domain_age WHERE checked_ms<=$p0",now-30*Day);
        c.Exec("DELETE FROM traffic_minutes WHERE minute_ms<$p0; DELETE FROM staging_events WHERE ts_ms<$p0",rawCut);
        c.CreateFunction<string, string?>("nw_psl", Enrich.PublicSuffixList.Current.Registered, isDeterministic: true);
        void Compact(string table, string column, string sql, bool flows)
        {
            long cursor = 0;
            while (cursor < rawCut)
            {
                cancel.ThrowIfCancellationRequested();
                using var first = c.Query($"SELECT MIN({column}) FROM {table} WHERE {column}>=$p0 AND {column}<$p1", cursor, rawCut);
                if (first.ExecuteScalar() is not long ts) break;
                long hour = ts - ts % Hour;
                cursor = hour + Hour;
                using var tx = c.BeginTransaction();
                // Wait for the final byte counters of every lifetime in this hour.
                if (flows && c.Number("SELECT EXISTS(SELECT 1 FROM flow_events WHERE closed=0 AND ts_start_ms>=$p0 AND ts_start_ms<$p1)", hour, cursor) != 0)
                    continue;
                if (hour >= rollCut) c.Exec(sql, hour, cursor);
                int deleted;
                do
                {
                    cancel.ThrowIfCancellationRequested();
                    deleted = c.Exec($"""
                        DELETE FROM {table} WHERE id IN (SELECT id FROM {table}
                          WHERE {column}>=$p0 AND {column}<$p1 LIMIT {Chunk})
                        """, hour, cursor);
                } while (deleted == Chunk);
                tx.Commit();
            }
        }
        Compact("flow_events", "ts_start_ms", FlowRollup, true);
        Compact("dns_events", "ts_ms", DnsRollup, false);
        void Trim(string query, long cutoff)
        {
            int deleted;
            do
            {
                cancel.ThrowIfCancellationRequested();
                deleted = c.Exec(query, cutoff);
            } while (deleted == Chunk);
        }
        Trim($"DELETE FROM dns_debug WHERE id IN (SELECT id FROM dns_debug WHERE ts_ms<$p0 LIMIT {Chunk})", rawCut);
        const string keys = "hour_ms,image_key,dest_key,proto,port,is_internal";
        Trim($"DELETE FROM flow_export_hourly WHERE ({keys}) IN (SELECT {keys} FROM flow_export_hourly WHERE hour_ms<$p0 LIMIT {Chunk})", rawCut);
        foreach (string table in new[] { "dns_rollup_hourly", "flow_rollup_hourly" })
            Trim($"DELETE FROM {table} WHERE (hour_ms,image_key,{(table == "dns_rollup_hourly" ? "registered_domain" : "dest_key")}) IN " +
                $"(SELECT hour_ms,image_key,{(table == "dns_rollup_hourly" ? "registered_domain" : "dest_key")} FROM {table} WHERE hour_ms<$p0 LIMIT {Chunk})", rollCut);
        c.Exec("DELETE FROM packet_protocol WHERE NOT EXISTS (SELECT 1 FROM flow_events WHERE id=flow_id)");
        c.Exec("DELETE FROM tls_fingerprints WHERE observed_ms<$p0 OR (flow_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM flow_events WHERE id=flow_id))",rawCut);
        c.Exec("DELETE FROM packet_icmp WHERE checked_ms<$p0",rollCut);
        c.Exec("DELETE FROM image_fingerprints WHERE last_ms<$p0",rollCut);
        SetMeta("series_maintenance", now.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    internal void VacuumHistory(long now)
    {
        using var c = Open();
        // VACUUM runs outside a transaction. SQLite may require twice the
        // original size in temporary disk space. Leave the DB intact on error.
        var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(DbPath))!);
        if (drive.AvailableFreeSpace < 2L * new FileInfo(DbPath).Length)
            throw new IOException("Insufficient space for SQLite maintenance.");
        c.Exec("VACUUM");
        SetMeta("series_vacuum", now.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
}
