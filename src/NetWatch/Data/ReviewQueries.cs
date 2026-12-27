using System.Globalization;
using Microsoft.Data.Sqlite;
using NetWatch.Enrich;
using NetWatch.Models;

namespace NetWatch.Data;

public sealed partial class Database
{
    internal List<ReverseDomainRecord> LocalDomains(string ip, IReadOnlyList<string> excluded, int babyDays = 30)
    {
        using var conn = Display();
        using var cmd = conn.CreateCommand();
        var filter = DomainExclusion(cmd, excluded);
        cmd.CommandText = $"""
            SELECT c.domain,MIN(c.bucket),MAX(c.bucket),COUNT(DISTINCT substr(c.bucket,1,10)),MAX(o.value)
            FROM samples c LEFT JOIN observations o ON o.subject=LOWER(RTRIM(c.domain,'.')) AND o.provider='RDAP'
                AND o.checked >= unixepoch('now','-7 days') AND o.value BETWEEN 1 AND unixepoch()
            WHERE c.remote_ip=$ip AND c.domain<>''{filter}
            GROUP BY c.domain COLLATE NOCASE ORDER BY MAX(c.bucket) DESC
            """;
        cmd.Parameters.AddWithValue("$ip", ip);
        var domains = new List<ReverseDomainRecord>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            DateTimeOffset? registered = reader.IsDBNull(4) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(4));
            domains.Add(new ReverseDomainRecord
            {
                Domain = reader.GetString(0), Ip = ip, Source = "Local history",
                RegistrationDate = registered, IsBaby = registered >= DateTimeOffset.UtcNow.AddDays(-Math.Clamp(babyDays,1,3650)),
                LocalFirst = reader.GetString(1), LocalLast = reader.GetString(2), ActiveDays = reader.GetInt32(3)
            });
        }
        return domains;
    }

    internal void Remember(string subject, string provider, long value)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO observations VALUES ($subject,$provider,$value,unixepoch());";
        cmd.Parameters.AddWithValue("$subject", subject.ToLowerInvariant().TrimEnd('.'));
        cmd.Parameters.AddWithValue("$provider", provider);
        cmd.Parameters.AddWithValue("$value", value);
        cmd.ExecuteNonQuery();
    }

    private sealed record Signal(int Priority, string Reason, string Detail);
    private sealed class History
    {
        public readonly List<Signal> Signals = [];
        public readonly List<string> Checks = [];
        public bool Baby;
    }

    private static Dictionary<string, History> ReadChecks(SqliteConnection conn, int babyDays)
    {
        var result = new Dictionary<string, History>(StringComparer.OrdinalIgnoreCase);
        History Get(string key) => result.TryGetValue(key, out var item) ? item : result[key] = new();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT v.item, v.malicious, v.suspicious, v.total, v.updated, IFNULL(m.status,'')
            FROM vt_info v LEFT JOIN malicious_log m ON m.dest=v.item
            WHERE v.total>0 AND v.updated >= $cutoff;
            """;
        cmd.Parameters.AddWithValue("$cutoff", DateTime.Now.AddDays(-7).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
            {
                string key = r.GetString(0);
                int hits = r.GetInt32(1), suspicious = r.GetInt32(2);
                bool dismissed = r.GetString(5) == "dismissed";
                var check=Loc.Pick($"VirusTotal · {key} · {hits} malicious, {suspicious} suspicious of {r.GetInt32(3)} · {r.GetString(4)}",
                    $"VirusTotal · {key} · از میان {r.GetInt32(3)} موتور، {hits} مورد مخرب و {suspicious} مورد مشکوک گزارش شد. {r.GetString(4)}",
                    $"VirusTotal · {key} · من {r.GetInt32(3)} محركًا أبلغ {hits} عن ضرر و{suspicious} عن اشتباه. {r.GetString(4)}");
                Get(key).Checks.Add(dismissed ? check + Loc.Pick(" · dismissed"," · قبلاً نادیده گرفته‌اید"," · تم تجاهله") : check);
                if (!dismissed && hits + suspicious > 0)
                    Get(key).Signals.Add(new(hits > 1 ? 3 : 2, "VirusTotal", check));
            }
        }
        cmd.CommandText = "SELECT subject,provider,value,checked FROM observations WHERE checked >= unixepoch('now','-7 days');";
        using (var r = cmd.ExecuteReader())
        {
            var now = DateTimeOffset.UtcNow;
            while (r.Read())
            {
                string subject = r.GetString(0), source = r.GetString(1);
                long value = r.GetInt64(2);
                var time = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(3));
                if (source == "RDAP")
                {
                    if (value <= 0 || value > now.ToUnixTimeSeconds()) continue;
                    var registered = DateTimeOffset.FromUnixTimeSeconds(value);
                    var check=Loc.Pick($"{subject} registered {registered:yyyy-MM-dd} UTC (RDAP)",$"تاریخ ثبت {subject} طبق RDAP برابر با {registered:yyyy-MM-dd} است.",$"سُجّل {subject} في {registered:yyyy-MM-dd} وفق RDAP.");
                    Get(subject).Checks.Add(check);
                    if (registered >= now.AddDays(-Math.Clamp(babyDays, 1, 3650)))
                    {
                        Get(subject).Baby = true;
                        Get(subject).Signals.Add(new(2, "Baby domain", check));
                    }
                }
                else if (time >= now.AddHours(-24) && value is >= 0 and <= 100)
                {
                    var check = $"{source} · {subject} · {value}/100 · {time.LocalDateTime:MMM d, HH:mm}";
                    Get(subject).Checks.Add(check);
                    if (value >= 25) Get(subject).Signals.Add(new(value >= 75 ? 3 : 2, $"{source} {value}/100", check));
                }
            }
        }
        return result;
    }

    internal OverviewData Review(string from, string to, IReadOnlyList<string> excluded, int babyDays, DropFeed feed)
    {
        var rows = new List<ConnectionReview>();
        using var conn = Display();
        var checks = ReadChecks(conn, babyDays);
        using var cmd = conn.CreateCommand();
        var filter = DomainExclusion(cmd, excluded);
        // A sample is an active minute, not a connection count. Use exact gaps
        // in local minutes to avoid interpreting a long transfer as repeated bursts.
        cmd.CommandText = $"""
            WITH gaps AS (
                SELECT c.*, (unixepoch(c.bucket) - unixepoch(LAG(c.bucket) OVER (
                    PARTITION BY process_path,remote_ip,remote_port,protocol,domain ORDER BY bucket)))/60 AS gap
                FROM samples c WHERE c.bucket BETWEEN $from AND $to{filter}
            ), flows AS (
                SELECT process_path,remote_ip,remote_port,protocol,domain,MAX(process_name) AS app,
                       MIN(bucket) AS first,MAX(bucket) AS last,SUM(bytes_sent) AS sent,SUM(bytes_received) AS received,
                       COUNT(*) AS minutes, MIN(gap) AS shortest, MAX(gap) AS longest
                FROM gaps GROUP BY process_path,remote_ip,remote_port,protocol,domain
            )
            SELECT f.*, COALESCE(NULLIF(i.whois_org,''),i.org,''),IFNULL(i.country_code,''),
                NOT EXISTS(SELECT 1 FROM samples c WHERE c.process_path=f.process_path
                    AND c.remote_ip=f.remote_ip AND c.bucket<$from{filter})
            FROM flows f LEFT JOIN ip_info i ON i.ip=f.remote_ip
            """;
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        var matches = new Dictionary<string, string?>();
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
            {
                var key = new Endpoint(r.GetString(0), r.GetString(4), r.GetString(1), r.GetInt32(2), r.GetString(3));
                var sent = r.GetInt64(8);
                var received = r.GetInt64(9);
                int minutes = r.GetInt32(10);
                bool isNew = r.GetBoolean(15);
                var signals = new List<Signal>();
                var reports = new List<string>();
                bool baby = false;
                foreach (var target in new[] { key.Domain.TrimEnd('.'), key.Ip }.Distinct(StringComparer.OrdinalIgnoreCase))
                    if (checks.TryGetValue(target, out var entry))
                    {
                        signals.AddRange(entry.Signals);
                        reports.AddRange(entry.Checks);
                        baby |= entry.Baby;
                    }

                if (!matches.TryGetValue(key.Ip, out var block))
                    matches[key.Ip] = block = feed.Match(key.Ip);
                if (block != null)
                    signals.Add(new(3, "DROP match", Loc.Pick($"IP falls in {block} on the current Spamhaus Project DROP list.",$"این IP در محدودهٔ {block} از فهرست Spamhaus است. تاریخ و منبع گزارش را بررسی کنید.",$"العنوان ضمن {block} على قائمة Spamhaus.")));
                bool upload = sent >= 10 * 1024 * 1024 && sent >= 9d * received;
                bool regular = minutes >= 6 && r.GetInt32(11) >= 2 && r.GetInt32(12) <= 60 && r.GetInt32(12) - r.GetInt32(11) <= 1;
                if (upload)
                    signals.Add(new(2, "Heavy upload", Loc.Pick($"{sent / 1048576d:N1} MB sent · {sent / (double)(sent + received):P0} outbound. Check for an expected sync or backup.",
                    $"این برنامه {sent/1048576d:N1} مگابایت فرستاده است. ببینید در آن زمان فایلی فرستاده‌اید یا برنامه در حال پشتیبان‌گیری بوده است.",
                    $"أرسل التطبيق {sent/1048576d:N1} ميغابايت. راجع المزامنة والنسخ الاحتياطي.")));
                if (regular)
                    signals.Add(new(2, "Regular bursts", Loc.Pick($"{minutes} active minutes spaced {r.GetInt32(11)}–{r.GetInt32(12)} min apart. Scheduled jobs can look similar.",
                    $"در {minutes} دقیقهٔ جداگانه ارتباط ثبت شده است. فاصلهٔ هر بار حدود {r.GetInt32(11)} تا {r.GetInt32(12)} دقیقه بوده است. زمان‌بندی برنامه را بررسی کنید.",
                    $"تكرر النشاط في {minutes} دقيقة بفاصل {r.GetInt32(11)}–{r.GetInt32(12)} دقيقة. راجع المهام المجدولة.")));
                if (key.ProcessPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
                    signals.Add(new(2, "Temp folder", "Executable path contains a Temp folder. Check the installer or publisher."));
                if (isNew)
                    signals.Add(new(1, "First observed", "No earlier activity for this app and IP in retained, visible history before the selected range."));
                var lead = signals.MaxBy(x => x.Priority);
                var evidence = signals.Count == 0 ? "No rules matched. This does not establish that the connection is safe."
                    : string.Join("\n\n", signals.Select(x => Loc.T(x.Detail)));
                rows.Add(new(key, r.GetString(5), r.GetString(13), r.GetString(14), r.GetString(6), r.GetString(7),
                    sent, received, minutes, isNew, lead?.Priority ?? 0, Loc.T(lead?.Reason ?? "No match"), Loc.T(evidence),
                    reports.Count > 0 ? string.Join("\n", reports) : Loc.T("No recent lookup results"), baby, upload, regular));
            }
        }

        return new(rows.OrderByDescending(x => x.Priority).ThenByDescending(x => x.Last, StringComparer.Ordinal)
            .ThenByDescending(x => x.Sent).ToList(), GetTotalSeries(from, to, excluded), from, to);
    }

    internal List<TrafficPoint> EndpointSeries(Endpoint key, string from, string to, IReadOnlyList<string> excluded, bool allApps = false)
        => Series(cmd =>
        {
            if (!allApps) cmd.Parameters.AddWithValue("$app", key.ProcessPath);
            cmd.Parameters.AddWithValue("$ip", key.Ip);
            cmd.Parameters.AddWithValue("$port", key.Port);
            cmd.Parameters.AddWithValue("$proto", key.Protocol);
            cmd.Parameters.AddWithValue("$domain", key.Domain);
        }, (allApps ? "" : "c.process_path=$app AND ") + "c.remote_ip=$ip AND c.remote_port=$port AND c.protocol=$proto AND c.domain=$domain",
            from, to, excluded, exactMinutes: true);
}
