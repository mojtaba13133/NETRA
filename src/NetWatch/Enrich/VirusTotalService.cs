using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Enrich;

/// <summary>Result of a VirusTotal reputation check for a domain or IP.</summary>
public sealed class VtResult
{
    public string Item { get; set; } = "";
    public bool IsIp { get; set; }
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Harmless { get; set; }
    public int Undetected { get; set; }
    public int Total { get; set; }
    public string Verdict { get; set; } = "";     // Malicious / Suspicious / Clean
    public string Owner { get; set; } = "";        // AS owner (IP) or registrar (domain)
    public string Country { get; set; } = "";
    public int Reputation { get; set; }
    public string Link { get; set; } = "";         // VirusTotal GUI details URL
    public string Raw { get; set; } = "";
    public string Note { get; set; } = "";         // error / info message
}

/// <summary>
/// On-demand VirusTotal (API v3) lookups for a selected domain or IP. Only runs
/// when the user asks, so the free-tier rate limit (4/min, 500/day) is easy to
/// stay under. Requires an API key set in Settings.
/// </summary>
public sealed class VirusTotalService
{
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(25) };

    private readonly Database _db;
    private readonly SettingsStore _settings;

    internal Alerts.AlertEngine? Engine { get; set; }
    public VirusTotalService(Database db, SettingsStore settings)
    {
        _db = db;
        _settings = settings;
    }

    public async Task<VtResult> CheckAsync(string rawItem)
    {
        var item = Sanitize(rawItem);
        var res = new VtResult { Item = item };
        if (string.IsNullOrEmpty(item)) { res.Note = "Nothing to check."; return res; }

        res.IsIp = IPAddress.TryParse(item, out var address);
        if (address != null && Collector.NetUtil.IsPrivate(address))
        {
            res.Note = "Internal addresses stay on this device.";
            return res;
        }
        if (!res.IsIp)
        {
            using var c = _db.Open();
            if (c.Number("SELECT EXISTS(SELECT 1 FROM samples WHERE domain=$p0 COLLATE NOCASE AND nw_internal(remote_ip)=1)", item) > 0)
            {
                res.Note = "Name associated with internal traffic. Lookup skipped.";
                return res;
            }
        }
        res.Link = res.IsIp
            ? "https://www.virustotal.com/gui/ip-address/" + item
            : "https://www.virustotal.com/gui/domain/" + item;

        if (!_settings.Current.EnableOnlineLookups)
        {
            res.Note = "Online lookups are disabled in Settings.";
            return res;
        }

        var key = (_settings.Current.VirusTotalApiKey ?? "").Trim();
        if (key.Length == 0)
        {
            res.Note = "Set your VirusTotal API key in Settings first.";
            return res;
        }

        var url = res.IsIp
            ? "https://www.virustotal.com/api/v3/ip_addresses/" + item
            : "https://www.virustotal.com/api/v3/domains/" + Uri.EscapeDataString(item);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Add("x-apikey", key);
            using var resp = await Http.SendAsync(req).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            res.Raw = json;

            if (!resp.IsSuccessStatusCode)
            {
                if (resp.StatusCode == HttpStatusCode.NotFound) Apply(res, true);
                res.Note = ((int)resp.StatusCode) switch
                {
                    401 => "Invalid VirusTotal API key.",
                    404 => "Not found in VirusTotal.",
                    429 => "VirusTotal rate limit reached (free tier: 4/min, 500/day). Try again shortly.",
                    _ => $"VirusTotal HTTP {(int)resp.StatusCode}.",
                };
                return res;
            }

            Parse(json, res);
            if (res.Total == 0) { res.Note = "No engine results available."; res.Verdict = ""; return res; }
            if (res.Malicious > 0 || res.Suspicious > 0) _db.RemoveFromWhitelist(item);

            _db.UpsertVt(item, res.IsIp, res.Malicious, res.Suspicious, res.Total,
                         res.Owner, res.Country, res.Reputation, res.Link);

            Apply(res, false);
            // For IPs, mirror owner/country into ip_info so the grid columns fill in.
            if (res.IsIp && (res.Country.Length > 0 || res.Owner.Length > 0))
                _db.UpsertGeo(item, res.Country, res.Country, res.Owner);
        }
        catch (Exception ex)
        {
            res.Note = "VirusTotal error: " + ex.Message;
        }

        return res;
    }

    private List<(FlowEvent flow, bool rare)> Observations(string item, bool hash)
    {
        using var c = _db.Open();
        using var q = c.Query("""
            SELECT p.process_json,p.dest_key,p.ip,p.port,h.procs_count,p.days_seen FROM seen_pairs p
              JOIN seen_host_dest h ON p.dest_key=h.dest_key WHERE
              ($p1 AND json_extract(process_json,'$.Sha256')=$p0)
              OR (NOT $p1 AND (p.ip=$p0 OR p.dest_key=$p0 OR
                 (p.dest_key=nw_dest($p0) AND EXISTS(
                     SELECT 1 FROM flow_events f WHERE f.image_key=p.image_key AND f.domain=$p0 COLLATE NOCASE
                 )))) ORDER BY last_seen_ms DESC
            """, item, hash);
        var rows = new List<(FlowEvent, bool)>();
        using var r = q.ExecuteReader();
        while (r.Read())
        {
            var p = JsonSerializer.Deserialize<ProcessContext>(r.GetString(0))!;
            string ip = r.GetString(2);
            if (!IPAddress.TryParse(ip, out var parsed) || Collector.NetUtil.IsPrivate(parsed)) continue;
            var observedName=hash || IPAddress.TryParse(item,out _)?r.GetString(1):item;
            rows.Add((new(Database.Now, p, ip, r.GetInt32(3), Domain: observedName),
                r.GetInt32(4) == 1 && r.GetInt32(5) <= _settings.Current.Detectors.RareDays));
        }
        return rows;
    }
    internal void Apply(VtResult res, bool missing)
    {
        using (var c = _db.Open()) c.Exec("DELETE FROM vt_recheck WHERE dest=$p0", res.Item);
        if (Engine == null || _db.GetMaliciousStatus(res.Item) == "dismissed") return;
        var o = _settings.Current.Detectors;
        foreach (var (f, rare) in Observations(res.Item, false))
        {
            int level = Array.FindLastIndex(o.VtLevels, x => x <= res.Malicious);
            int w = missing && rare ? o.Weight("vt_unknown") : level < 0 ? 0 : o.VtWeights[level];
            if (w > 0) Engine.Submit(Signal.From(f, "vt_destination", w,
                missing ? "Rare destination absent from VirusTotal" : $"{res.Malicious} detections from {res.Total} engines",
                new() { ["lookup"] = res.Item, ["missing"] = missing, ["malicious"] = res.Malicious, ["total"] = res.Total })
                .WithSources([], ["https://docs.virustotal.com/reference/ip-info", "https://docs.virustotal.com/reference/domain-info"]));
        }
    }

    // Only a selected, observed unsigned image is eligible. No file bytes or path leave this device.
    internal async Task<string> HashReport(ProcessContext process)
    {
        var s = _settings.Current;
        var o = s.Detectors;
        if (!s.EnableOnlineLookups || !o.HashLookup || string.IsNullOrWhiteSpace(s.VirusTotalApiKey))
            return "Enable online lookups and Hash lookup, and set a VirusTotal key first.";
        if (process.Signature != "Unsigned" || process.Sha256 is not { Length: 64 } hash || !hash.All(Uri.IsHexDigit))
            return "An unsigned image with a SHA-256 digest is required.";
        var observed = Observations(hash, true).Where(x => x.flow.Process.Signature == "Unsigned").ToArray();
        if (observed.Length == 0) return "No observed external connection for this hash.";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + hash);
            req.Headers.Add("x-apikey", s.VirusTotalApiKey);
            using var resp = await Http.SendAsync(req).ConfigureAwait(false);
            bool unknown = resp.StatusCode == HttpStatusCode.NotFound;
            if (!resp.IsSuccessStatusCode && !unknown) return "VirusTotal HTTP " + (int)resp.StatusCode;
            var res = new VtResult();
            if (!unknown) Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false), res);
            string message = unknown ? "Hash absent from VirusTotal" : $"SHA-256 · {res.Malicious} detections out of {res.Total} engines";
            using (var c = _db.Open()) c.Exec("INSERT OR REPLACE INTO vt_hash_cache VALUES($p0,$p1,$p2)", hash, Database.Now, message);
            foreach (var (f, _) in observed)
            {
                int w = HashWeight(o, f, unknown, res.Malicious);
                if (w > 0) Engine?.Submit(Signal.From(f, "vt_hash", w, message, new()
                {
                    ["sha256"] = hash,
                    ["unknown"] = unknown,
                    ["malicious"] = res.Malicious
                }).WithSources([], ["https://docs.virustotal.com/reference/file-info"]));
            }
            return message;
        }
        catch (Exception) { return "No hash report available. Check connectivity and credentials."; }
    }

    internal static int HashWeight(DetectorSettings o, FlowEvent f, bool unknown, int malicious)
    {
        var age = f.TimeMs - f.Process.FileCreatedMs;
        return malicious >= o.HashPositiveMin ? o.Weight("hash_positive") :
            unknown && f.Process.FileCreatedMs > 0 && age >= 0 && age < o.HashNewDays * 86400000L ? o.Weight("hash_unknown") : 0;
    }

    private static void Parse(string json, VtResult res)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data)) return;
        if (!data.TryGetProperty("attributes", out var attr)) return;

        if (attr.TryGetProperty("last_analysis_stats", out var stats) && stats.ValueKind == JsonValueKind.Object)
        {
            res.Malicious = Int(stats, "malicious");
            res.Suspicious = Int(stats, "suspicious");
            res.Harmless = Int(stats, "harmless");
            res.Undetected = Int(stats, "undetected");
            res.Total = res.Malicious + res.Suspicious + res.Harmless + res.Undetected + Int(stats, "timeout");
        }

        res.Reputation = Int(attr, "reputation");
        // Owner only for IPs (AS owner). A domain's "registrar" is misleading, so leave it blank.
        res.Owner = Str(attr, "as_owner");
        res.Country = Str(attr, "country");

        // More than one detection → Malicious; a single detection or a suspicious flag → Suspicious.
        res.Verdict = res.Malicious > 1 ? "Malicious"
            : (res.Malicious == 1 || res.Suspicious > 0) ? "Suspicious" : $"No detections at {DateTime.Now:yyyy-MM-dd HH:mm}";
    }

    /// <summary>Strip scheme/path/port so we send VirusTotal a bare domain or IP.</summary>
    private static string Sanitize(string? item)
    {
        var s = (item ?? "").Trim();
        if (s.Length == 0) return "";
        if (IPAddress.TryParse(s, out _)) return s; // IPv6 literals contain colons — keep as-is

        int scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) s = s[(scheme + 3)..];
        int slash = s.IndexOf('/');
        if (slash >= 0) s = s[..slash];
        int colon = s.IndexOf(':');
        if (colon >= 0) s = s[..colon]; // domain:port
        return s.TrimEnd('.').ToLowerInvariant();
    }

    private static int Int(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : 0;

    private static string Str(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
}
