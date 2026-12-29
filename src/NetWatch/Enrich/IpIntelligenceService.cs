using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using NetWatch.Models;
using NetWatch.Collector;
using NetWatch.Data;

namespace NetWatch.Enrich;

/// <summary>
/// IP reputation and passive-DNS enrichment. AbuseIPDB and IP-DB are optional
/// key-backed providers; Robtex reverse passive DNS is keyless but rate-limited.
/// RDAP is used only to establish a domain's actual registration date.
/// </summary>
public sealed class IpIntelligenceService
{
    private static readonly HttpClient Http = CreateClient();

    private readonly SettingsStore _settings;

    private readonly Database _db;
    private static readonly HttpClient Keyed = new(new HttpClientHandler { AllowAutoRedirect = false })
    { Timeout = TimeSpan.FromSeconds(18), MaxResponseContentBufferSize = 2_000_000 };

    public IpIntelligenceService(SettingsStore settings, Database db) => (_settings, _db) = (settings, db);

    public List<ReverseDomainRecord> LocalHistory(string ip)
        => _db.LocalDomains(ip, _settings.Current.ExcludedDomains, _settings.Current.BabyDomainDays);

    public async Task<IpIntelligenceSnapshot> LookupAsync(string ip, CancellationToken cancellationToken = default)
    {
        var snapshot = new IpIntelligenceSnapshot { Ip = ip };
        if (!IPAddress.TryParse(ip, out var address) || NetUtil.IsPrivate(address))
        {
            snapshot.Note = "Online checks require a public IP address.";
            return snapshot;
        }

        if (!_settings.Current.EnableOnlineLookups)
        {
            snapshot.Providers.Add(new IpProviderResult { Provider = "Online intelligence", Ip = ip, Note = "Online lookups are disabled in Settings." });
            snapshot.Note = "Online lookups are disabled in Settings.";
            return snapshot;
        }

        var providerTasks = new[]
        {
            CheckAbuseIpDbAsync(ip, cancellationToken),
            CheckIpDbAsync(ip, cancellationToken),
        };
        var reverseTask = GetReverseDomainsAsync(ip, cancellationToken);

        var providerResults = await Task.WhenAll(providerTasks).ConfigureAwait(false);
        snapshot.Providers.AddRange(providerResults);
        foreach (var result in providerResults)
        {
            if (result.Note.Length > 0) continue;
            if (result.AbuseScore is < 0 or > 100)
                result.Note = "Provider returned no score.";
            else _db.Remember(ip, result.Provider, result.AbuseScore);
        }

        try { snapshot.Domains.AddRange(await reverseTask.ConfigureAwait(false)); }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        { snapshot.Note = "Passive DNS unavailable · " + ex.Message; }

        snapshot.Domains.RemoveAll(row => _settings.Filter.IsDomainExcluded(row.Domain));
        var babyDays = Math.Clamp(_settings.Current.BabyDomainDays, 1, 3650);
        var threshold = DateTimeOffset.UtcNow.AddDays(-babyDays);
        foreach (var row in snapshot.Domains)
            row.IsNewOnIp = row.FirstSeen.HasValue && row.FirstSeen.Value >= threshold;

        return snapshot;
    }

    internal int? Rank(string domain)=>_settings.Current.Detectors.Behaviour.UsePopularityList?_db.Popularity.Rank(domain):null;

    internal bool SkipAge(string domain)=>Rank(domain)<=_settings.Current.Detectors.AgePopularityLimit;
    internal bool AgeEnabled=>_settings.Current.Feeds.DomainAge && _settings.Current.EnableOnlineLookups &&
        _settings.Current.Detectors.Enabled && !_settings.Current.Detectors.DisabledRules.Contains("domain_age");
    internal string? AgeLabel(string host)=>_db.Ages.Cached(host,Database.Now)?.Label(Database.Now);

    public async Task CheckAgeAsync(ReverseDomainRecord row, CancellationToken ct)
    {
        if (!_settings.Current.EnableOnlineLookups || !IPAddress.TryParse(row.Ip, out var address) || NetUtil.IsPrivate(address) ||
            _settings.Filter.IsDomainExcluded(row.Domain) || !row.Domain.Contains('.') ||
            Uri.CheckHostName(row.Domain) != UriHostNameType.Dns || row.Domain.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) return;
        if(PublicSuffixList.Current.Registered(row.Domain) is not {} registered || SkipAge(registered))return;
        var result=await _db.Ages.LookupAsync(registered,_settings,ct).ConfigureAwait(false);
        DateTimeOffset? date=result?.Created is long ms?DateTimeOffset.FromUnixTimeMilliseconds(ms):null;
        if (date == null || date > DateTimeOffset.UtcNow || ct.IsCancellationRequested) return;
        row.RegistrationDate = date.Value.ToUniversalTime();
        row.IsBaby = date.Value >= DateTimeOffset.UtcNow.AddDays(-Math.Clamp(_settings.Current.BabyDomainDays, 1, 3650));
        _db.Remember(row.Domain, "RDAP", date.Value.ToUnixTimeSeconds());
    }

    private async Task<IpProviderResult> CheckAbuseIpDbAsync(string ip, CancellationToken ct)
    {
        var result = new IpProviderResult { Provider = "AbuseIPDB", Ip = ip, Link = "https://www.abuseipdb.com/check/" + ip };
        var key = (_settings.Current.AbuseIpDbApiKey ?? "").Trim();
        if (key.Length == 0) { result.Note = "Add an AbuseIPDB API key in Settings."; return result; }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get,
                "https://api.abuseipdb.com/api/v2/check?ipAddress=" + Uri.EscapeDataString(ip) + "&maxAgeInDays=90&verbose");
            req.Headers.Add("Key", key);
            req.Headers.Add("Accept", "application/json");
            using var resp = await Keyed.SendAsync(req, ct).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) { result.Note = HttpNote("AbuseIPDB", resp.StatusCode); return result; }
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("data", out var data))
            {
                result.AbuseScore = Int(data, "abuseConfidenceScore", -1);
                result.TotalReports = Int(data, "totalReports");
                result.DistinctReporters = Int(data, "numDistinctUsers");
                result.Country = Str(data, "countryCode");
                result.Organization = Str(data, "isp");
                result.NetworkType = Str(data, "usageType");
                result.LastReported = Str(data, "lastReportedAt");
                result.Verdict = Verdict(result.AbuseScore);
            }
        }
        catch (Exception ex) { result.Note = "AbuseIPDB error: " + ex.Message; }
        return result;
    }

    private async Task<IpProviderResult> CheckIpDbAsync(string ip, CancellationToken ct)
    {
        var result = new IpProviderResult { Provider = "IP-DB", Ip = ip, Link = "https://ip-db.com/en/ip/" + ip };
        var key = (_settings.Current.IpDbApiKey ?? "").Trim();
        if (key.Length == 0) { result.Note = "Add an optional IP-DB API key in Settings."; return result; }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://api.ip-db.com/v1/check/" + Uri.EscapeDataString(ip));
            req.Headers.Add("Key", key);
            using var resp = await Keyed.SendAsync(req, ct).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) { result.Note = HttpNote("IP-DB", resp.StatusCode); return result; }
            using var doc = JsonDocument.Parse(json);
            var data = doc.RootElement;
            result.AbuseScore = Int(data, "abuseConfidenceScore", -1);
            result.TotalReports = Int(data, "totalReports");
            result.DistinctReporters = Int(data, "distinctReporters");
            result.Country = Str(data, "countryCode");
            result.Organization = Str(data, "asnOrg");
            result.NetworkType = Str(data, "networkType");
            result.LastReported = Str(data, "lastReportedAt");
            result.Verdict = Str(data, "scoreLabel");
        }
        catch (Exception ex) { result.Note = "IP-DB error: " + ex.Message; }
        return result;
    }

    private async Task<List<ReverseDomainRecord>> GetReverseDomainsAsync(string ip, CancellationToken ct)
    {
        var rows = new Dictionary<string, ReverseDomainRecord>(StringComparer.OrdinalIgnoreCase);
        await AddRobtexRowsAsync("https://freeapi.robtex.com/pdns/reverse/" + Uri.EscapeDataString(ip), ip, true, rows, ct).ConfigureAwait(false);
        await AddRobtexRowsAsync("https://freeapi.robtex.com/pdns/reverse-historic/" + Uri.EscapeDataString(ip), ip, false, rows, ct).ConfigureAwait(false);
        return rows.Values.OrderByDescending(x => x.IsCurrent).ThenByDescending(x => x.LastSeen).ThenBy(x => x.Domain).ToList();
    }

    private static async Task AddRobtexRowsAsync(string url, string ip, bool current,
        Dictionary<string, ReverseDomainRecord> rows, CancellationToken ct)
    {
        using var resp = await Http.GetAsync(url + "?type=a", ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException(HttpNote("Robtex", resp.StatusCode));
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        foreach (var line in body.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                var domain = Str(root, "rrname").TrimEnd('.').ToLowerInvariant();
                if (domain.Length == 0) continue;
                var row = rows.TryGetValue(domain, out var existing)
                    ? existing
                    : rows[domain] = new ReverseDomainRecord { Domain = domain, Ip = ip };
                row.IsCurrent |= current;
                var first = Unix(root, "time_first");
                var last = Unix(root, "time_last");
                if (first.HasValue && (!row.FirstSeen.HasValue || first < row.FirstSeen)) row.FirstSeen = first;
                if (last.HasValue && (!row.LastSeen.HasValue || last > row.LastSeen)) row.LastSeen = last;
            }
            catch (JsonException) { }
        }
    }

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(18), MaxResponseContentBufferSize = 4_000_000 };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("NETRA/2.1.3 (IP intelligence)");
        return client;
    }

    private static string HttpNote(string provider, HttpStatusCode code) => code switch
    {
        HttpStatusCode.Unauthorized => $"{provider}: invalid or missing API key.",
        (HttpStatusCode)429 => $"{provider}: free-tier rate limit reached.",
        _ => $"{provider}: HTTP {(int)code}."
    };

    private static string Verdict(int score) => score >= 75 ? "critical" : score >= 25 ? "suspicious" : "low score";
    private static int Int(JsonElement el, string name, int missing = 0) => el.TryGetProperty(name, out var v) && v.TryGetInt32(out var n) ? n : missing;
    private static string Str(JsonElement el, string name) => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    private static DateTimeOffset? Unix(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.TryGetInt64(out var n) && n > 0 ? DateTimeOffset.FromUnixTimeSeconds(n) : null;
}
