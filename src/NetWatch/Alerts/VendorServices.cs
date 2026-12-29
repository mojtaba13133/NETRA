using NetWatch.Detect;

namespace NetWatch.Alerts;

// These exact public service names supplement the signed catalog. A match only
// affects low-confidence signals and still needs a recent matching DNS answer.
// Never infer that a child of a company domain belongs to the provider.
internal static class VendorServices
{
    internal const string AllApps = "vendor:all";
    internal const string Switch = "vendor-switch";

    static CatalogEntry Service(string id, string name, string tenancy, string source,
        string[] domains, string[]? suffixes = null) =>
        new(id, name, name, tenancy, "context", new(domains, suffixes ?? [], [], [443]),
            new([], [], []), source, "2026-12-28");

    static readonly CatalogEntry[] Additional =
    [
        Service("ms-web", "Microsoft", "single_vendor",
            "https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges",
            ["microsoft.com", "www.microsoft.com", "support.microsoft.com", "learn.microsoft.com",
             "account.microsoft.com", "graph.microsoft.com", "download.microsoft.com",
             "login.live.com", "www.office.com", "office.com", "outlook.office365.com",
             "teams.microsoft.com", "login.windows.net", "www.microsoft365.com"]),
        Service("github-web", "GitHub", "single_vendor",
            "https://docs.github.com/en/get-started",
            ["www.github.com", "docs.github.com", "support.github.com", "status.github.com"]),
        Service("github-content", "GitHub", "multi_tenant",
            "https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages",
            ["gist.github.com", "codeload.github.com", "uploads.github.com"],
            ["github.io", "githubusercontent.com", "githubpreview.dev", "app.github.dev"]),
        Service("azure-hosting", "Microsoft Azure", "multi_tenant",
            "https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover",
            [], ["azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "azurestaticapps.net",
                 "azurefd.net", "trafficmanager.net", "azure-api.net", "web.core.windows.net",
                 "azurecontainer.io", "azurecr.io", "onmicrosoft.com", "powerappsportals.com"])
    ];

    internal static string Host(string host) => host.TrimEnd('.').ToLowerInvariant();
    internal static bool Matches(Endpoint endpoint, string host) =>
        endpoint.Domains.Contains(host, StringComparer.OrdinalIgnoreCase) ||
        endpoint.Suffixes.Any(x => host.Length > x.Length + 1 &&
            host.EndsWith("." + x, StringComparison.OrdinalIgnoreCase));

    internal static CatalogEntry? Find(string host) =>
        Additional.FirstOrDefault(e => Matches(e.Match, host));

    // The API and site may also deliver user data. Keep their restricted
    // reputation policy. Only remove the "unexpected application" heuristic.
    internal static bool Official(CatalogEntry entry, string host) =>
        Matches(entry.Match, host) && (entry.Tenancy == "single_vendor" ||
            entry.Id == "github-api" && host is "github.com" or "api.github.com");

    internal static bool Weak(Signal signal) =>
        signal.Detector is "first_seen" or "rare" or "domain_age" or "vt_unknown" ||
        signal.Detector.StartsWith("vt_", StringComparison.Ordinal) &&
            (signal.Evidence["malicious"]?.GetValue<int>() ?? 0) == 0;
}

// A vendor switch cannot become a full exception. Its separate scope keeps
// edits to vendor preferences independent of hash, detector and firewall rules.
internal sealed class VendorPreference(string image, string host, ReviewPair[] pairs, bool enabled)
{
    internal string Image => image;
    internal string Host => host;
    internal ReviewPair[] Pairs => pairs;
    internal bool AllPrograms => image == VendorServices.AllApps;
    internal bool Enabled { get; set; } = enabled;
    bool original = enabled;
    internal bool Changed => Enabled != original;
    internal void MarkSaved() => original = Enabled;
    internal TrustDecision? Change(long? expires) => Changed
        ? new(image, host, Enabled ? "trusted" : "investigate", VendorServices.Switch,
            Expires: expires, Note: "Vendor services")
        : null;

    internal static VendorPreference[] Create(ReviewPair[] pairs, Dictionary<string, TrustDecision> saved)
    {
        return pairs.Where(p => p.Entry != null && p.Flow.Domain != null &&
                VendorServices.Matches(p.Entry.Match, VendorServices.Host(p.Host)))
            .GroupBy(p =>
            {
                string host = VendorServices.Host(p.Host);
                string image = VendorServices.Official(p.Entry!, host) ? VendorServices.AllApps : p.Flow.Process.ImageKey;
                return (image, host);
            })
            .Select(g =>
            {
                var (image, host) = g.Key;
                bool on = image == VendorServices.AllApps || g.All(p => p.Matched && !p.NeedsReview);
                if (saved.TryGetValue(TrustDecision.VendorScope(image, host), out var prior))
                    on = prior.Decision == "trusted";
                else if (image != VendorServices.AllApps && g.Any(p => p.Choice is "investigate" or "blocked"))
                    on = false;
                return new VendorPreference(image, host, g.ToArray(), on);
            })
            .OrderByDescending(v => v.AllPrograms).ThenBy(v => v.Host).ThenBy(v => v.Image).ToArray();
    }
}
