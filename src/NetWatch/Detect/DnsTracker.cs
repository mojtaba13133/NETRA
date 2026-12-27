using System.Globalization;
using System.Net;
using NetWatch.Enrich;

namespace NetWatch.Detect;

// Only completed queries supply answers. A 3006 left unmatched is still an
// observation, with unknown outcome. 3020 is per-interface diagnostic evidence.
internal sealed class DnsTracker
{
    private readonly record struct Key(int Pid, long Created, string Name, int Type);
    private readonly Dictionary<Key, DnsEvent> pending = [];
    private readonly Dictionary<Key, long> completed = [];
    private readonly List<DnsEvent> ready = [];
    internal IReadOnlyList<DnsEvent> Ready => ready;
    internal void Committed() => ready.Clear();

    internal static string? Status(long? code) => code switch
    {
        null => null,
        0 => "NOERROR",
        9001 => "FORMERR",
        9002 => "SERVFAIL",
        9003 => "NXDOMAIN",
        9004 => "NOTIMP",
        9005 => "REFUSED",
        9501 => "NODATA",
        _ => "WINDOWS_" + code.Value.ToString(CultureInfo.InvariantCulture)
    };

    internal static string[] Addresses(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return [];
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string token = field[(field.LastIndexOf(' ') + 1)..];
            if (!(token.Contains('.') || token.Contains(':')) || !IPAddress.TryParse(token, out var ip)) continue;
            result.Add((ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString());
        }
        return result.ToArray();
    }

    internal void Ingest(DnsEvent d, StorageSettings o)
    {
        if (d.EventId is not (0 or 3006 or 3008) || string.IsNullOrWhiteSpace(d.QName)) return;
        var name = d.QName.Trim().TrimEnd('.').ToLowerInvariant();
        if (name.Length == 0) return;
        var key = new Key(d.Process?.Pid ?? 0, d.Process?.CreatedMs ?? 0, name, d.QType);
        var clean = d with
        {
            QName = name,
            RegisteredDomain = PublicSuffixList.Current.Registered(name),
            Rcode = d.QueryStatus == null ? d.Rcode : Status(d.QueryStatus),
            TtlSeconds = d.EventId == 0 ? d.TtlSeconds : null
        };
        if (completed.TryGetValue(key, out var last) && Math.Abs(d.TimeMs - last) < o.DnsDedupMs) return;
        if (d.EventId == 3006)
        {
            if (pending.TryGetValue(key, out var first))
            {
                if (Math.Abs(d.TimeMs - first.TimeMs) < o.DnsDedupMs) return;
                ready.Add(first);
            }
            pending[key] = clean;
        }
        else
        {
            if (pending.TryGetValue(key, out var first) && first.TimeMs <= d.TimeMs &&
               (d.ActivityId == Guid.Empty || first.ActivityId == Guid.Empty || d.ActivityId == first.ActivityId || d.TimeMs - first.TimeMs < o.DnsDedupMs))
            {
                pending.Remove(key);
                clean = clean with { TimeMs = first.TimeMs, QueryOptions = clean.QueryOptions ?? first.QueryOptions };
            }
            completed[key] = d.TimeMs;
            ready.Add(clean);
        }
    }

    internal void Advance(long now, StorageSettings o, bool flush = false)
    {
        foreach (var (key, d) in pending)
            if (flush || now - d.TimeMs >= 60000)
            {
                ready.Add(d);
                pending.Remove(key);
            }
        foreach (var (key, ts) in completed)
            if (flush || now - ts >= o.DnsDedupMs) completed.Remove(key);
    }
}
