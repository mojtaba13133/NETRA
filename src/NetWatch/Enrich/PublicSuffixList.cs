using System.Collections.Frozen;
using System.Globalization;
using System.IO;
using System.Net;

namespace NetWatch.Enrich;

// Offline PSL matcher. The longest suffix wins, except that an exception removes
// its leftmost label. Private suffixes matter for individually hosted tenants.
internal sealed class PublicSuffixList
{
    private static readonly Lazy<PublicSuffixList> Default = new(Load);
    private readonly FrozenSet<string> rules;
    internal bool Available => rules.Count > 0;
    internal static PublicSuffixList Current => Default.Value;

    private static PublicSuffixList Load()
    {
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Resources", "public_suffix_list.dat");
            var list = new PublicSuffixList(File.ReadLines(path));
            if (list.rules.Contains("com") && list.rules.Contains("co.uk") && list.rules.Contains("*.ck")) return list;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return new([]);
    }
    internal PublicSuffixList(IEnumerable<string> lines)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal)) continue;
            string marker = line.StartsWith('!') ? "!" : line.StartsWith("*.", StringComparison.Ordinal) ? "*." : "";
            var name = Normalize(line[marker.Length..]);
            if (name != null) set.Add(marker + name);
        }
        rules = set.ToFrozenSet(StringComparer.Ordinal);
    }

    internal static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var name = value.Trim().TrimEnd('.');
        if (name.Length is 0 or > 253 || IPAddress.TryParse(name, out _)) return null;
        try
        {
            if (!System.Text.Ascii.IsValid(name)) name = new IdnMapping().GetAscii(name);
        }
        catch (ArgumentException) { return null; }
        name = name.ToLowerInvariant();
        if (name.Length > 253 || name.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_'))
            || name.Split('.').Any(x => x.Length is 0 or > 63)) return null;
        return name;
    }

    internal string? Registered(string? value)
    {
        if (!Available || Normalize(value) is not { } name) return null;
        var labels = name.Split('.');
        int suffix = 1; // PSL implicit wildcard
        for (int i = labels.Length - 1; i >= 0; i--)
        {
            string tail = string.Join('.', labels, i, labels.Length - i);
            if (rules.Contains("!" + tail)) return tail;
            if (rules.Contains(tail)) suffix = labels.Length - i;
            if (i > 0 && rules.Contains("*." + tail)) suffix = labels.Length - i + 1;
        }
        return labels.Length > suffix ? string.Join('.', labels, labels.Length - suffix - 1, suffix + 1) : null;
    }
}
