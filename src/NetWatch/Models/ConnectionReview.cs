using System.Globalization;
using System.Text;
using System.IO;

namespace NetWatch.Models;

public sealed record Endpoint(string ProcessPath, string Domain, string Ip, int Port, string Protocol);

public sealed record ConnectionReview(Endpoint Key, string App, string Owner, string Country, string First,
    string Last, long Sent, long Received, int Minutes, bool IsNew, int Priority, string Reason,
    string Evidence, string Checks, bool IsBaby, bool HeavyUpload, bool Regular)
{
    public string Destination => Key.Domain.Length == 0 ? Key.Ip : Key.Domain;
    public string Socket => $"{Key.Protocol}  {Key.Port}";
    public string Label => Priority switch { 3 => "High", 2 => "Review", 1 => "New", _ => "Observed" };
    public bool Flagged => Priority >= 2;
    public long Total => Sent + Received;
    public string LastTime => Last.Length >= 16 ? Last[5..] : Last;
    public string Initial => App.Length > 0 ? App[..1].ToUpperInvariant() : "?";
    public string Path => Key.ProcessPath;
    public string Ip => Key.Ip;
    public string Search => $"{App} {Path} {Destination} {Ip} {Socket} {Owner} {Country} {Reason} {Evidence}";

    public static void Export(TextWriter writer, IEnumerable<ConnectionReview> items, string from, string to)
    {
        writer.WriteLine("From local,To local,Priority,Reason,Application,Path,Destination,IP,Port,Protocol,First local,Last local,Active minutes,Sent bytes,Received bytes,Owner,Country,Evidence,Reputation,First observed,Baby domain,Heavy upload,Regular bursts");
        foreach (var r in items)
            writer.WriteLine(string.Join(",", new object[] { from, to, r.Label, r.Reason, r.App, r.Path, r.Destination, r.Ip,
                r.Key.Port, r.Key.Protocol, r.First, r.Last, r.Minutes, r.Sent, r.Received, r.Owner, r.Country, r.Evidence, r.Checks,
                r.IsNew, r.IsBaby, r.HeavyUpload, r.Regular }.Select(Cell)));
    }

    internal static string Cell(object value)
    {
        var s = Convert.ToString(value, CultureInfo.InvariantCulture)!.ReplaceLineEndings(" ");
        if (s.TrimStart() is [ '=' or '+' or '-' or '@', ..] || s.StartsWith('\t')) s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }
}

internal sealed record OverviewData(List<ConnectionReview> Rows, List<TrafficPoint> Series, string From, string To)
{
    public int Flags => Rows.Count(x => x.Flagged);
    public List<PieSlice> Breakdown(Func<ConnectionReview, string> key, int count = 5)
    {
        var slices = Rows.GroupBy(key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new PieSlice { Label = g.Key.Length == 0 ? "Unknown" : g.Key, Value = g.Sum(x => x.Total) })
            .OrderByDescending(x => x.Value).ToList();
        if (slices.Count <= count) return slices;
        return [.. slices.Take(count - 1), new PieSlice { Label = Loc.Pick("Other","سایر","أخرى"), Value = slices.Skip(count - 1).Sum(s => s.Value) }];
    }
}
