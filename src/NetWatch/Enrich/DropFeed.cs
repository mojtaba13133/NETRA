using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace NetWatch.Enrich;

// Keep the original metadata and copyright alongside the networks. No IP or
// domain from the user's traffic is sent to the feed server.
internal sealed class DropFeed(string folder)
{
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(25), MaxResponseContentBufferSize = 4_000_000
    };
    private sealed record Snapshot(IPNetwork[] Networks, DateTimeOffset SourceDate, DateTimeOffset Downloaded);
    private volatile Snapshot? _current;
    private readonly string _file = Path.Combine(folder, "spamhaus-drop.json");
    internal string? SourceDate=>_current?.SourceDate.ToString("O");
    public string Status => _current is not { } s ? "No local list" :
        !Fresh(s) ? "Expired · refresh" : $"{s.Networks.Length:N0} ranges · {s.SourceDate:dd MMM}";
    private static bool Fresh(Snapshot data) => data.SourceDate >= DateTimeOffset.UtcNow.AddDays(-7)
        && data.Downloaded >= DateTimeOffset.UtcNow.AddDays(-2);

    public void Load()
    {
        try
        {
            if (File.Exists(_file))
                _current = Parse(JsonSerializer.Deserialize<string[]>(File.ReadAllText(_file))!, File.GetLastWriteTimeUtc(_file));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        { _current = null; }
    }

    public async Task<string> UpdateAsync()
    {
        if (_current is { } old && Fresh(old) && old.Downloaded > DateTimeOffset.UtcNow.AddHours(-12))
            return "DROP lists already updated in the last 12 hours.";
        var lists = new string[2];
        for (int i = 0; i < lists.Length; i++)
            lists[i] = await Http.GetStringAsync($"https://www.spamhaus.org/drop/drop_v{(i == 0 ? 4 : 6)}.json").ConfigureAwait(false);
        var next = Parse(lists, DateTimeOffset.UtcNow);
        if (!Fresh(next)) throw new InvalidDataException("Source is out of date.");
        var temp = _file + "." + Guid.NewGuid().ToString("N");
        await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(lists)).ConfigureAwait(false);
        File.Move(temp, _file, true);
        _current = next;
        return $"Spamhaus Project DROP updated · {Status} · matched locally";
    }

    public string? Match(string ip)
    {
        if (_current is not { } data || !Fresh(data) || !IPAddress.TryParse(ip, out var address)) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        foreach (var range in data.Networks)
            if (range.Contains(address)) return range.ToString();
        return null;
    }

    private static Snapshot Parse(string[]? lists, DateTimeOffset downloaded)
    {
        if (lists is not { Length: 2 }) throw new InvalidDataException();
        var networks = new List<IPNetwork>();
        var date = DateTimeOffset.MaxValue;
        for (int i = 0; i < 2; i++)
        {
            int before = networks.Count, expected = -1;
            using var reader = new StringReader(lists[i] ?? throw new InvalidDataException());
            while (reader.ReadLine() is { } line)
            {
                if (line.Length == 0) continue;
                using var json = JsonDocument.Parse(line);
                var value = json.RootElement;
                if (value.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
                if (value.TryGetProperty("cidr", out var cidr) && cidr.ValueKind == JsonValueKind.String &&
                    IPNetwork.TryParse(cidr.GetString(), out var network) && network.PrefixLength > 0 &&
                    network.BaseAddress.GetAddressBytes().Length == (i == 0 ? 4 : 16))
                    networks.Add(network);
                else if (value.TryGetProperty("timestamp", out var timestamp) && timestamp.ValueKind == JsonValueKind.Number &&
                         timestamp.TryGetInt64(out long unix) && unix > 0 && unix <= DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds() &&
                         value.TryGetProperty("records", out var records) && records.ValueKind == JsonValueKind.Number &&
                         records.TryGetInt32(out expected))
                {
                    var updated = DateTimeOffset.FromUnixTimeSeconds(unix);
                    if (updated < date) date = updated;
                }
                else throw new InvalidDataException();
            }
            if (expected <= 0 || networks.Count - before != expected) throw new InvalidDataException("Incomplete DROP list.");
        }
        return new(networks.ToArray(), date, downloaded);
    }
}
