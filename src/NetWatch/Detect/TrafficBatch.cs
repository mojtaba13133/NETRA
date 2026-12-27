using NetWatch.Models;
using System.Globalization;

namespace NetWatch.Detect;

// The old dashboard counts transfer deltas in local calendar minutes. A
// cumulative open-flow snapshot must never become another increment.
internal sealed class TrafficBatch
{
    private readonly Dictionary<(long, string, string, int, string), ConnectionDelta> rows = [];
    internal void Add(FlowEvent f)
    {
        if (f.Kind != FlowKind.Transfer || (f.Sent == 0 && f.Received == 0)) return;
        var key = (f.TimeMs / 60000, f.Process.Path, f.RemoteIp, f.Port, f.Protocol);
        string time = DateTimeOffset.FromUnixTimeMilliseconds(f.TimeMs).LocalDateTime
            .ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        if (!rows.TryGetValue(key, out var row))
            rows[key] = row = new()
            {
                Day = time[..10],
                FirstSeen = time,
                LastSeen = time,
                ProcessName = f.Process.Name,
                ProcessPath = f.Process.Path,
                RemoteIp = f.RemoteIp,
                RemotePort = f.Port,
                Protocol = f.Protocol
            };
        if (!string.IsNullOrEmpty(f.Domain)) row.Domain = f.Domain;
        if (string.CompareOrdinal(time, row.FirstSeen) < 0) row.FirstSeen = time;
        if (string.CompareOrdinal(time, row.LastSeen) > 0) row.LastSeen = time;
        row.BytesSent += f.Sent;
        row.BytesReceived += f.Received;
    }
    internal List<ConnectionDelta> Take()
    {
        var result = rows.Values.ToList();
        rows.Clear();
        return result;
    }
}
