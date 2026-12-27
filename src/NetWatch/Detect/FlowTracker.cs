namespace NetWatch.Detect;

// A slot lives across flushes. SQLite assigns the row id on first commit.
// Transfer amounts are increments, while Snapshot always holds lifetime totals.
internal sealed class FlowSlot(FlowEvent snapshot)
{
    internal FlowEvent Snapshot = snapshot;
    internal bool Observed = true;
    internal int LastSmallDirection;
}

internal sealed class FlowTracker
{
    private readonly record struct Key(int Pid, long Created, string? Fallback, string Protocol,
        string LocalIp, int LocalPort, string RemoteIp, int RemotePort)
    {
        internal static Key From(FlowEvent f) => new(f.Process.Pid, f.Process.CreatedMs,
            f.Process.CreatedMs == 0 ? f.Process.Path : null, f.Protocol, f.LocalIp, f.LocalPort, f.RemoteIp, f.Port);
    }

    private readonly Dictionary<Key, FlowSlot> active = [];
    private readonly HashSet<FlowSlot> dirty = [];
    private long nextExpiry = long.MaxValue;
    internal int ActiveCount => active.Count;
    internal IReadOnlyCollection<FlowSlot> Dirty => dirty;
    internal void Committed()
    {
        foreach (var slot in dirty) slot.Observed = false;
        dirty.Clear();
    }

    private static long Due(FlowEvent f, StorageSettings settings) => f.LastMs +
        (f.Protocol == "UDP" ? settings.UdpIdleSeconds : settings.TcpIdleSeconds) * 1000L;

    internal void Ingest(FlowEvent e, StorageSettings settings,int smallBytes=1024)
    {
        var key = Key.From(e);
        active.TryGetValue(key, out var current);
        if (current != null && e.TimeMs >= Due(current.Snapshot, settings))
        {
            Finish(key, current, current.Snapshot.LastMs, settings, false);
            current = null;
        }
        // Classic reconnect ends a failed attempt and starts a distinct attempt.
        // Another connect for an occupied tuple is a new lifetime, even without FIN.
        if (current != null && e.Kind is FlowKind.Connect or FlowKind.Accept or FlowKind.Reconnect)
        {
            Finish(key, current, e.TimeMs, settings, true);
            current = null;
        }
        if (current == null)
        {
            if (e.Kind == FlowKind.Disconnect) return; // orphan close carries no start or byte evidence
            current = new(e with
            {
                FlowId = 0,
                LastMs = e.TimeMs,
                Inbound=e.Kind==FlowKind.Accept || e.Inbound,
                ShortFailed = false,
                Closed = false,
                Sent = 0,
                Received = 0
            });
            active.Add(key, current);
            nextExpiry = Math.Min(nextExpiry, Due(e, settings));
        }
        var old = current.Snapshot;
        bool transfer = e.Kind == FlowKind.Transfer;
        int turns=old.SmallTurns;
        if(transfer && e.Sent+e.Received>0)
        {
            int dir=e.Sent+e.Received>smallBytes || e.Sent>0 && e.Received>0?0:e.Sent>0?1:-1;
            if(dir!=0 && dir==-current.LastSmallDirection)turns++;
            current.LastSmallDirection=dir;
        }
        current.Snapshot = old with
        {
            TimeMs = Math.Min(old.TimeMs, e.TimeMs),
            LastMs = Math.Max(old.LastMs, e.TimeMs),
            SmallTurns=turns,
            Domain = string.IsNullOrEmpty(old.Domain) ? e.Domain : old.Domain,
            Process = e.Process,
            Sent = old.Sent + (transfer ? e.Sent : 0),
            Received = old.Received + (transfer ? e.Received : 0)
        };
        current.Observed |= transfer || old.Domain != current.Snapshot.Domain;
        dirty.Add(current);
        if (e.Kind is FlowKind.Disconnect or FlowKind.Fail || e.Closed)
            Finish(key, current, Math.Max(e.TimeMs, e.LastMs), settings, true);
    }

    private void Finish(Key key, FlowSlot slot, long end, StorageSettings settings, bool ended)
    {
        var f = slot.Snapshot;
        long last = Math.Max(end, f.LastMs);
        slot.Snapshot = f with
        {
            Closed = true,
            LastMs = last,
            ShortFailed = ended && f.Protocol == "TCP" &&
            f.Sent == 0 && f.Received == 0 && last - f.TimeMs < settings.ShortFailureMs
        };
        dirty.Add(slot);
        active.Remove(key);
    }

    internal void Advance(long now, StorageSettings settings, bool shutdown = false)
    {
        if (!shutdown && now < nextExpiry) return;
        nextExpiry = long.MaxValue;
        // Dictionary.Remove is allowed during enumeration on modern .NET.
        foreach (var (key, slot) in active)
        {
            long due = Due(slot.Snapshot, settings);
            if (shutdown || now >= due) Finish(key, slot, slot.Snapshot.LastMs, settings, false);
            else nextExpiry = Math.Min(nextExpiry, due);
        }
    }

    internal void ProcessEnded(int pid, long at, StorageSettings settings)
    {
        foreach (var (key, slot) in active)
            if (key.Pid == pid && key.Created <= at && slot.Snapshot.LastMs <= at)
                Finish(key, slot, at, settings, true);
    }
}
