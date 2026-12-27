using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using NetWatch.Data;
using NetWatch.Models;
using NetWatch.Detect;

namespace NetWatch.Collector;

/// <summary>
/// The background collector. Opens a real-time ETW session, subscribes to the
/// kernel TCP/UDP data events and the DNS-Client provider, aggregates traffic
/// per (process, remote endpoint) in memory, and flushes increments to SQLite
/// every few seconds.
/// </summary>
public sealed class EtwCollector : IDisposable
{
    internal const string SessionName = "NetWatch-Session";
    internal static readonly Guid DnsProvider = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");

    private readonly Database _db;
    private readonly SettingsStore _settings;
    private readonly ProcessResolver _procs = new();
    private readonly DnsCache _dns = new();
    private readonly ConcurrentDictionary<string, byte> _reverseTried = new();

    private TraceEventSession? _session;
    private Thread? _processThread;
    private volatile bool _running;
    internal long Transfers;
    internal long Lost => _session?.EventsLost ?? 0;
    internal Monitoring.CollectorHealth? Health { get; set; }

    /// <summary>Human-readable status/diagnostic messages for the UI.</summary>
    public event Action<string>? Status;

    internal Alerts.AlertEngine Engine { get; }
    internal Detect.EventPipeline? Pipeline { get; private set; }

    internal void StartPipeline()
    {
        if (Pipeline != null) return;
        Pipeline = new Detect.EventPipeline(_db, () => _settings.Current.Detectors, Engine);
        Pipeline.OnDeltas = ReverseResolveUnknown;
        Pipeline.CachedName = ip => _dns.TryGet(ip, out var value) ? value : null;
        Pipeline.Error += message => Status?.Invoke("Detection error · " + message);
    }

    public bool IsRunning => _running && _processThread?.IsAlive == true;

    public EtwCollector(Database db, SettingsStore settings)
    {
        _db = db;
        _settings = settings;
        void ApplyFilters()
        {
            db.HideInternal=settings.Current.ExcludePrivateRanges;
            db.HideIran=settings.Current.HideIran;
        }
        ApplyFilters();
        settings.Changed+=ApplyFilters;
        Engine = new Alerts.AlertEngine(db, () => settings.Current.Detectors);
    }

    public void Start()
    {
        if (_running) return;
        StartPipeline();
        _running = true;

        _session = new TraceEventSession(SessionName) { StopOnDispose = true };

        // Per-process TCP/UDP send & receive with byte counts.
        _session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.NetworkTCPIP |
            KernelTraceEventParser.Keywords.Process);
        // Resolve destination IPs back to domain names.
        _session.EnableProvider(DnsProvider);

        var k = _session.Source.Kernel;
        // Cache process image information at process start. Short-lived tools
        // (for example curl) may exit before a network event is flushed, making
        // a later OpenProcess lookup impossible.
        k.ProcessStartGroup += p =>
        {
            var image = string.IsNullOrWhiteSpace(p.ImageFileName) ? p.KernelImageFileName : p.ImageFileName;
            _procs.Forget(p.ProcessID);
            _procs.Remember(p.ProcessID, image);
            if (!_settings.Current.Detectors.ProcessContext) return;
            string? command = null;
            try { if (_settings.Current.Detectors.CaptureCommandLine) command = Enrich.ProcessContextEnricher.Sanitize(p.CommandLine); }
            catch (Exception) { /* Older events can omit CommandLine. */ }
            // DCStart is a snapshot time, not necessarily the actual creation time.
            Pipeline?.Post(new(Start: new(image ?? "", p.ProcessID, new DateTimeOffset(p.TimeStamp).ToUnixTimeMilliseconds(),
                ParentPid: p.ParentID, CommandLine: command)));
        };
        k.ProcessStop += p => { _procs.Forget(p.ProcessID); Pipeline?.Post(new(StopPid: p.ProcessID, StopMs: new DateTimeOffset(p.TimeStamp).ToUnixTimeMilliseconds())); };

        // We pass BOTH endpoints (saddr/sport and daddr/dport) and let OnTransfer pick the one
        // that is NOT this machine as the remote. This is direction-agnostic: the kernel's
        // send/recv events don't orient saddr/daddr consistently, so relying on "recv peer =
        // saddr" misfiled received bytes under the LOCAL address (they showed up as "localhost").
        k.TcpIpSend += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: true);
        k.TcpIpRecv += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: false);
        // The four IPv6 handlers below are the only place tied to the IPv6 TraceData types.
        k.TcpIpSendIPV6 += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: true);
        k.TcpIpRecvIPV6 += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: false);
        k.UdpIpSend += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: true);
        k.UdpIpRecv += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: false);
        k.UdpIpSendIPV6 += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: true);
        k.UdpIpRecvIPV6 += d => OnTransfer(GetPid(d), d.TimeStamp, d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: false);

        // These are classic kernel events exposed by the typed parser. No manifest
        // Kernel-Network numeric opcode table is applied to this provider.
        k.TcpIpConnect += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Connect);
        k.TcpIpAccept += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Accept);
        k.TcpIpDisconnect += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Disconnect);
        k.TcpIpReconnect += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Reconnect);
        k.TcpIpConnectIPV6 += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Connect);
        k.TcpIpAcceptIPV6 += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Accept);
        k.TcpIpDisconnectIPV6 += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Disconnect);
        k.TcpIpReconnectIPV6 += d => Boundary(d, d.saddr, d.sport, d.daddr, d.dport, FlowKind.Reconnect);
        k.TcpIpFail += OnFailure;
        _session.Source.Dynamic.All += OnDnsEvent;

        var active = _session;
        _processThread = new Thread(() => RunProcessing(active))
        {
            IsBackground = true,
            Name = "NetWatch-ETW",
        };
        _processThread.Start();

        Status?.Invoke("Collecting network traffic…");
    }

    private void RunProcessing(TraceEventSession active)
    {
        try
        {
            active.Source.Process(); // blocks until the session is disposed
        }
        catch (Exception ex)
        {
            Status?.Invoke("Collector stopped: " + ex.Message);
        }
    }

    private void Boundary(TraceEvent e, IPAddress local, int localPort, IPAddress remote, int remotePort, FlowKind kind)
    {
        if (!_settings.Current.Detectors.Storage.TrackFlows) return;
        OnTransfer(GetPid(e), e.TimeStamp, local, localPort, remote, remotePort, "TCP", 0, kind != FlowKind.Accept, kind);
    }

    private static object? Field(TraceEvent e, string name)
    {
        for (int i = 0; i < e.PayloadNames.Length; i++)
            if (string.Equals(e.PayloadNames[i], name, StringComparison.OrdinalIgnoreCase))
                try { return e.PayloadValue(i); } catch (Exception) { return null; }
        return null;
    }

    private void OnFailure(TraceEvent e)
    {
        // Classic TcpIp_Fail on the inspected Windows build exposes only
        // Proto and FailureCode. Never guess a socket from the header thread.
        if (GetPid(e) > 0 && IPAddress.TryParse(Field(e, "saddr")?.ToString(), out var local)
            && IPAddress.TryParse(Field(e, "daddr")?.ToString(), out var remote)
            && ushort.TryParse(Field(e, "sport")?.ToString(), out var sport)
            && ushort.TryParse(Field(e, "dport")?.ToString(), out var dport))
            Boundary(e, local, sport, remote, dport, FlowKind.Fail);
        else if (Pipeline is { } pipeline) Interlocked.Increment(ref pipeline.UnattributedFailures);
    }

    // Prefer the payload "PID" (the connection OWNER) over the event-header ProcessID.
    //
    // This matters for RECEIVE events: Windows raises the kernel TcpIp/UdpIp receive event
    // in a system/deferred (DISPATCH) context, so the event-header ProcessID is usually the
    // System process (PID 4) or whatever happened to be running — not the socket owner. The
    // owner is carried in the event payload's "PID" field and is correct for both directions.
    // Preferring the header here is what made apps like Telegram show Sent traffic but 0
    // Received (their receives were being filed under "System").
    [ThreadStatic] private static byte[]? _pidBuffer;
    private static int GetPid(TraceEvent d)
    {
        // TraceEvent 3.1.30 FixupData reads the owner from these typed payloads.
        // Read it explicitly even when PayloadNames omits PID. Never use a header fallback.
        if (d.Version == 0 && d.GetType().Name == "TcpIpTraceData" && d.EventDataLength >= 20)
        {
            _pidBuffer ??= new byte[4];
            d.EventData(_pidBuffer, 0, 16, 4);
            return Math.Max(0, BitConverter.ToInt32(_pidBuffer));
        }
        if (d.Version >= 1 && d.EventDataLength >= 4 &&
            d.GetType().Name is "TcpIpTraceData" or "TcpIpSendTraceData" or "TcpIpV6TraceData"
                or "TcpIpV6SendTraceData" or "TcpIpConnectTraceData" or "TcpIpV6ConnectTraceData" or "UdpIpTraceData" or "UpdIpV6TraceData")
        {
            _pidBuffer ??= new byte[4];
            d.EventData(_pidBuffer, 0, 0, 4);
            return Math.Max(0, BitConverter.ToInt32(_pidBuffer));
        }
        foreach (var key in d.PayloadNames)
            if (key.Equals("PID", StringComparison.OrdinalIgnoreCase) || key.Equals("ProcessId", StringComparison.OrdinalIgnoreCase))
                try
                {
                    var value = Convert.ToInt32(d.PayloadByName(key));
                    if (value > 0) return value;
                }
                catch (Exception) { }
        return 0; // Do not attribute a transfer to an unrelated ETW header thread.
    }

    private void OnTransfer(int pid, DateTime timestamp, IPAddress? saddr, int sport, IPAddress? daddr, int dport,
                            string proto, int size, bool sent, FlowKind kind = FlowKind.Transfer)
    {
        if (size <= 0 && kind == FlowKind.Transfer) return;

        // Choose the remote endpoint = whichever side is NOT this machine. This fixes received
        // bytes being recorded against the local address ("localhost").
        IPAddress? remote; int remotePort;
        bool sLocal = NetUtil.IsLocalMachineAddress(saddr);
        bool dLocal = NetUtil.IsLocalMachineAddress(daddr);
        if (dLocal && !sLocal) { remote = saddr; remotePort = sport; }
        else if (sLocal && !dLocal) { remote = daddr; remotePort = dport; }
        else
        { // ambiguous (both or neither recognized) → fall back to packet direction
            if (sent) { remote = daddr; remotePort = dport; } else { remote = saddr; remotePort = sport; }
        }

        Interlocked.Increment(ref Transfers);
        if (remote == null || _settings.Filter.SkipPeer(remote)) return;
        if (NetUtil.IsPrivate(remote) && !_settings.Current.Detectors.InternalTraffic) return;

        string path = pid > 0 ? _procs.Resolve(pid).path : "Unknown";
        string ip = remote.ToString();
        _dns.TryGet(ip, out var domain);
        var local = remote == saddr ? daddr : saddr;
        Pipeline?.Post(new(Flow: new FlowEvent(new DateTimeOffset(timestamp).ToUnixTimeMilliseconds(), new(path, pid),
            ip, remotePort, proto, domain, sent ? size : 0, sent ? 0 : size, local?.ToString() ?? "", remote == saddr ? dport : sport)
        { Kind = kind }));
    }

    private void OnDnsEvent(TraceEvent data)
    {
        int id = (int)data.ID;
        if (data.ProviderGuid != DnsProvider || id is not (3006 or 3008 or 3020)) return;
        var o = _settings.Current.Detectors;
        bool debug = o.Storage.DnsDebug;
        if (id == 3020 && !debug) return;
        var name = Field(data, "QueryName") as string;
        if (string.IsNullOrWhiteSpace(name) || _settings.Filter.IsDomainExcluded(name)) return;
        _ = int.TryParse(Field(data, "QueryType")?.ToString(), out int type);
        var raw = Field(data, id == 3020 ? "Status" : "QueryStatus");
        long? status = long.TryParse(raw?.ToString(), out var code) ? code : null;
        var answers = DnsTracker.Addresses(Field(data, "QueryResults") as string);
        if (id == 3008 && status is 0 or null)
            foreach (string address in answers) _dns.Set(address, name);
        if (!o.Enabled || !o.Storage.DnsEvents) return;
        var process = data.ProcessID > 0 ? new ProcessContext(_procs.Resolve(data.ProcessID).path, data.ProcessID) : null;
        Pipeline?.Post(new(Dns: new DnsEvent(new DateTimeOffset(data.TimeStamp).ToUnixTimeMilliseconds(),
            process, name, type, DnsTracker.Status(status), answers)
        {
            EventId = id,
            QueryStatus = status,
            QueryOptions = Field(data, "QueryOptions")?.ToString(),
            Fields = debug ? string.Join(",", data.PayloadNames) : null,
            ActivityId = data.ActivityID
        }));
    }

    // Best-effort PTR lookups for public IPs whose domain we never saw in DNS.
    private void ReverseResolveUnknown(List<ConnectionDelta> deltas)
    {
        if (!_settings.Current.EnableOnlineLookups) return;
        foreach (var d in deltas)
        {
            if (!string.IsNullOrEmpty(d.Domain)) continue;
            if (!IPAddress.TryParse(d.RemoteIp, out var ip)) continue;
            if (NetUtil.IsPrivate(ip)) continue;
            if (!_reverseTried.TryAdd(d.RemoteIp, 1)) continue;

            var ipStr = d.RemoteIp;
            _ = Task.Run(async () =>
            {
                try
                {
                    var entry = await Dns.GetHostEntryAsync(ipStr).ConfigureAwait(false);
                    var host = entry.HostName;
                    if (!string.IsNullOrEmpty(host) && !host.Equals(ipStr, StringComparison.OrdinalIgnoreCase))
                    {
                        _dns.Set(ipStr, host);
                        _db.BackfillDomain(ipStr, host);
                    }
                }
                catch { /* no PTR record — leave it as a bare IP */ }
            });
        }
    }

    public void Stop()
    {
        if (!_running) return;
        _running = false;

        try { _session?.Dispose(); } catch { /* stops Source.Process() */ }
        _session = null;
        _processThread?.Join(1500);
        _processThread = null;
        if (Pipeline != null) Pipeline.DisposeAsync().AsTask().GetAwaiter().GetResult();
        Pipeline = null;

        Status?.Invoke("Stopped");
    }

    public void Dispose()
    {
        Stop();
        if (Pipeline != null) Pipeline.DisposeAsync().AsTask().GetAwaiter().GetResult();
        Pipeline = null;
    }

}
