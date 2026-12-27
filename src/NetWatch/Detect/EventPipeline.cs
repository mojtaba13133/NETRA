using System.IO;
using System.Net;
using System.Threading.Channels;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Alerts;

namespace NetWatch.Detect;

// A single reader owns both trackers. The collector never waits on the database.
// The original dashboard still counts bytes if detailed tracking is paused.
internal sealed class EventPipeline : IAsyncDisposable
{
    private readonly Database _db;
    private readonly Func<DetectorSettings> _options;
    private readonly Channel<RawEvent> _queue;
    private readonly Task _worker;
    private readonly ProcessContextEnricher _context;
    private readonly DropFeed _drop;
    private readonly bool _replay;
    private long _drops;
    private readonly FlowTracker _flows = new();
    private readonly DnsTracker _dns = new();
    private readonly TrafficBatch _overflow = new();
    private readonly Collector.DnsCache _names = new();
    private long _watermark;
    internal Action<List<Models.ConnectionDelta>>? OnDeltas;
    internal Func<string, string?>? CachedName;
    internal long UnattributedFailures;
    internal int ActiveFlows => _flows.ActiveCount;
    private readonly List<IStreamingDetector> _streaming;
    private readonly Dictionary<IBatchDetector, long> _batch;
    private readonly BehaviourBatch? _behaviour;
    private Task? analysis;
    private long nextAnalysis;
    public long Drops => Interlocked.Read(ref _drops);
    public int Pending => _queue.Reader.Count;
    public AlertEngine Engine { get; }
    public event Action<string>? Error;

    public EventPipeline(Database db, Func<DetectorSettings> options, AlertEngine engine, bool replay = false,
        IEnumerable<IStreamingDetector>? streaming = null, IEnumerable<IBatchDetector>? batch = null)
    {
        _db = db;
        _options = options;
        Engine = engine;
        _replay = replay;
        _drop = new DropFeed(Path.GetDirectoryName(db.DbPath)!);
        _drop.Load();
        _context = new ProcessContextEnricher(options);
        _streaming = streaming?.ToList() ?? [];
        if (streaming == null)
        {
            try { _streaming.Add(new ProcessRules(options)); }
            catch (Exception e) when (!replay && e is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
            {
                db.Health("warning", "Process rules unavailable · " + e.GetType().Name);
            }
            _streaming.Add(new FirstSeenDetector(options));
        }
        _streaming.Add(new IndicatorDetector(db,options,()=>engine.Trust.Active));
        var policy=new BehaviourPolicy(options,db,active:()=>engine.Trust.Active);
        if(streaming==null)_streaming.AddRange([new FanoutDetector(policy),new LateralDetector(policy),new ResolverDetector(policy,replay)]);
        if(batch==null)_behaviour=new BehaviourBatch(policy);
        _batch = (batch ?? []).ToDictionary(x => x, x => 0L);
        _queue = Channel.CreateBounded<RawEvent>(new BoundedChannelOptions(Math.Clamp(options().QueueCapacity, 64, 65536))
        { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        if (!_replay) _db.CloseOrphans();
        _worker = Task.Run(Run);
    }
    public void Post(RawEvent value)
    {
        if (_queue.Writer.TryWrite(value)) return;
        Interlocked.Increment(ref _drops);
        if (value.Flow is { Kind: FlowKind.Transfer } f)
            lock (_overflow) _overflow.Add(f);
    }
    internal ValueTask WriteAsync(RawEvent value) => _queue.Writer.WriteAsync(value);
    public async ValueTask DisposeAsync()
    {
        _queue.Writer.TryComplete();
        await _worker.ConfigureAwait(false);
    }

    private async Task Run()
    {
        try { await Consume().ConfigureAwait(false); }
        catch (Exception ex) { _queue.Writer.TryComplete(ex); throw; }
    }

    private async Task Consume()
    {
        await _db.Feeds.Ready.ConfigureAwait(false);
        long next = 0;
        var pending = new List<RawEvent>(500);
        while (true)
        {
            using var timeout = new CancellationTokenSource(5000);
            try
            {
                while (pending.Count < 500 && await _queue.Reader.WaitToReadAsync(timeout.Token))
                    while (pending.Count < 500 && _queue.Reader.TryRead(out var e)) pending.Add(e);
            }
            catch (OperationCanceledException) { }
            bool complete = _queue.Reader.Completion.IsCompleted;
            try
            {
                long time = _replay ? Math.Max(_watermark, pending.Select(EventTime).DefaultIfEmpty().Max()) : Database.Now;
                if(_replay && pending.Count>0 && _behaviour!=null && _options().Behaviour.Enabled)
                {
                    // Replay clock follows event time even when a single input chunk spans days.
                    int start=0;
                    while(start<pending.Count)
                    {
                        long tick=Math.Max(_watermark,EventTime(pending[start]));
                        int end=start+1;
                        while(end<pending.Count && EventTime(pending[end])<tick+60000)end++;
                        var slice=pending.GetRange(start,end-start);
                        long at=Math.Max(tick,slice.Max(EventTime));
                        Process(slice,at,complete && end==pending.Count);
                        await Analyse(at,complete && end==pending.Count);
                        _watermark=at;
                        start=end;
                    }
                }
                else
                {
                    Process(pending,time,complete);
                    await Analyse(time,complete);
                }
                _watermark = time;
                if (time >= next && time > 0 && _options().Enabled)
                {
                    Engine.CloseOld(time);
                    if (!_replay) _drop.Load();
                    foreach (var detector in _batch.Keys.ToArray())
                    {
                        if (_batch[detector] > time) continue;
                        foreach (var s in await detector.RunAsync(time, _db)) Engine.Submit(s);
                        _batch[detector] = time + (long)detector.Interval.TotalMilliseconds;
                    }
                    next = time + Math.Max(1, _options().BatchSeconds) * 1000L;
                }
            }
            catch (Exception ex) when (!_replay)
            {
                Interlocked.Add(ref _drops, pending.Count);
                Error?.Invoke(ex.Message);
            }
            pending.Clear();
            if (complete) break;
        }
    }

    private async Task Analyse(long now,bool final)
    {
        if(analysis!=null && (final || analysis.IsCompleted))await analysis;
        if(_behaviour==null || now<=0 || !_options().Enabled || !_options().Behaviour.Enabled)return;
        if(!final && (now<nextAnalysis || analysis is {IsCompleted:false}))return;
        nextAnalysis=now+Math.Clamp(_options().BatchSeconds,1,60)*1000L;
        void Evaluate()
        {
            try
            {
                foreach(var signal in _behaviour.Run(now,_db,final))Engine.Submit(signal);
            }
            catch(Exception e) when(!_replay)
            {
                _db.Health("warning","Behaviour analysis · "+e.GetType().Name);
                Error?.Invoke(e.Message);
            }
        }
        if(_replay || final)Evaluate();
        else analysis=Task.Run(Evaluate);
    }

    private static long EventTime(RawEvent value) => value.Flow?.TimeMs ?? value.Dns?.TimeMs ??
        value.Signal?.TimeMs ?? value.Start?.CreatedMs ?? value.StopMs ?? 0;

    private void Process(List<RawEvent> records, long time, bool shutdown)
    {
        var options = _options();
        var storage = options.Storage;
        bool detailed = options.Enabled && storage.TrackFlows;
        bool queries = options.Enabled && storage.DnsEvents;
        var traffic = new TrafficBatch();
        List<DnsEvent> debug = [];
        List<FlowEvent> exports = [];
        List<FlowEvent> connects=[];
        List<FlowEvent> transfers=[];
        List<(long,string)> tools=[];
        bool upload=detailed && options.Behaviour is {Enabled:true,Upload.Enabled:true};
        var untracked = new Dictionary<(ProcessContext, string, int, string, string?), FlowEvent>();
        if (_replay && records.Count > 0) Engine.LearningLeft(EventTime(records[0]));
        foreach (var value in records)
        {
            if (value.Signal is { } s) Engine.Submit(s);
            if (value.Start is { } start)
            {
                _context.Start(start);
                if(upload && options.ProcessContext && UploadDetector.Staging(start,options.Behaviour.Upload) is string tool)
                    tools.Add((start.CreatedMs,tool));
            }
            if (value.StopPid is { } stop)
            {
                _context.Stop(stop, value.StopMs);
                if (value.StopMs is long at) _flows.ProcessEnded(stop, at, storage);
            }
            if (value.Dns is { } d && queries)
            {
                if (!_replay && d.Process != null) d = d with { Process = _context.Resolve(d.Process, d.TimeMs) };
                if (storage.DnsDebug && d.EventId is 3006 or 3008 or 3020) debug.Add(d);
                if (d.EventId is 0 or 3008 && d.QueryStatus is 0 or null)
                    foreach (var answer in d.Answers) _names.Set(answer, d.QName);
                _dns.Ingest(d, storage);
            }
            if (value.Flow is not { } f || !IPAddress.TryParse(f.RemoteIp, out var address) ||
                !Collector.NetUtil.IsSupportedPeer(address)) continue;
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            bool internalPeer = Collector.NetUtil.IsPrivate(address);
            if (internalPeer && !options.InternalTraffic) continue;
            var ip = address.ToString();
            var domain = f.Domain;
            if (string.IsNullOrWhiteSpace(domain))
                domain = _names.TryGet(ip, out var known) ? known : CachedName?.Invoke(ip);
            f = f with
            {
                Internal = internalPeer,
                RemoteIp = ip,
                Protocol = f.Protocol.ToUpperInvariant(),
                Domain = domain,
                Process = _replay || !options.Enabled ? f.Process : _context.Resolve(f.Process, f.TimeMs)
            };
            traffic.Add(f);
            if (!detailed)
            {
                if(options.Enabled && !f.Internal && !_db.Feeds.Index.Empty &&
                    f.Kind is FlowKind.Connect or FlowKind.Accept or FlowKind.Reconnect or FlowKind.Fail)
                    connects.Add(f);
                if (options.Enabled && f.Kind == FlowKind.Transfer)
                    untracked[(f.Process, f.RemoteIp, f.Port, f.Protocol, f.Domain)] = f;
                continue;
            }
            _flows.Ingest(f, storage,options.Behaviour.Duration.SmallBytes);
            if(upload && !f.Internal && f.Kind==FlowKind.Transfer)transfers.Add(f);
            if (options.Export is { Active: true, Flows: true } && f.Kind == FlowKind.Transfer) exports.Add(f);
        }
        if(tools.Count>0)_db.RememberTools(tools);
        _flows.Advance(time, storage, shutdown || !detailed);
        _dns.Advance(time, storage, shutdown || !queries);
        if(connects.Count>0)
            foreach(var detector in _streaming.OfType<IndicatorDetector>())
                foreach(var flow in connects)
                    foreach(var signal in detector.Evaluate(flow))Engine.Submit(signal);
        var deltas = traffic.Take();
        lock (_overflow) deltas.AddRange(_overflow.Take());
        if (_flows.Dirty.Count + _dns.Ready.Count + debug.Count + deltas.Count == 0) return;
        foreach (var row in deltas)
            if (string.IsNullOrEmpty(row.Domain) && _names.TryGet(row.RemoteIp, out var name)) row.Domain = name;
        var dns = _dns.Ready.ToArray();
        var observations = _db.CommitSeries(_flows.Dirty, dns, _context.TakeParents(), deltas, debug, exports, untracked: untracked.Values,transfers:transfers);
        _flows.Committed();
        _dns.Committed();
        if (deltas.Count > 0) OnDeltas?.Invoke(deltas);
        if (!options.Enabled) return;
        foreach (var f in observations.OrderBy(x=>x.Existing?x.LastMs:x.TimeMs))
        {
            _db.Ages.Consider(f);
            if (!f.ClosureOnly && !f.Internal && options.LocalDrop && _drop.Match(f.RemoteIp) is { } range)
                Engine.Submit(Signal.From(f, "DROP", 100, "Matches Spamhaus DROP", new() { ["range"] = range, ["source"]="Spamhaus DROP", ["date"]=_drop.SourceDate }, ioc: true)
                    .WithSources(["T1071"], ["https://www.spamhaus.org/blocklists/do-not-route-or-peer/"]));
            if(!f.ClosureOnly && !f.Internal && options.TrustCatalog && options.AbusedServiceWeight>0 &&
                Engine.Trust.Active.IsShared(f.Domain))
                Engine.Submit(SharedService.SignalFor(f,options));
            foreach (var detector in _streaming)
                foreach (var signal in detector.Evaluate(f)) Engine.Submit(signal);
        }
        foreach (var d in dns)
            foreach (var detector in _streaming)
                foreach (var signal in detector.Evaluate(d)) Engine.Submit(signal);
    }
}

internal static class Replay
{
    internal static async Task<string> Run(string file)
    {
        var directory = Path.GetFullPath(file) + ".replay-" + Guid.NewGuid().ToString("N")[..8];
        var db = new Database(Path.Combine(directory, "replay.db"));
        db.Initialize();
        var options = new DetectorSettings();
        var engine = new AlertEngine(db, () => options);
        var json = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        await using (var pipeline = new EventPipeline(db, () => options, engine, true))
        {
            int line = 0;
            await foreach (string text in File.ReadLinesAsync(file))
            {
                line++;
                if (string.IsNullOrWhiteSpace(text)) continue;
                var e = JsonSerializer.Deserialize<RawEvent>(text, json);
                if (e == null || e is { Flow: null, Dns: null, Signal: null, Start: null, StopPid: null })
                    throw new InvalidDataException($"No event at line {line}");
                await pipeline.WriteAsync(e);
            }
        }
        await File.WriteAllLinesAsync(Path.Combine(directory, "alerts.jsonl"), engine.List(int.MaxValue).Select(x => x.Json()));
        return directory;
    }
}
