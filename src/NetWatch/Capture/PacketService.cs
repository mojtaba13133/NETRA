using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading.Channels;
using NetWatch.Alerts;
using NetWatch.Data;

namespace NetWatch.Capture;

internal sealed class PacketService:IDisposable
{
    readonly Database db;
    readonly SettingsStore store;
    readonly AlertEngine engine;
    readonly Func<PacketOptions,IPacketSource> factory;
    readonly object gate=new();
    private Task worker=Task.CompletedTask;
    private CancellationTokenSource? active;
    private string? config;
    internal volatile PacketMetrics Metrics=new();
    internal PacketService(Database db,SettingsStore store,AlertEngine engine,Func<PacketOptions,IPacketSource>? factory=null)
    {
        this.db=db;this.store=store;this.engine=engine;
        this.factory=factory??(o=>o.Backend=="Npcap"?new NpcapSource(o):
            new PktmonSource(o,Path.Combine(Path.GetDirectoryName(db.DbPath)!,"packet-temp")));
        store.Changed+=Configure;
        Configure();
    }
    internal void Configure()
    {
        lock(gate)
        {
            var o=store.Current.Packets;
            var serialized=JsonSerializer.Serialize(new{o,store.Current.Detectors.Enabled,store.Current.ExcludedCidrs,
                store.Current.ExcludedDomains,store.Current.ExcludePrivateRanges});
            if(config==serialized && (!worker.IsCompleted || !o.Enabled))return;
            config=serialized;
            active?.Cancel();
            var previous=worker;
            var old=active;
            var next=active=new CancellationTokenSource();
            var status=Metrics=new();
            bool enabled=o.Enabled && store.Current.Detectors.Enabled && o.Validate()==null;
            status.State=enabled?"Starting…":o.Enabled?"Paused · check detector settings":"Off";
            worker=Task.Run(async ()=>{
                try
                {
                    await previous.ConfigureAwait(false);old?.Dispose();
                    if(next.IsCancellationRequested)return;
                    db.ExpireEvidence(Database.Now,o.KeepDays);
                    if(enabled)await Run(o,status,next.Token);
                }
                catch(OperationCanceledException){}
                catch(Exception e)
                {
                    status.State="Packet module stopped · "+e.GetType().Name;
                    try{db.Health("warning",status.State);}catch(Exception){}
                }
            });
        }
    }
    internal static bool Overloaded(double cpu,long arrivals,PacketOptions o)=>cpu>o.CpuPercent || arrivals>o.MaxPacketsSecond;
    // ETW and historical detectors share this process. Limit packet work
    // directly and keep a second guard for a heavily loaded process.
    internal static bool ShouldPause(double packetCpu,double processCpu,long arrivals,PacketOptions o,ref int busy)
    {
        bool high=packetCpu>o.CpuPercent || processCpu>=Math.Max(50,o.CpuPercent*2);
        busy=high?busy+1:0;
        return busy>=2 || Overloaded(0,arrivals,o);
    }
    private async Task Run(PacketOptions o,PacketMetrics metrics,CancellationToken cancel)
    {
        using var inspector=new PacketInspector(db,store,engine,metrics);
        using var process=Process.GetCurrentProcess();
        int capacity=Math.Min(4096,8*1048576/o.SnapLength);
        while(!cancel.IsCancellationRequested)
        {
            using var running=CancellationTokenSource.CreateLinkedTokenSource(cancel);
            var queue=Channel.CreateBounded<Frame>(new BoundedChannelOptions(capacity){SingleReader=true,FullMode=BoundedChannelFullMode.Wait});
            long arrivals=0;
            void Receive(Frame frame)
            {
                Interlocked.Increment(ref metrics.Received);
                if(Interlocked.Increment(ref arrivals)>o.MaxPacketsSecond || frame.Bytes.Length>o.SnapLength ||
                    !queue.Writer.TryWrite(frame))Interlocked.Increment(ref metrics.Dropped);
            }
            var source=factory(o);
            var watch=Stopwatch.StartNew();
            var cpu=process.TotalProcessorTime;
            var read=Task.Run(()=>source.Run(Receive,metrics,running.Token));
            bool pause=false;
            int busy=0;
            try
            {
                while(!cancel.IsCancellationRequested)
                {
                    int batch=0;
                    using(metrics.Work.Measure())
                    while(batch++<256 && queue.Reader.TryRead(out var frame))
                    {
                        try{inspector.Accept(frame);}
                        catch(Exception){Interlocked.Increment(ref metrics.Invalid);}
                    }
                    if(watch.ElapsedMilliseconds>=1000)
                    {
                        using(metrics.Work.Measure())inspector.Flush(Database.Now);
                        var current=process.TotalProcessorTime;
                        var elapsed=watch.Elapsed;
                        metrics.ProcessCpu=100*(current-cpu).TotalSeconds/elapsed.TotalSeconds/Environment.ProcessorCount;
                        metrics.Cpu=metrics.Work.Take(elapsed,metrics.ProcessCpu);
                        cpu=current;watch.Restart();
                        if(ShouldPause(metrics.Cpu,metrics.ProcessCpu,Interlocked.Exchange(ref arrivals,0),o,ref busy)){pause=true;break;}
                    }
                    if(read.IsCompleted && queue.Reader.Count==0)break;
                    if(batch==1)await Task.Delay(30,cancel);
                }
            }
            finally
            {
                running.Cancel();
                try{await read;}catch(OperationCanceledException){}
            }
            if(cancel.IsCancellationRequested)return;
            if(!pause){inspector.Flush(Database.Now,true);return;}
            metrics.Paused++;
            metrics.State="Auto-paused for 30 s · packet or CPU limit";
            db.Health("warning","Packet module auto-paused · resource limit");
            for(int i=0;i<30;i++){await Task.Delay(1000,cancel);inspector.Flush(Database.Now);}
        }
    }
    public void Dispose()
    {
        store.Changed-=Configure;
        active?.Cancel();
        try{worker.Wait(TimeSpan.FromSeconds(18));}catch(AggregateException){}
        if(worker.IsCompleted)active?.Dispose();
    }
}
