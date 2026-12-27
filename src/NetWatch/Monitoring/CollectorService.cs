using System.IO;
using System.ServiceProcess;
using System.Text.Json;
using System.Threading;
using NetWatch.Capture;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Alerts;

namespace NetWatch.Monitoring;

// The service has no window and never reads a user's settings.json, API secrets
// or UI-specified output paths. Only the desktop performs online API requests.
internal sealed record Pulse(long At,bool Active,long Transfers,long Lost,double Rate,long Flows,
    long Pending,long Drops,string? Warning,string Source,int Adapters,long Received,long Parsed,
    long Truncated,long Dropped,long Paused,long Matched,long Unknown,long Invalid,long Duplicate,
    long Ring,double Cpu,long Notice,double ProcessCpu=0)
{
    internal bool Fresh=>Database.Now-At is >=0 and <15000;
    internal PacketMetrics Packets()=>new(){
        State=Fresh?Source:"Collector heartbeat expired",Adapters=Adapters,Received=Received,Parsed=Parsed,
        Truncated=Truncated,Dropped=Dropped,Paused=Paused,Matches=Matched,Unattributed=Unknown,
        Invalid=Invalid,Duplicates=Duplicate,RingBytes=Ring,Cpu=Cpu,ProcessCpu=ProcessCpu};
}

internal sealed class CollectorService:ServiceBase
{
    readonly object gate=new();
    SettingsStore store=null!;
    Database db=null!;
    EtwCollector collector=null!;
    HistoryMaintenance? history;
    System.Threading.Timer? timer;
    DateTime updated;
    string? cacheVersion;
    long nextIndex,notice;
    bool stopped;

    internal CollectorService()
    {
        ServiceName=CollectorInstall.Name;
        CanShutdown=true;
        CanStop=true;
        AutoLog=false;
    }

    protected override void OnStart(string[] args)
    {
        RequestAdditionalTime(90000);
        try
        {
            Directory.SetCurrentDirectory(AppContext.BaseDirectory);
            if(!File.Exists(CollectorInstall.Config) || !File.Exists(CollectorInstall.Db))
                throw new InvalidOperationException("Run the NETRA setup first.");
            store=new SettingsStore(CollectorInstall.Config);
            db=new Database(CollectorInstall.Db);
            db.Initialize();
            db.Logging=()=>store.Current.Detectors;
            collector=new EtwCollector(db,store);
            collector.Engine.Changed+=(alert,send)=>{if(send && db.Visible(alert))Interlocked.Increment(ref notice);};
            collector.Engine.LearningLeft(Database.Now);
            Reload();
            collector.Start();
            db.Packets=new PacketService(db,store,collector.Engine);
            collector.Health=new CollectorHealth(db,collector,store,true);
            history=new HistoryMaintenance(db,()=>store.Current.Detectors.Storage);
            history.Start();
            db.Health("info","Windows collector service started");
            timer=new System.Threading.Timer(_=>Tick(),null,0,2000);
        }
        catch(Exception ex)
        {
            try{CollectorInstall.Write(CollectorInstall.StartError,ex.GetType().Name+" · "+ex.Message);}catch{}
            StopWorkers();
            throw;
        }
    }

    void Reload()
    {
        var stamp=File.GetLastWriteTimeUtc(CollectorInstall.Config);
        if(stamp==updated)return;
        var settings=JsonSerializer.Deserialize<Settings>(File.ReadAllText(CollectorInstall.Config))!;
        if(settings.Packets.Validate()!=null || settings.Detectors.Storage.Validate()!=null ||
           settings.Detectors.Behaviour.Validate()!=null)throw new InvalidDataException("Invalid collector settings");
        // A separate bit enables local matches from an already downloaded keyed feed.
        // No API credential is available to this process.
        settings.CachedKeyedFeeds=true;
        store.ApplyInMemory(settings);
        db.Feeds.Configure(settings);
        updated=stamp;
        nextIndex=0;
    }

    void Tick()
    {
        if(!System.Threading.Monitor.TryEnter(gate))return;
        try
        {
            if(stopped)return;
            var p=collector.Pipeline;
            var m=db.Packets?.Metrics??new PacketMetrics();
            var value=new Pulse(Database.Now,collector.IsRunning,Interlocked.Read(ref collector.Transfers),collector.Lost,
                collector.Health?.Rate??0,p?.ActiveFlows??0,p?.Pending??0,p?.Drops??0,collector.Health?.Warning,
                m.State,m.Adapters,m.Received,m.Parsed,m.Truncated,m.Dropped+m.DriverDrops,m.Paused,m.Matches,
                m.Unattributed,m.Invalid,m.Duplicates,m.RingBytes,m.Cpu,Interlocked.Read(ref notice),m.ProcessCpu);
            CollectorInstall.Write(CollectorInstall.Status,JsonSerializer.Serialize(value));
            Reload();
            if(Environment.TickCount64>=nextIndex)
            {
                nextIndex=Environment.TickCount64+30000;
                using var c=db.Open();
                using var query=c.Query("SELECT group_concat(source||updated_ms,'|') FROM feed_status");
                var v=query.ExecuteScalar()?.ToString();
                if(v!=cacheVersion){db.Feeds.Reload();cacheVersion=v;}
                if(store.Current.Packets.Enabled && m.Adapters==0)db.Packets?.Configure();
            }
        }
        catch(Exception ex){try{db.Health("warning","Collector heartbeat · "+ex.GetType().Name);}catch{}}
        finally{System.Threading.Monitor.Exit(gate);}
    }

    protected override void OnShutdown()=>StopWorkers();
    protected override void OnStop()=>StopWorkers();
    void StopWorkers()
    {
        lock(gate)
        {
            if(stopped)return;
            stopped=true;
            timer?.Dispose();
            try{history?.Dispose();}catch{}
            try{collector?.Health?.Dispose();}catch{}
            try{db?.Packets?.Dispose();}catch{}
            try{collector?.Dispose();}catch{}
            try{db?.Health("info","Windows collector service stopped");}catch{}
            try{File.Delete(CollectorInstall.Status);}catch{}
        }
    }
}
