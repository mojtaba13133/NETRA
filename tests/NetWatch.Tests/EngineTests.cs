using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using Xunit;

namespace NetWatch.Tests;

internal sealed class FakeWindow : IDataWindow
{
    internal List<FlowEvent> Traffic = [];
    internal List<DnsEvent> Queries = [];
    public IEnumerable<FlowEvent> Flows(long from,long to)=>Traffic.Where(f=>f.TimeMs>=from && f.TimeMs<=to);
    public IEnumerable<DnsEvent> Dns(long from,long to)=>Queries.Where(f=>f.TimeMs>=from && f.TimeMs<=to);
}

// Synthetic timestamps and reserved names only. These fixtures never send packets.
internal static class Synthetic
{
    internal static readonly ProcessContext App=new(@"C:\Apps\sample.exe",123);
    public static IEnumerable<FlowEvent> BeaconGenerator(int period,double jitterPct,int bytes,int count)
    {
        var random=new Random(10);
        long now=0;
        for(int i=0;i<count;i++)
        {
            now+=(long)(period*1000*(1+jitterPct*(random.NextDouble()*2-1)));
            yield return new(now,App,"192.0.2.1",443,Sent:bytes);
        }
    }
    public static IEnumerable<DnsEvent> DnsTunnelGenerator()=>Enumerable.Range(0,200)
        .Select(i=>new DnsEvent(i*1000,App,$"synthetic-long-label-sample-{i:D6}.test.example",16,"0",[]));
    public static IEnumerable<DnsEvent> DgaGenerator()=>Enumerable.Range(1,30)
        .Select(i=>new DnsEvent(i*1000,App,$"generated-fixture-{i:x8}.example",1,"NXDOMAIN",[]));
    public static IEnumerable<FlowEvent> BenignGenerator()=>new[]{"time","update","chat","browser"}.SelectMany((app,i)=>
        BeaconGenerator(i==0?64:300,i==3?.95:.1,100,15).Select(f=>f with
        {Process=new ProcessContext($@"C:\Program Files\{app}.exe",Signature:"Valid"), Port=i==0?123:443,Domain=app+".example"}));
}

public sealed partial class EngineTests : IDisposable
{
    readonly string folder=Directory.CreateTempSubdirectory("nw-test-").FullName;
    readonly Database db;
    readonly DetectorSettings options=new();
    readonly AlertEngine engine;
    readonly long now=Database.Now;
    public EngineTests()
    {
        db=new Database(Path.Combine(folder,"test.db"));
        db.Initialize();
        engine=new AlertEngine(db,()=>options);
    }
    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(folder,true);
    }
    Signal S(string id,int weight,long offset=0)=>new(id,weight,id,[id],new(),now+offset,Synthetic.App,"host.example","192.0.2.1",443);

    [Fact] public void ScoringAndNotification()
    {
        options.LearningMode=false;
        options.QuietStart=options.QuietEnd;
        int n=0;
        engine.Changed+=(_,notify)=>{if(notify)n++;};
        Assert.Equal(75,AlertEngine.Score([40,40,30]));
        Assert.Equal(50,engine.Submit(S("one",50))!.Score);
        Assert.Null(engine.Submit(S("one",50)));
        Assert.Equal(75,engine.Submit(S("two",50) with {Family="process_context"})!.Score);
        Assert.Equal(75,engine.Submit(S("one",50,910000))!.Score);
        var critical=engine.Submit(S("three",10,920000) with {Ioc=true,Evidence=new(){["source"]="fixture",["date"]="2026-01-01"}})!;
        Assert.Equal(100,critical.Score);
        Assert.Equal(2,n);
        Assert.Equal("netwatch.alert/1",JsonDocument.Parse(critical.Json()).RootElement.GetProperty("schema").GetString());
        engine.Respond(critical,"Acknowledged","Checked");
        Assert.Equal(0,engine.Counts().Open);
    }
    [Fact] public void LearningScopeAndExpiry()
    {
        Assert.Null(engine.Submit(S("base",60) with {Baseline=true}));
        var alert=engine.Submit(S("base",60))!;
        Assert.True(alert.Learning);
        Assert.Equal(60,alert.Score);
        engine.Respond(alert,"FalsePositive","scheduled",new(alert.Process.ImageKey,alert.Destination,"base",now+60000,"scheduled"));
        Assert.Null(engine.Submit(S("base",60,10000)));
        using(var c=db.Open())Assert.Equal(1,c.Number("SELECT sum(count) FROM suppressed_log"));
        Assert.Equal(60,engine.Submit(S("base",60,61000))!.Score);
        Assert.Equal(60,engine.Submit(S("base",60,86400000L*8) with {Baseline=true})!.Score);
        engine.CloseOld(now+86400000L*16);
        Assert.Equal(0,engine.Counts().Open);
    }
    [Fact] public void BackupIsReadable()
    {
        var path=Path.Combine(folder,"v1.db");
        using(var c=new SqliteConnection("Data Source="+path))
        {
            c.Open();
            c.Exec("CREATE TABLE notes(n INTEGER);INSERT INTO notes VALUES(81)");
        }
        var migrated=new Database(path);
        migrated.Initialize(); migrated.Initialize();
        using var backup=new SqliteConnection("Data Source="+Directory.GetFiles(folder,"*.bak").Single());
        backup.Open();
        Assert.Equal(81,backup.Number("SELECT n FROM notes"));
        using var fresh=migrated.Open();
        Assert.Equal(81,fresh.Number("SELECT n FROM notes"));
    }
    [Fact] public async Task OfflineReplay()
    {
        var file=Path.Combine(folder,"test.jsonl");
        File.WriteAllLines(file,Synthetic.BenignGenerator().Select(f=>JsonSerializer.Serialize(new RawEvent(Flow:f))));
        var output=await Replay.Run(file);
        Assert.All(File.ReadAllLines(Path.Combine(output,"alerts.jsonl")),line=>
            Assert.Equal("info",JsonDocument.Parse(line).RootElement.GetProperty("severity").GetString()));
        File.WriteAllText(file,JsonSerializer.Serialize(new RawEvent(Signal:S("demo",80))));
        output=await Replay.Run(file);
        Assert.Single(File.ReadAllLines(Path.Combine(output,"alerts.jsonl")));
    }
    [Fact] public async Task BufferedDataWindow()
    {
        var fixture=new FakeWindow { Queries=[..Synthetic.DnsTunnelGenerator(),..Synthetic.DgaGenerator()] };
        await using(var pipeline=new EventPipeline(db,()=>options,engine,true))
            foreach(var d in fixture.Dns(0,50000)) await pipeline.WriteAsync(new(Dns:d));
        Assert.Equal(fixture.Dns(0,50000).Count(),db.Dns(0,50000).Count());
    }
}
