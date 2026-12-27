using System.IO;
using System.Text.Json;
using NetWatch.Detect;
using NetWatch.Alerts;
using NetWatch.Data;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WholeDayAfterLearning(bool inject)
    {
        var path=Path.Combine(folder,inject?"mixed.jsonl":"normal.jsonl");
        List<RawEvent> events=[new(Flow:F(End-11*Day,p:Chrome) with{Closed=true})];
        var random=new Random(412);
        for(int i=0;i<24;i++)
        {
            long start=End-Day+i*H;
            // Host activity varies by hour, with separate browser and time-service connections.
            for(int j=0;j<20;j++)
            {
                string domain="site"+random.Next(16)+".example";
                long t=start+random.Next(1,3500000);
                events.Add(new(Flow:F(t,random.Next(100,30000),random.Next(5000,350000),host:domain,p:Chrome) with{Closed=true}));
                events.Add(new(Dns:Q(t-1000,domain,p:Chrome)));
            }
            for(int j=0;j<6;j++)events.Add(new(Flow:F(start+600000*j,48,48,port:123,host:"clock.example",p:Chrome)
                with{Protocol="UDP",Closed=true}));
        }
        if(inject)
        {
            foreach(var f in Rhythm(.2))events.Add(new(Flow:f with{Closed=true,Process=Temp}));
            for(int i=0;i<210;i++)events.Add(new(Dns:Q(End-H+12000*i,LabelAt(i)+".test.example",type:16,p:Temp)));
            for(int i=0;i<25;i++)events.Add(new(Dns:Q(End-240000+i*2000,LabelAt(i)+".test","NXDOMAIN",p:Temp)));
            for(int i=0;i<18;i++)events.Add(new(Flow:F(End-300000+i*1700,0,0,"192.0.2.45",2000+i,null,Temp) with{Closed=true}));
            events.Add(new(Start:new(@"C:\Tools\tar.exe",120,End-650000)));
            events.Add(new(Flow:F(End-90000,60*MiB,1024,"192.0.2.77",443,"backup.example",Temp) with{Closed=true}));
        }
        events.Add(new(Flow:F(End,host:"finish.example",p:Chrome) with{Closed=true}));
        File.WriteAllLines(path,events.OrderBy(e=>e.Flow?.TimeMs??e.Dns?.TimeMs??e.Start!.CreatedMs)
            .Select(e=>JsonSerializer.Serialize(e)));
        var output=await Replay.Run(path);
        var replay=new Database(Path.Combine(output,"replay.db"));
        var result=new AlertEngine(replay,()=>options).List();
        var normal=result.Where(a=>!a.Learning && a.Process.Path==Chrome.Path).ToArray();
        Assert.InRange(normal.Count(a=>a.Severity=="Medium"),0,2);
        Assert.DoesNotContain(normal,a=>a.Severity is "High" or "Critical");
        if(!inject)return;
        foreach(string rule in new[]{"beacon","dns_tunnel","dns_random","dns_nxdomain","port_scan","upload_single","upload_ratio"})
        {
            var a=result.First(x=>!x.Learning && x.Process.Path==Temp.Path && x.Evidence.ContainsKey(rule));
            Assert.NotEmpty(a.Reasons);
            Assert.NotEmpty(a.References);
            Assert.NotEmpty(a.AttackIds);
            Assert.Contains(rule,a.Json());
        }
    }

    [Fact] public async Task RecoveryAfterLearningNoBaselineAlertAndNoDuplicateTraffic()
    {
        var events=Rhythm(.2).Select(f=>f with{Closed=true,Process=Temp}).ToArray();
        engine.State(events[0].TimeMs);
        options.QuietStart=options.QuietEnd;
        int n=0;
        engine.Changed+=(_,notify)=>{if(notify)n++;};
        await Play(events);
        Assert.Equal(0,n);
        Assert.Empty(engine.Page(End,0,0,long.MaxValue));
        Assert.Contains(engine.List(),a=>a.Learning && a.Evidence.ContainsKey("beacon"));
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT needs_review FROM seen_pairs WHERE image_key=$p0",Temp.ImageKey));
        Assert.Equal(events.Length*400L,c.Number("SELECT sum(sent) FROM traffic_minutes"));
        Assert.Equal(events.Length,c.Number("SELECT count(*) FROM flow_events"));
        var state=engine.State(End+7*Day);
        Assert.True(state.Pending);
        var review=engine.Review(End+7*Day);
        Assert.True(Assert.Single(review.Pairs).NeedsReview);
        var preview=engine.Preview(review,100,null);
        Assert.True(preview.ByDetector.ContainsKey("beacon"));
        Assert.Empty(Directory.GetFiles(folder,"preview-*"));
    }

    [Fact] public void CachedCountryAndTtlAreOptionalAndPrivateQueriesExcluded()
    {
        var policy=Policy();
        var detector=new FluxDetector(policy);
        var rows=Enumerable.Range(1,10).Select(i=>Q(End-i*10000,"cdn.test.example",ips:["192.0.2."+i],p:Chrome)).ToArray();
        for(int i=1;i<=10;i++)db.UpsertGeo("192.0.2."+i,new[]{"US","DE","FR"}[i%3],"","Fixture");
        var hit=Assert.Single(detector.Detect(rows,End,0,[]));
        Assert.Equal(25,hit.Weight);
        Assert.Null(hit.Evidence["minimum_ttl"]);
        Assert.False(policy.Query(Q(End,"inside.example.org",ips:["10.0.0.1"])));
        Assert.False(policy.Query(Q(End,"internal.corp.local")));
        Assert.False(policy.Query(Q(End,"example.org") with{Process=null}));
    }

    [Fact] public async Task NoBehaviourSignalsOrMinuteHistoryWhenPaused()
    {
        options.LearningMode=false;
        options.Behaviour.Enabled=false;
        await Play(Rhythm(.2).Select(f=>f with{Closed=true,Process=Chrome}).ToArray());
        Assert.Empty(engine.List());
        Assert.Empty(db.Transfers(0,End));
        Assert.NotEmpty(db.Flows(0,End));
    }

    [Fact] public void TunableAllowlistAndTrustDoNotChangeRiskOutsideScope()
    {
        var policy=Policy(new(){Domains=["test.example"],ImageKeys=[Temp.ImageKey],Ports=[123]});
        Assert.True(policy.Ignored(Chrome,"edge.test.example",80));
        Assert.False(policy.Ignored(Chrome,"nottest.example",80));
        Assert.True(policy.Ignored(Temp,"x.test",8080));
        Assert.False(policy.Ignored(Temp with{Sha256="different"},"x.test",8080));
        Assert.True(policy.Ignored(Chrome,null,123));
    }
}
