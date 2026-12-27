using System.IO;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Alerts;
using NetWatch.Detect;
using NetWatch.Enrich;
using Xunit;

namespace NetWatch.Tests;

// Reserved names, TEST-NET addresses and in-memory records only. No sockets.
public sealed partial class EngineTests
{
    const long H=3600000,MiB=1048576;
    const long End=1800000000000;
    BehaviourPolicy Policy(BehaviourAllowlist? allow=null)=>new(()=>options,db,allow);
    static FlowEvent F(long time,long sent=300,long recv=200,string ip="192.0.2.4",int port=443,string? host="api.example.org",
        ProcessContext? p=null)=>new(time,p??Synthetic.App,ip,port,Domain:host,Sent:sent,Received:recv);
    static DnsEvent Q(long t,string host,string code="NOERROR",int type=1,string[]? ips=null,ProcessContext? p=null,int? ttl=null)
        =>new(t,p??Synthetic.App,host,type,code,ips??[],ttl){RegisteredDomain=PublicSuffixList.Current.Registered(host)};
    static FlowEvent[] Rhythm(double jitter,bool sizes=false,bool randomTime=false,int count=235)
    {
        Random random=new(123);
        long time=End-4*H;
        List<FlowEvent> rows=[];
        for(int i=0;i<count;i++)
        {
            double u=random.NextDouble();
            time+=(long)(60000*(randomTime?-Math.Log(1-u):1+jitter*(2*u-1)));
            if(time>End)break;
            rows.Add(F(time,sizes?random.Next(100,5001):400,sizes?random.Next(100,5001):300));
        }
        return rows.ToArray();
    }
    [Theory]
    [InlineData(.2,false,70)]
    [InlineData(.2,true,50)]
    [InlineData(.5,false,50)]
    public void PeriodicJitterScores(double jitter,bool variable,int floor)
    {
        var detector=new BeaconDetector(Policy());
        var signal=Assert.Single(detector.Detect(Rhythm(jitter,variable),End,false,0));
        Assert.InRange(signal.Evidence["score"]!.GetValue<int>(),floor,100);
        Assert.True(signal.Evidence["ts_score"]!.GetValue<double>()>=.5);
        Assert.Contains("T1071",signal.Evidence["attack_ids"]!.ToString());
        Assert.Contains("DET0444",signal.Evidence["references"]!.ToString());
        Assert.Equal(24,signal.Evidence["buckets"]!.AsArray().Count);
    }
    [Fact] public void BrowsingNtpInternalAndAllowlistRemainQuiet()
    {
        var detector=new BeaconDetector(Policy());
        var sample=Rhythm(.2);
        Assert.Empty(detector.Detect(Rhythm(0,true,true),End,false,0));
        Assert.Empty(detector.Detect(sample.Select(f=>f with{Port=123}),End,false,0));
        Assert.Empty(detector.Detect(sample.Select(f=>f with{Internal=true}),End,false,0));
        foreach(var rules in new BehaviourAllowlist[]{new(){Domains=["example.org"]},new(){ImageKeys=[Synthetic.App.ImageKey]},new(){Ports=[443]}})
            Assert.Empty(new BeaconDetector(Policy(rules)).Detect(sample,End,false,0));
        Assert.Single(new BeaconDetector(Policy(new(){Domains=["notexample.org"]})).Detect(sample,End,false,0));
        options.Behaviour.Beacon.Enabled=false;
        Assert.Empty(detector.Detect(sample,End,false,0));
    }
    [Fact] public void SlowTimingAndQueryTiming()
    {
        var f=Enumerable.Range(0,6).Select(i=>F(End-(5-i)*3*H)).ToArray();
        var detector=new BeaconDetector(Policy());
        Assert.Single(detector.Detect(f,End,false,0));
        Assert.Empty(detector.Detect(f[..5],End,false,0));
        var window=new FakeWindow{Queries=Rhythm(.2).Select(f=>Q(f.TimeMs,"resolver.sample.test")).ToList()};
        var result=new BehaviourBatch(Policy()).Run(End,window);
        var dns=Assert.Single(result,x=>x.Detector=="dns_beacon");
        Assert.Null(dns.Evidence["size_score"]);
        Assert.Equal("dns",dns.Family);
    }
    [Fact] public void MatchingPublisherRequiresActualAsnAndPreservesWeight()
    {
        var p=new ProcessContext(@"C:\Program Files\Vendor\app.exe",Signature:"Valid",Signer:"CN=Microsoft Corporation, C=US");
        var detector=new ResolverDetector(Policy(),true);
        var f=F(End,port:853,p:p);
        db.UpsertGeo(f.RemoteIp,"US","USA","Microsoft",100);
        Assert.Equal(25,Assert.Single(detector.Evaluate(f)).Weight);
        db.UpsertGeo(f.RemoteIp,"US","USA","Microsoft",8075);
        Assert.Equal(18,Assert.Single(detector.Evaluate(f)).Weight);
        Assert.Equal(25,Assert.Single(detector.Evaluate(f with{Process=p with{Signature="Unknown"}})).Weight);
    }
    [Fact] public void ExfilIncludesCrossDestinationAndRobustBaseline()
    {
        var history=Enumerable.Range(1,7).Select(i=>F(End-i*Day,10000+i*500)).ToList();
        history.Add(F(End-60000,12*MiB,500));
        history.Add(F(End-15000,12*MiB,500,"192.0.2.7",host:"files.sample.test"));
        var result=new UploadDetector(new(()=>options)).Detect(new FakeWindow{Traffic=history},End,End-H).ToArray();
        var spike=Assert.Single(result,s=>s.Detector=="upload_process");
        Assert.Null(spike.Destination);
        Assert.Equal(24*MiB,spike.Evidence["bytes_sent"]!.GetValue<long>());
        Assert.True(spike.Evidence["z_score"]!.GetValue<double>()>6);
        Assert.Contains(result,s=>s.Detector=="upload_burst");
        Assert.Contains(result,s=>s.Detector=="upload_pair");
        Assert.DoesNotContain(result,s=>s.Detector=="upload_single");
        Assert.Empty(new UploadDetector(new(()=>options)).Detect(new FakeWindow{Traffic=[F(End,100000)]},End,0));
    }
    [Fact] public async Task SingleUploadStagingAndMinuteDeltas()
    {
        options.LearningMode=false;
        await using(var pipeline=new EventPipeline(db,()=>options,engine,true))
        {
            await pipeline.WriteAsync(new(Start:new(@"C:\Tools\7z.exe",456,End-250000)));
            for(int i=0;i<5;i++)await pipeline.WriteAsync(new(Flow:F(End-240000+i*60000,11*MiB,200)));
        }
        var a=Assert.Single(engine.List());
        Assert.Contains("upload_single",a.Detectors);
        Assert.Contains("upload_ratio",a.Detectors);
        Assert.Equal("7z",a.Evidence["upload_single"]!["staging_process"]!.ToString());
        Assert.Equal(55*MiB,db.Transfers(End-H,End).Sum(x=>x.Sent));
        Assert.Equal(55*MiB,Assert.Single(db.Flows(0,End)).Sent);
    }
    [Fact] public void LongInteractiveFlowAndBusyControl()
    {
        var f=F(End-13*H) with{LastMs=End,SmallTurns=6};
        var data=new FakeWindow{Traffic=[f,f with{Sent=200*MiB},F(End-H) with{LastMs=End}]};
        var result=Assert.Single(new LongFlowDetector(Policy()).Detect(data,End,End-60000));
        Assert.Equal(40,result.Weight);
        Assert.True(result.Evidence["interactive"]!.GetValue<bool>());
        var tracker=new FlowTracker();
        for(int i=0;i<10;i++)tracker.Ingest(F(End+i,300*(i%2),300*(1-i%2)),options.Storage);
        Assert.Equal(9,Assert.Single(tracker.Dirty).Snapshot.SmallTurns);
    }
    [Fact] public void SlidingWindowsCoverDistinctTargetsAndLateFailures()
    {
        var detector=new FanoutDetector(Policy());
        var ports=Enumerable.Range(0,15).SelectMany(i=>detector.Evaluate(F(End+i,port:2000+i))).ToList();
        Assert.Equal("port_scan",Assert.Single(ports).Detector);
        Assert.Empty(detector.Evaluate(F(End+62000,port:4567)));
        var sweep=Enumerable.Range(1,30).SelectMany(i=>detector.Evaluate(F(End+i,ip:"10.0.0."+i,port:445) with{Internal=true})).ToList();
        Assert.Equal(55,Assert.Single(sweep).Weight);
        var targets=Enumerable.Range(1,100).Select(i=>F(End+i,ip:"192.0.2."+i,port:8000+i) with{FlowId=i}).ToArray();
        detector=new FanoutDetector(Policy());
        Assert.Empty(targets.SelectMany(detector.Evaluate));
        var spray=targets.Take(70).SelectMany(f=>detector.Evaluate(f with{Existing=true,Closed=true,ShortFailed=true,LastMs=End+200})).ToArray();
        var hit=Assert.Single(spray);
        Assert.Equal("spray",hit.Detector);
        Assert.Equal(.7,hit.Evidence["failure_ratio"]!.GetValue<double>(),5);
        Assert.Equal(20,hit.Evidence["targets"]!.AsArray().Count);
    }
    [Fact] public void InternalClientLearnsPeersAndNeverProcessesInbound()
    {
        var expected=new ProcessContext(@"C:\Windows\System32\mstsc.exe",Signature:"Valid");
        var f=F(End,ip:"10.0.0.24",port:3389,p:expected) with{Internal=true};
        var monitor=new LateralDetector(Policy());
        var signal=Assert.Single(monitor.Evaluate(f));
        Assert.Equal(10,signal.Weight);
        Assert.True(signal.Baseline);
        Assert.Empty(new LateralDetector(Policy()).Evaluate(f));
        Assert.Empty(monitor.Evaluate(f with{Inbound=true,Process=Temp}));
        Assert.Equal(55,Assert.Single(monitor.Evaluate(f with{Process=Temp})).Weight);
        Assert.Equal(40,Assert.Single(monitor.Evaluate(f with{Process=Synthetic.App})).Weight);
    }
    static string LabelAt(int i)=>"abcdefghijklmnopqrstuv0123456789"+i.ToString("D4");
    [Fact] public void TunnelSignalsNeedMoreThanRecordType()
    {
        long end=End+45*60000;
        var rows=Enumerable.Range(0,210).Select(i=>Q(End+i*12000,LabelAt(i)+".test.example","NOERROR",16)).ToArray();
        var detector=new TunnelDetector(Policy());
        var hit=Assert.Single(detector.Detect(rows,new FakeWindow(),end,0));
        Assert.Equal(75,hit.Weight);
        Assert.Equal(5,hit.Evidence["suspicion_score"]!.GetValue<int>());
        Assert.Equal(10,hit.Evidence["samples"]!.AsArray().Count);
        Assert.Empty(detector.Detect([Q(end,"text.test.example",type:16)],new FakeWindow(),end,0));
        var browser=rows.Select(d=>d with{Process=Chrome});
        Assert.Equal(45,Assert.Single(detector.Detect(browser,new FakeWindow(),end,0)).Weight);
    }
    [Fact] public void DgaFailureEntropyDictionaryAndHistory()
    {
        var detector=new DgaDetector(Policy());
        var random=Enumerable.Range(0,25).Select(i=>Q(End-i*1000,LabelAt(i)+".test","NXDOMAIN")).ToList();
        var hit=detector.Detect(random,new FakeWindow(),End,0).ToArray();
        Assert.Contains(hit,s=>s.Detector=="dns_nxdomain");
        Assert.Contains(hit,s=>s.Detector=="dns_random");
        var words="network market summer spring winter autumn river garden sunset sunrise".Split(' ')
            .Select((w,i)=>Q(End-i*5000,w+"mountaincity.test","NXDOMAIN")).ToList();
        Assert.Contains(detector.Detect(words,new FakeWindow(),End,0),x=>x.Detector=="dns_words");
        var control=Enumerable.Range(0,100).Select(i=>Q(End-i*1000,$"site{i}.test",i<20?"NXDOMAIN":"NOERROR"));
        Assert.Empty(detector.Detect(control,new FakeWindow(),End,0));
        var language=new BigramModel();
        foreach(var name in new[]{"shared","sharing","shares","share"})language.Add(name);
        Assert.True(language.Likelihood("hprtwkf")<language.Likelihood("share"));
    }
    [Fact] public void FluxRequiresNetworkDiversityAndCorroboration()
    {
        var d=new FluxDetector(Policy());
        var rows=Enumerable.Range(1,10).Select(i=>Q(End-i*10000,"cdn.test.example",ips:["192.0.2."+i],ttl:60)).ToArray();
        Assert.Empty(d.Detect(rows,End,0,[]));
        for(int i=1;i<=10;i++)db.UpsertGeo("192.0.2."+i,"US","USA","Sample",65000+i%3);
        var hit=Assert.Single(d.Detect(rows,End,0,[]));
        Assert.Equal(30,hit.Weight);
        Assert.Equal(10,hit.Evidence["addresses"]!.AsArray().Count);
        Assert.Equal(60,Assert.Single(d.Detect(rows,End,0,[Signal.From(F(End,host:"cdn.test.example"),"other",50,"sample",new())])).Weight);
        Assert.Empty(d.Detect(rows[..9],End,0,[]));
    }
    [Fact] public void ResolverUsesConfiguredSnapshotAndBrowserClassification()
    {
        var detector=new ResolverDetector(Policy(),true);
        var dns=F(End,port:53) with{Protocol="UDP"};
        Assert.Empty(detector.Evaluate(dns));
        options.Behaviour.Resolver.Configured=[dns.RemoteIp];
        Assert.Empty(detector.Evaluate(dns));
        Assert.Equal("dns_rogue",Assert.Single(detector.Evaluate(dns with{RemoteIp="192.0.2.5"})).Detector);
        Assert.Equal("dns_dot",Assert.Single(detector.Evaluate(F(End,port:853))).Detector);
        Assert.Equal(35,Assert.Single(detector.Evaluate(F(End,host:"dns.google"))).Weight);
        Assert.Equal(5,Assert.Single(detector.Evaluate(F(End,host:"dns.google",p:Chrome))).Weight);
        Assert.Empty(detector.Evaluate(F(End,host:"dns.google.example")));
    }
    [Fact] public void BehaviourValidationAndFeatureSwitches()
    {
        Assert.Null(options.Behaviour.Validate());
        options.Behaviour.Beacon.Buckets=0;
        Assert.NotNull(options.Behaviour.Validate());
        options.Behaviour=new(){Enabled=false};
        var data=new FakeWindow{Traffic=Rhythm(.2).ToList()};
        Assert.Empty(new BehaviourBatch(Policy()).Run(End,data));
        Assert.Empty(new ResolverDetector(Policy(),true).Evaluate(F(End,port:853)));
    }
}
