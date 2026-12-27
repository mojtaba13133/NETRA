using System.IO;
using System.Net;
using System.Text.Json;
using NetWatch.Alerts;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;
using NetWatch.Models;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    static readonly ProcessContext Chrome=new(@"C:\Program Files\Chrome\chrome.exe",Signature:"Valid",Thumbprint:"signed");
    static readonly ProcessContext Temp=new(@"C:\Temp\x.exe",Sha256:new string('A',64),Signature:"Unsigned");
    FlowEvent Flow(ProcessContext p,string? name=null,int day=0)=>new(now+day*86400000L,p,"192.0.2.1",443,Domain:name,Sent:1);

    [Fact] public void ParentCannotBeReused()
    {
        var p=new ProcessContext("powershell.exe",55,100,ParentPid:7);
        Assert.True(ProcessContextEnricher.Link(p,new("cmd.exe",7,101)).ParentUnverified);
        Assert.True(ProcessContextEnricher.Link(p,new("cmd.exe",11,20)).ParentUnverified);
        Assert.Equal("cmd.exe",ProcessContextEnricher.Link(p,new("cmd.exe",7,98)).Parent);
        var context=new ProcessContextEnricher(()=>options);
        context.Start(p with{Pid=999999,CommandLine="short"});
        var info=context.Resolve(new("Unknown",999999),101);
        context.Stop(999999,103);
        context.Start(new("later.exe",999999,104));
        Assert.Equal("short",context.Resolve(new("Unknown",999999),102).CommandLine);
        Assert.Equal("later.exe",context.Resolve(new("Unknown",999999),105).Path);
        Assert.Equal("short",info.CommandLine);
        Assert.DoesNotContain("private",ProcessContextEnricher.Sanitize("--token=private"));
    }

    [Fact] public void WindowsTrust()
    {
        var trust=SignatureVerifier.Check(Path.Combine(Environment.SystemDirectory,"svchost.exe"));
        Assert.Equal("Valid",trust.Status);
        Assert.Contains("Microsoft",trust.Signer);
        Assert.Equal("catalog",trust.Source);
        var file=Path.Combine(folder,"unsigned.exe");
        File.WriteAllText(file,"not a PE file");
        Assert.NotEqual("Valid",SignatureVerifier.Check(file).Status);
    }

    [Fact] public async Task SimulatedWeekReplay()
    {
        var path=Path.Combine(folder,"week.jsonl");
        File.WriteAllLines(path,Enumerable.Range(0,8).Select(i=>Flow(Chrome,"day"+i+".example",i))
            .Append(Flow(Temp,day:8)).Select(f=>JsonSerializer.Serialize(new RawEvent(Flow:f))));
        var output=await Replay.Run(path);
        using var doc=JsonDocument.Parse(Assert.Single(File.ReadAllLines(Path.Combine(output,"alerts.jsonl"))));
        Assert.True(doc.RootElement.GetProperty("score").GetInt32()>=50);
        Assert.False(doc.RootElement.GetProperty("evidence").GetProperty("first_seen").GetProperty("learning").GetBoolean());
    }

    [Fact] public void RulesCombineWithRealBaseline()
    {
        var rules=new ProcessRules(()=>options);
        var baseline=new FirstSeenDetector(()=>options);
        engine.LearningLeft(now);
        var browser=db.StoreEvents(Enumerable.Range(0,8).Select(i=>Flow(Chrome,"web"+i+".example",i)),[]);
        Assert.Empty(browser.SelectMany(f=>rules.Evaluate(f).Concat(baseline.Evaluate(f))));
        var f=db.StoreEvents([Flow(Temp,day:8)],[]).Single();
        foreach(var signal in rules.Evaluate(f).Concat(baseline.Evaluate(f)))engine.Submit(signal);
        var result=Assert.Single(engine.List());
        Assert.True(result.Score>=50);
        Assert.NotEmpty(result.References);
        Assert.Contains("R-MASQ",rules.Evaluate(f with{Process=Temp with{Path=@"C:\Temp\svchost.exe",OriginalFilename="notepad.exe"}}).Select(x=>x.Detector));
        Assert.Empty(rules.Evaluate(f with{Internal=true}));
        options.ProcessRules=false;
        Assert.Empty(rules.Evaluate(f));
    }

    [Fact] public void RareDestinationAndBinaryChange()
    {
        var rules=new ProcessRules(()=>options);
        var baseline=new FirstSeenDetector(()=>options);
        var p=Chrome with{Path=@"C:\Windows\System32\certutil.exe",Sha256="a"};
        var seen=db.StoreEvents([Flow(p,"known.example"),Flow(p,"known.example",1)],[]).Last();
        Assert.Equal(15,Assert.Single(rules.Evaluate(seen)).Weight);
        var f=db.StoreEvents([Flow(p with{CommandLine="certutil -urlcache"},"new.example",8)],[]).Single();
        Assert.True(AlertEngine.Score(rules.Evaluate(f).Concat(baseline.Evaluate(f)).Select(x=>x.Weight))>=55);
        var changed=db.StoreEvents([Flow(Temp with{Path=p.Path},"known.example",9)],[]).Single();
        Assert.Contains(baseline.Evaluate(changed),s=>s.Detector=="binary_changed" && s.Weight==45);
        engine.Reset(now);
        Assert.True(db.StoreEvents([Flow(p,"known.example")],[]).Single().Facts.FirstImage);
    }

    static ConnectionDelta Sample(string ip,string host,long bytes=15)=>new(){
        RemoteIp=ip,Domain=host,RemotePort=445,Protocol="TCP",ProcessPath=Chrome.Path,BytesReceived=bytes,
        FirstSeen=DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),LastSeen=DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")};

    [Fact] public void InternalStoredHiddenAndNeverLookedUp()
    {
        foreach(var ip in new[]{"192.168.1.20","100.64.0.1","172.16.0.1","fe80::a","fd00::1","10.0.0.4","169.254.1.1"})
            Assert.True(NetUtil.IsPrivate(IPAddress.Parse(ip)));
        foreach(var ip in new[]{"127.0.0.1","255.255.255.255","224.0.0.1","ff02::1"})
            Assert.False(NetUtil.IsSupportedPeer(IPAddress.Parse(ip)));
        db.UpsertSamples([Sample("192.168.1.20","lan.example")]);
        Assert.Empty(db.GetApps("2000","3000",[]));
        db.HideInternal=false;
        Assert.Single(db.GetApps("2000","3000",[]));
        Assert.Empty(db.GetCheckCandidates(5,[]));
        Assert.Empty(db.GetIpsMissingGeo(5));
    }

    [Fact] public void PriorityExpiryAndRequeue()
    {
        db.UpsertSamples([Sample("192.0.2.1","host.example"),Sample("192.0.2.2","cdn.example",99999999)]);
        db.StoreEvents([Flow(Temp,"host.example")],[]);
        db.AddToWhitelist(new(){Dest="host.example"});
        db.RecordChecked("host.example");
        Assert.Equal("cdn.example",Assert.Single(db.GetCheckCandidates(5,[])).Dest);
        engine.Submit(S("unusual",45));
        Assert.Equal("host.example",db.GetCheckCandidates(5,[]).First().Dest);
        var vt=new VirusTotalService(db,new SettingsStore(Path.Combine(folder,"none.json"))){Engine=engine};
        vt.Apply(new(){Item="host.example",Malicious=6,Total=80},false);
        Assert.Contains(engine.List(),a=>a.Score>=70);
        Assert.Equal(50,VirusTotalService.HashWeight(options,Flow(Temp),false,3));
        Assert.Equal(0,VirusTotalService.HashWeight(options,Flow(Temp),true,0));
        Assert.Equal(15,VirusTotalService.HashWeight(options,Flow(Temp with{FileCreatedMs=now-20}),true,0));
        db.AddToWhitelist(new(){Dest="cdn.example",LastChecked=DateTime.Now.AddDays(-15).ToString("yyyy-MM-dd HH:mm:ss")});
        Assert.Contains(db.GetCheckCandidates(5,[]),r=>r.Dest=="cdn.example");
    }
}
