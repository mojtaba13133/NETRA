using System.IO;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Export;
using NetWatch.Monitoring;
using NetWatch.Response;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    sealed class Rules : IRuleStore
    {
        public readonly HashSet<string> Names=[];
        public bool Fail;
        public void Add(string name,string? app,string? ips,bool inbound)
        {
            if(Fail&&!inbound)throw new IOException();
            Names.Add(name);
        }
        public bool Exists(string name)=>Names.Contains(name);
        public void Remove(string name)=>Names.Remove(name);
    }

    [Fact] public void TimedRulesExpireAndSurviveRestart()
    {
        var fw=new Rules();
        var blocks=new TimedBlocks(db,fw);
        blocks.Create("ip","192.0.2.1",[],900000,false,"test",42,now,1);
        Assert.Equal(2,fw.Names.Count);
        blocks=new TimedBlocks(db,fw);
        blocks.Sweep(now+899999,1);
        Assert.Equal(42,Assert.Single(blocks.List()).AlertId);
        blocks.Sweep(now+900000,1);
        Assert.Empty(fw.Names);
        blocks.Create("ip","192.0.2.2",[],null,true,"reboot",null,now,1);
        blocks.Sweep(now+900000,1000);
        Assert.Single(blocks.List());
        blocks.Sweep(now+900000,80000);
        Assert.Empty(fw.Names);
        Assert.Empty(blocks.List());
    }
    [Fact] public void PartialAndManualFirewallChanges()
    {
        var fw=new Rules{Fail=true};
        var blocks=new TimedBlocks(db,fw);
        Assert.Throws<IOException>(()=>blocks.Create("ip","192.0.2.1",[],100,false,"test",null,now,1));
        Assert.Empty(fw.Names);
        fw.Fail=false;
        db.StoreEvents([Flow(Temp,"example.test")],[]);
        var name=blocks.Create("domain","example.test",blocks.Snapshot("example.test"),null,false,"test",null,now,1);
        fw.Names.Remove(name+"_in");
        blocks.Sweep(now,1);
        Assert.Empty(fw.Names);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT COUNT(*) FROM config_audit WHERE action LIKE '%outside%'"));
        Assert.Throws<InvalidDataException>(()=>blocks.Remove("unrelated"));
    }
    sealed class FakeSender : ISender
    {
        public bool Offline=true;
        public readonly List<Envelope> Items=[];
        public Task Send(Envelope item,ExportSettings settings,string token,CancellationToken cancel)
        {
            if(Offline)throw new IOException();
            Items.Add(item);
            return Task.CompletedTask;
        }
    }

    [Fact] public async Task DurableDelivery()
    {
        options.LearningMode=false;
        var s=new Settings{Detectors=options};
        var fake=new FakeSender();
        engine.Submit(S("local",50));
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT COUNT(*) FROM export_queue"));
        options.Export.File=true;
        var alert=engine.Submit(S("test",85) with {Family="process_context"})!;
        using(var delivery=new Delivery(db,()=>s,fake))await delivery.Drain(now);
        Assert.Equal(1,c.Number("SELECT attempts FROM export_queue"));
        fake.Offline=false;
        using var restarted=new Delivery(db,()=>s,fake);
        await restarted.Drain(now+2000);
        Assert.Empty(fake.Items);
        await restarted.Drain(now+6000);
        var item=Assert.Single(fake.Items);
        using var doc=JsonDocument.Parse(item.Body);
        foreach(var key in new[]{"schema","time","host","id","title","status","severity","score","process","destination","detector","attack","evidence","reasons","references"})
            Assert.True(doc.RootElement.TryGetProperty(key,out _),key);
        Assert.Equal(alert.Json(),item.Body);
        Assert.Equal(0,c.Number("SELECT bytes FROM export_size"));
        engine.Respond(alert,"Confirmed","reviewed");
        Assert.Equal(1,c.Number("SELECT COUNT(*) FROM export_queue"));
        Delivery.Queue(c,options.Export,"{}",limit:4);
        Assert.Equal(2,c.Number("SELECT bytes FROM export_size"));
        Assert.Equal(1,c.Number("SELECT COUNT(*) FROM health_log WHERE message LIKE '%oldest%'"));
    }

    [Fact] public async Task LocalRotationAndSyslog()
    {
        var sender=new Sender(folder);
        var o=new ExportSettings{File=true,RotateMB=1};
        options.LearningMode=false;
        engine.Submit(S("local",40));
        var eventJson=engine.Submit(S("abc",86) with {Family="process_context"})!.Json();
        var row=new Envelope(2,"file",eventJson,"alert",0);
        await sender.Send(row,o,"",default);
        var file=Assert.Single(Directory.GetFiles(folder,"*.jsonl"));
        Assert.Equal(eventJson,Assert.Single(File.ReadAllLines(file)));
        using(var fs=File.OpenWrite(file))fs.SetLength(1048576);
        await sender.Send(row,o,"",default);
        Assert.Equal(2,Directory.GetFiles(folder,"*.jsonl").Length);
        Assert.StartsWith("<130>1 ",Sender.Syslog(row,false));
        Assert.Contains("CEF:0|NetWatch",Sender.Syslog(row,true));
        Assert.Throws<ArgumentException>(()=>new ExportSettings{Splunk=true,Url="http://example.test"}.Validate("dummy"));
    }
    [Fact] public async Task RollupsAreOptionalAndIdempotent()
    {
        var fake=new FakeSender{Offline=false};
        var settings=new Settings();
        var o=settings.Detectors.Export;
        o.File=true;
        using var delivery=new Delivery(db,()=>settings,fake);
        var f=Flow(Temp) with {TimeMs=now-now%3600000-1};
        db.StoreEvents([f,f],[]);
        await delivery.Drain(now);
        Assert.Empty(fake.Items);
        o.Flows=true;
        await delivery.Drain(now);
        await delivery.Drain(now);
        Assert.Equal(2,JsonDocument.Parse(Assert.Single(fake.Items).Body).RootElement.GetProperty("observations").GetInt32());
    }
    [Fact] public void HealthThresholds()
    {
        Assert.True(CollectorHealth.RequiresRestart(false,true));
        Assert.False(CollectorHealth.RequiresRestart(true,true));
        Assert.False(CollectorHealth.LossWarning(options,1));
        Assert.True(CollectorHealth.LossWarning(options,1.1));
        Assert.False(CollectorHealth.SilenceWarning(options,120000,0));
        Assert.True(CollectorHealth.SilenceWarning(options,120000,15));
        Assert.False(CollectorHealth.SilenceWarning(options,119999,15));
    }
    [Fact] public void AuditProtectsSecrets()
    {
        const string dummy="unit-credential-123";
        var s=new Settings{HecToken=dummy,VirusTotalApiKey=dummy,IpDbApiKey=dummy,AbuseIpDbApiKey=dummy};
        var path=Path.Combine(folder,"settings.json");
        var store=new SettingsStore(path);
        store.Save(s);
        Assert.DoesNotContain(dummy,File.ReadAllText(path));
        Assert.DoesNotContain(dummy,JsonSerializer.Serialize(App.Snapshot(s)));
        Assert.Equal(dummy,new SettingsStore(path).Current.HecToken);
        Assert.Equal("Critical",engine.Submit(CollectorHealth.Finding(options,"session_stopped","Stopped",0))!.Severity);
        options.Enabled=false;
        Assert.Null(engine.Submit(CollectorHealth.Finding(options,"lost","Loss",10)));
    }
    [Fact] public async Task InternalTrafficPipeline()
    {
        await using(var pipeline=new EventPipeline(db,()=>options,engine,true))
        {
            await pipeline.WriteAsync(new(Flow:Flow(Temp) with{RemoteIp="192.168.1.20",Port=445}));
            await pipeline.WriteAsync(new(Flow:Flow(Temp) with{RemoteIp="127.0.0.1"}));
        }
        Assert.True(Assert.Single(db.Flows(0,long.MaxValue)).Internal);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT COUNT(*) FROM flow_events WHERE is_internal=1 AND remote_port=445"));
        var lateral=Assert.Single(engine.List());
        Assert.Equal("lateral",lateral.Detectors);
        Assert.True(lateral.Learning);
        Assert.Empty(engine.Page(now,0,0,long.MaxValue));
    }
}
