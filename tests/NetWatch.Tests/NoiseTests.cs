using System.IO;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    const long Day=86400000;
    const string GitHubHost="raw.githubusercontent.com";
    FlowEvent Vendor(int i,long time)
    {
        (string path,string host,string signer)[] entries=[
            (@"C:\Windows\System32\svchost.exe","ctldl.windowsupdate.com","Microsoft Windows"),
            (@"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE","login.microsoftonline.com","Microsoft Corporation"),
            (@"C:\Program Files\GitHub CLI\gh.exe",GitHubHost,@"CN=""GitHub, Inc."", O=GitHub"),
            (@"C:\Program Files\OpenAI\ChatGPT.exe","api.openai.com","OpenAI, LLC"),
            (@"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe","msedge.api.cdp.microsoft.com","Microsoft Corporation"),
            (@"C:\Program Files\Windows Defender\MsMpEng.exe","wdcp.microsoft.com","Microsoft Corporation")
        ];
        var (p,domain,signer)=entries[i];
        return new(time,new(p,100+i,now-30000,Signature:"Valid",Signer:signer),"192.0.2."+(i+1),443,Domain:domain,Sent:200);
    }
    static DnsEvent Answer(FlowEvent f)=>new(f.TimeMs-1000,f.Process,f.Domain!,1,"NOERROR",[f.RemoteIp]);
    static Signal Noise(FlowEvent f)=>Signal.From(f,"first_seen",50,"New",new(),baseline:true);

    [Fact] public async Task SevenDaysDefaultReviewAndFollowingWeekStayQuiet()
    {
        options.QuietStart=options.QuietEnd;
        int interruptions=0;
        engine.Changed+=(_,n)=>{if(n)interruptions++;};
        async Task Week(int first)
        {
            await using var runner=new EventPipeline(db,()=>options,engine,true);
            for(int d=first;d<first+7;d++)for(int i=0;i<6;i++)
            {
                var f=Vendor(i,now+d*Day+2000+i*100);
                await runner.WriteAsync(new(Dns:Answer(f)));
                await runner.WriteAsync(new(Flow:f));
            }
        }
        engine.State(now);
        await Week(0);
        var review=engine.Review(now+7*Day);
        Assert.True(review.Window.Pending);
        Assert.Equal(42,review.Flows);
        Assert.Equal(6,review.Automatic);
        Assert.All(review.Pairs,p=>Assert.Equal("trusted",p.Choice));
        var preview=engine.Preview(review,100,null);
        Assert.Equal(0,preview.Alerts);
        engine.Finish(now+7*Day,review.Pairs.Select(p=>p.Decision(null)!));
        await Week(7);
        Assert.DoesNotContain(engine.List(),a=>!a.Learning && a.Tier>=2);
        Assert.InRange(interruptions,0,5);
    }

    [Fact] public void GitHubTrustNeverTransfersToUnsignedTempImage()
    {
        options.LearningMode=false;
        var signed=Vendor(2,now);
        var suspect=signed with{Process=new(@"C:\Temp\x.exe",333,now-5000,Signature:"Unsigned")};
        db.StoreEvents([signed,suspect],[Answer(signed),Answer(suspect)]);
        engine.Trust.SaveAll([new(signed.Process.ImageKey,GitHubHost,"trusted","github")],"wizard",now);
        Assert.Null(engine.Submit(Noise(signed)));
        var shared=engine.Submit(SharedService.SignalFor(suspect,options))!;
        Assert.Equal(10,shared.Score);
        foreach(var hit in new ProcessRules(()=>options).Evaluate(suspect))engine.Submit(hit);
        var alert=engine.Submit(Signal.From(suspect,"beacon",78,"Repeated intervals",new(){["interval"]=60},true))!;
        Assert.Equal(2,alert.Tier);
        Assert.Contains("behaviour",alert.Families);
        Assert.Contains("process_context",alert.Families);
        Assert.Contains("T1102",alert.AttackIds);
    }

    [Fact] public void OnlyVerifiablePreliminaryEvidenceDuringLearning()
    {
        int count=0;
        options.Export.File=true;
        engine.Changed+=(_,n)=>{if(n)count++;};
        var s=S("beacon",80) with{Baseline=true};
        var observation=engine.Submit(s)!;
        Assert.True(observation.Learning);
        Assert.False(observation.Preliminary);
        Assert.Equal("Medium",observation.Severity);
        Assert.Null(engine.Preliminary(now));
        var fact=engine.Submit(S("ioc",100) with {Ioc=true,Evidence=new(){["source"]="fixture",["date"]="2026-01-01"}})!;
        Assert.Equal(3,fact.Tier);
        Assert.True(fact.Preliminary);
        Assert.NotNull(engine.Preliminary(now));
        options.PreliminaryBanner=false;
        Assert.Null(engine.Preliminary(now));
        Assert.Empty(engine.Page(now,0,0,long.MaxValue));
        Assert.Single(engine.Page(now,2,0,long.MaxValue));
        Assert.Equal(0,count);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM export_queue"));
        Assert.Equal(0,c.Number("SELECT count(*) FROM interruptions"));
        Assert.Null(engine.Digest(now,true));
    }

    [Fact] public async Task PoisoningExcludedAndDecisionsRequireExactHash()
    {
        engine.State(now);
        var p=new ProcessContext(@"C:\Temp\x.exe",222,now-5000,new string('A',64),Signature:"Unsigned");
        await Play(Enumerable.Range(0,15).Select(i=>Packet(i*60000,tx:22,local:5000+i) with{Process=p}).ToArray());
        var review=engine.Review(now+7*Day);
        var item=Assert.Single(review.Pairs);
        Assert.True(item.NeedsReview);
        Assert.Equal(60,item.Interval);
        Assert.Null(item.Choice);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT needs_review FROM seen_pairs WHERE image_key=$p0",p.ImageKey));
        item.Choice="trusted";
        var d=item.Decision(now+9*Day)!;
        Assert.Equal(p.Sha256,d.Hash);
        engine.Finish(now+7*Day,[d]);
        var signal=Signal.From(item.Flow with{TimeMs=now+8*Day},"beacon",70,"Timing",new());
        Assert.Null(engine.Submit(signal));
        Assert.NotNull(engine.Submit(signal with{Process=p with{Sha256=new string('B',64)}}));
        Assert.True(engine.State(now+8*Day).Ramping(now+8*Day));
        Assert.False(engine.State(now+10*Day).Ramping(now+10*Day));
    }

    [Fact] public void PreviewMatchesNonzeroFollowingWeek()
    {
        options.QuietStart=options.QuietEnd;
        engine.State(now);
        var events=Enumerable.Range(0,7).Select(i=>new FlowEvent(now+i*Day+9000,
            new(@"C:\Temp\svchost.exe",200+i,now-10000,Signature:"Unsigned"),"192.0.2.120",443,Domain:$"site-{i}.example")).ToList();
        var rules=new ProcessRules(()=>options);
        var baseline=new FirstSeenDetector(()=>options);
        void PlayRules(IEnumerable<FlowEvent> records)
        {
            foreach(var f in db.StoreEvents(records,[]))
                foreach(var s in rules.Evaluate(f).Concat(baseline.Evaluate(f)))engine.Submit(s);
        }
        PlayRules(events);
        var review=engine.Review(now+7*Day);
        var projection=engine.Preview(review,100,null);
        Assert.Equal(7,projection.Alerts);
        engine.Finish(now+7*Day,[],true);
        PlayRules(events.Select(f=>f with{TimeMs=f.TimeMs+7*Day}));
        int actual=engine.List().Count(a=>!a.Learning && a.Tier>=2);
        Assert.InRange((double)actual/projection.Alerts,.9,1.1);
        Assert.Empty(Directory.GetFiles(folder,"preview-*"));
    }

    [Fact] public void CatalogRequiresExactQueryGenerationAnswerNameAndPort()
    {
        var f=Vendor(0,now);
        using var c=db.Open();
        Assert.True(engine.Trust.Active.Entries.Length>=6);
        string Check(FlowEvent flow)=>engine.Trust.Evaluate(c,Noise(flow)).Action;
        Assert.Equal("None",Check(f));
        db.StoreEvents([],[Answer(f)]);
        Assert.Equal("Skip",Check(f));
        Assert.Equal("None",Check(f with{Domain=null}));
        Assert.Equal("None",Check(f with{Port=8080}));
        Assert.Equal("None",Check(f with{Process=f.Process with{CreatedMs=now-3000}}));
        Assert.Equal("Skip",Check(f with{Process=f.Process with{Signer="Not Microsoft Windows"}}));
        Assert.Equal("Skip",Check(f with{Process=f.Process with{Signature="Unknown"}}));
        var unknown = f with {Process=f.Process with{Signature="Unknown"}};
        Assert.Equal(1d,engine.Trust.Evaluate(c,Signal.From(unknown,"beacon",80,"Timing",new())).Factor);
        Assert.Equal("None",Check(f with{RemoteIp="192.0.2.222"}));
        Assert.Equal("None",Check(f with{TimeMs=now+3600000}));
        Assert.Equal("None",Check(f with{Domain=f.Domain+".invalid"}));
        Assert.Equal(.3,engine.Trust.Evaluate(c,Signal.From(f,"beacon",80,"Timing",new())).Factor);
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(f) with{Ioc=true}).Action);
        options.TrustCatalog=false;
        Assert.Equal("None",Check(f));
    }

    [Fact] public void TenThousandSuppressionsAggregateIntoOneRow()
    {
        var s=Noise(Vendor(2,now));
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        for(int i=0;i<10000;i++)TrustService.Count(c,s,"catalog:github");
        tx.Commit();
        Assert.Equal(1,c.Number("SELECT count(*) FROM suppressed_log"));
        Assert.Equal(10000,c.Number("SELECT sum(count) FROM suppressed_log"));
        Assert.Equal(0,c.Number("SELECT count(*) FROM alert_signals"));
    }

    [Fact] public void BudgetDigestAndOverflowSurviveRestart()
    {
        options.LearningMode=false;
        options.QuietStart=options.QuietEnd;
        options.DigestHour=0;
        int count=0;
        engine.Changed+=(_,n)=>{if(n)count++;};
        for(int i=0;i<26;i++)
        {
            var a=S("R-PATH",90) with{Destination=$"review{i}.example"};
            Assert.Equal(1,engine.Submit(a)!.Tier);
            if(i<5)engine.Submit(S("beacon",80) with{Destination=a.Destination});
        }
        Assert.Equal(5,count);
        Assert.Equal(20,engine.Page(now,1,0,long.MaxValue).Count);
        Assert.Equal(21,engine.Page(now,4,0,long.MaxValue).Count);
        Assert.Contains("1 more",engine.Digest(now));
        var restarted=new AlertEngine(db,()=>options);
        Assert.Null(restarted.Digest(now,true));
        Assert.NotNull(restarted.Digest(now+Day,true));
        Assert.Null(restarted.Digest(now+Day,true));
        options.DoNotDisturb=true;
        Assert.Null(restarted.Digest(now+2*Day,true));
    }
    [Fact] public void ProfileAuditRevokeExpiryAndCatalogIntegrity()
    {
        options.LearningMode=false;
        var f=Vendor(1,now);
        var d=new TrustDecision(f.Process.ImageKey,f.Domain!,"trusted",Expires:now+1000);
        engine.Trust.SaveAll([d],"wizard",now);
        var initial=Assert.Single(engine.Trust.Profile(now));
        var profile=JsonSerializer.Deserialize<TrustDecision[]>(JsonSerializer.Serialize(engine.Trust.Profile(now)))!;
        Assert.Null(engine.Submit(Noise(f)));
        engine.Trust.Revoke(initial.Id,now);
        Assert.NotNull(engine.Submit(Noise(f)));
        engine.Trust.SaveAll(profile,"import",now);
        Assert.Single(engine.Trust.Profile(now));
        Assert.Empty(engine.Trust.Profile(now+1001));
        using var c=db.Open();
        Assert.Equal(3,c.Number("SELECT count(*) FROM config_audit"));
        var dir=Path.Combine(AppContext.BaseDirectory,"trust");
        engine.Trust.ImportCatalog(dir);
        foreach(var name in new[]{"catalog.json","manifest.sig","manifest.json"})File.Copy(Path.Combine(dir,name),Path.Combine(folder,name));
        File.AppendAllText(Path.Combine(folder,"catalog.json")," ");
        Assert.Throws<InvalidDataException>(()=>engine.Trust.ImportCatalog(folder));
        Assert.True(engine.Trust.Active.Version>=1);
    }
    [Fact] public void LearningControlsAndEvidenceThresholds()
    {
        options.LearningDays=1;
        Assert.Equal(3,engine.LearningLeft(now));
        engine.ChangeLearning(now,2);
        Assert.Equal(5,engine.LearningLeft(now));
        engine.ChangeLearning(now+Day,0);
        Assert.True(engine.State(now+Day).Pending);
        engine.Finish(now+Day,[],true);
        var low=engine.Submit(S("vt_destination",80,Day) with{Evidence=new(){["malicious"]=5}})!;
        Assert.Equal(1,low.Tier);
        Assert.Equal("Medium",low.Severity);
        Assert.Empty(engine.Page(now+Day,1,0,long.MaxValue));
        var hit=engine.Submit(S("vt_destination",80,Day+1) with{Evidence=new(){["malicious"]=6}})!;
        Assert.Equal(3,hit.Tier);
        Assert.Equal(3,engine.Submit(S("vt_hash",50,Day+2) with{Destination="file.example",Evidence=new(){["malicious"]=3}})!.Tier);
        engine.Reset(now+3*Day);
        Assert.Equal(3,engine.LearningLeft(now+3*Day));
    }

    [Fact] public void LearningSkipsFirstSeenAndRarityWhileRecordingObservations()
    {
        engine.State(now);
        var f=Vendor(0,now);
        db.StoreEvents([f],[Answer(f)]);
        var row=engine.Submit(Noise(f));
        Assert.Null(row);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT count(*) FROM seen_pairs"));
        Assert.Equal(1,c.Number("SELECT sum(count) FROM suppressed_log"));
        Assert.Empty(engine.List());
        var flagged=f with{Process=f.Process with{Path=@"C:\Temp\svchost.exe",Signature="Unsigned",Signer=null}};
        var rules=new ProcessRules(()=>options);
        var masq=rules.Evaluate(flagged).Single(s=>s.Detector=="R-MASQ");
        Assert.Equal(3,engine.Submit(masq)!.Tier);
        var partial=flagged with{Process=flagged.Process with{Signature="Unknown"}};
        Assert.False(EvidencePolicy.External(rules.Evaluate(partial).Single(s=>s.Detector=="R-MASQ"),options));
        var correct=f with{Process=f.Process with{CommandLine="svchost.exe"}};
        Assert.False(EvidencePolicy.External(rules.Evaluate(correct).Single(s=>s.Detector=="R-MASQ"),options));
    }

    [Fact] public void HealthRotationHintsAndPaging()
    {
        db.Logging=()=>options;
        options.AppLogKiB=1;
        options.LogLevel=2;
        db.Health("info","skip local file");
        Assert.False(File.Exists(Path.Combine(folder,"health.log")));
        for(int i=0;i<30;i++)db.Health("warning",new string('x',100));
        Assert.Equal(2,Directory.GetFiles(folder,"health.log*").Length);
        Assert.All(Directory.GetFiles(folder,"health.log*"),f=>Assert.InRange(new FileInfo(f).Length,1,1024));
        options.LearningMode=false;
        for(int i=0;i<108;i++)
        {
            var a=engine.Submit(S("rules",20) with{Destination=$"review{i}.example"})!;
            if(i<80)engine.Respond(a,"FalsePositive","expected",new(a.Process.ImageKey,a.Destination,null,null,"expected"));
        }
        Assert.Equal(101,engine.Page(now,3,0,long.MaxValue).Count);
        Assert.Equal(8,engine.Page(now,3,0,long.MaxValue,1).Count);
        Assert.Single(engine.Page(now,3,0,long.MaxValue,search:"review107.example"));
        Assert.Contains("80 of 108",engine.Digest(now));
    }
    [Fact] public void QuietHoursAndDisabledPolicy()
    {
        options.LearningMode=false;
        options.DigestHour=0;
        options.QuietStart=DateTimeOffset.FromUnixTimeMilliseconds(now).LocalDateTime.Hour;
        options.QuietEnd=(options.QuietStart+1)%24;
        Assert.Null(engine.Digest(now,true));
        options.QuietEnd=options.QuietStart;
        options.DailyDigest=false;
        Assert.Null(engine.Digest(now,true));
        options.DailyDigest=true;
        Assert.NotNull(engine.Digest(now,true));
        options.LearningMode=true;
        options.ReviewWizard=false;
        engine.Reset(now);
        var state=engine.State(now+7*Day);
        Assert.True(state.Ramping(now+7*Day));
        Assert.False(state.Pending);
    }
}
