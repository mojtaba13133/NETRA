using System.IO;
using System.Net;
using System.Net.Http;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using NetWatch.Enrich;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Fact] public async Task PhaseFiveRegistrationPrivacyBootstrapCacheAndExpiry()
    {
        var settings=new SettingsStore(Path.Combine(folder,"test.json"));
        var seen=new List<string>();
        var date=DateTimeOffset.FromUnixTimeMilliseconds(now).AddDays(-5).ToString("O");
        using var http=new HttpClient(new RankedServer(req=>{
            seen.Add(req.RequestUri!.ToString());
            return new(HttpStatusCode.OK){Content=new StringContent(seen.Count==1?
                """{"services":[[["com"],["http://example.test/","https://registry.example/rdap/"]]]}""":
                $$"""
                {"ldhName":"SAMPLE.COM","events":[{"eventAction":"registration","eventDate":"{{date}}"}],
                "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}
                """)};
        }));
        Task<DomainAge?> Run(string host)=>db.Ages.LookupAsync(host,settings,default,http);
        Assert.Null(await Run("sample.com"));
        settings.Current.Feeds.DomainAge=true;
        Assert.Null(await Run("sample.com"));
        settings.Current.EnableOnlineLookups=true;
        using var zip=ZipNames("1,popular.com\n");
        db.Popularity.Import(zip,1,null,default);
        settings.Current.Detectors.Behaviour.UsePopularityList=true;
        Assert.Null(await Run("abc.popular.com"));
        Assert.Null(await Run("private.local"));
        Assert.Empty(seen);
        var age=await Run("secret-label.sample.com");
        Assert.NotNull(age);
        Assert.Equal("Domain age: 5 days (registrar Example Registrar)",age.Label(now));
        Assert.Equal(age,await Run("second.sample.com"));
        Assert.Equal(["https://data.iana.org/rdap/dns.json","https://registry.example/rdap/domain/sample.com"],seen);
        Assert.Null(db.Ages.Cached("sample.com",age.Checked+30*Database.Day));
        var s=db.Ages.Evaluate(S("context",0),age,options)!;
        Assert.Null(engine.Submit(s));
        Assert.Empty(engine.List());
        options.LearningMode=false;
        var a=engine.Submit(s)!;
        Assert.Equal(0,a.Tier);Assert.Equal(25,a.Score);
        Assert.Contains("Example Registrar",a.Why);Assert.Contains("T1568.001",a.AttackIds);
        Assert.Equal(2,engine.Submit(S("R-PATH",30))!.Tier);
    }
    [Fact] public async Task PhaseFiveRegistryRateLimitsAreSilent()
    {
        int count=0;
        var settings=new SettingsStore(Path.Combine(folder,"test.json"));
        settings.Current.EnableOnlineLookups=settings.Current.Feeds.DomainAge=true;
        using var http=new HttpClient(new RankedServer(_=>{count++;return new(HttpStatusCode.TooManyRequests);}));
        Assert.Null(await db.Ages.LookupAsync("sample.com",settings,default,http));
        Assert.Null(await db.Ages.LookupAsync("another.com",settings,default,http));
        Assert.Equal(1,count);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM domain_age"));
        Assert.Equal(0,c.Number("SELECT count(*) FROM health_log"));
    }
    [Theory]
    [InlineData(0,25)]
    [InlineData(6,25)]
    [InlineData(7,15)]
    [InlineData(29,15)]
    [InlineData(30,5)]
    [InlineData(89,5)]
    [InlineData(90,null)]
    [InlineData(-1,null)]
    public void PhaseFiveAgeBands(int days,int? expected)
    {
        var a=new DomainAge("host.example",now-days*Database.Day,null,now);
        Assert.Equal(expected,db.Ages.Evaluate(S("age",0),a,options)?.Weight);
    }
    [Fact] public void PhaseFiveCalibrationDisableAndScoreEvidence()
    {
        options.LearningMode=false;
        options.Calibration["a"]=50;
        options.Sensitivity=120;
        options.DisabledRules=["b"];
        var first=engine.Submit(S("a",10))!;
        Assert.Equal(60,first.Score);
        Assert.Null(engine.Submit(S("b",60)));
        options.DisabledRules=[];
        var next=engine.Submit(S("b",50))!;
        Assert.Equal(84,next.Score);
        Assert.Equal(AlertEngine.Score(next.Factors.Select(f=>f.Weight)),next.Score);
        Assert.Equal(50,next.Evidence["a"]!["calibrated_weight"]!.GetValue<int>());
        Assert.Equal(120,next.Evidence["a"]!["sensitivity_pct"]!.GetValue<int>());
        options.Calibration["ioc"]=1;
        Assert.Equal(100,engine.Submit(S("ioc",10) with{Ioc=true,Evidence=new(){["source"]="Sample",["date"]="2025-01-01"}})!.Score);
    }

    [Fact] public void PhaseFiveTuningScopesAuditAndSafeExports()
    {
        options.LearningMode=false;options.CooldownMinutes=0;
        var risky=S("ioc",100,-100) with{Destination="other.example",Ioc=true,Evidence=new(){["source"]="Fixture",["date"]="2025-01-01"}};
        engine.Submit(risky);
        engine.Submit(S("old",30,-9*Database.Day));
        for(int i=10;i>=1;i--)
        {
            var a=engine.Submit(S("=fixture<test>",30,-i*60000))!;
            engine.Respond(a,"Acknowledged","done");
            using var connection=db.Open();
            if(i<=7)connection.Exec("UPDATE alerts SET status='FalsePositive' WHERE id=$p0",a.Id);
        }
        var report=engine.Tuning(now);
        var row=Assert.Single(report.Detectors,x=>x.Name.StartsWith('='));
        Assert.Equal(10,row.Count);Assert.True(row.Hint);
        Assert.DoesNotContain(report.Detectors,x=>x.Name=="old");
        Assert.Contains("'=fixture",report.Export(false));
        Assert.Contains("fixture&lt;test&gt;",report.Export(true));
        var suggestion=Assert.Single(report.Suggestions);
        engine.Suppress(suggestion,now);
        Assert.Null(engine.Submit(S(suggestion.Detector,30,1)));
        Assert.NotNull(engine.Submit(S("another",30,1)));
        Assert.Equal(3,engine.Submit(risky with{Destination="host.example",TimeMs=now+2,Detector=suggestion.Detector})!.Tier);
        var first=Assert.Single(engine.Exceptions(now));
        engine.EndException(first,false,now+3);
        Assert.Empty(engine.Exceptions(now+4));
        Assert.NotNull(engine.Submit(S(suggestion.Detector,30,4)));
        engine.Trust.SaveAll([new(Synthetic.App.ImageKey,"host.example","trusted")],"fixture",now+5);
        var trust=Assert.Single(engine.Exceptions(now+5));
        Assert.True(trust.Trust);
        engine.EndException(trust,true,now+6);
        Assert.Empty(engine.Exceptions(now+7));
        Assert.Contains(engine.SuppressionAudit(),x=>x.Contains("delete suppression"));
        Assert.Contains(engine.SuppressionAudit(),x=>x.Contains("expire suppression"));
    }

    [Fact] public async Task PhaseFiveAutomaticAgeHandlesOnlyRareOrAlreadyFlaggedDestinations()
    {
        options.LearningMode=false;
        var store=new SettingsStore(Path.Combine(folder,"preferences.json"));
        store.Current.EnableOnlineLookups=store.Current.Feeds.DomainAge=true;
        store.Current.Detectors=options;
        using var c=db.Open();
        c.Exec("INSERT INTO domain_age VALUES('sample.com',$p0,'Test registrar',$p1)",now-Database.Day,now);
        c.Exec("INSERT INTO domain_age VALUES('ordinary.com',$p0,'Other registrar',$p1)",now-Database.Day,now);
        int calls=0;
        using var client=new HttpClient(new RankedServer(_=>{calls++;return new(HttpStatusCode.ServiceUnavailable);}));
        using var stop=new CancellationTokenSource();
        var worker=db.Ages.Start(store,engine,stop.Token,client);
        var aged=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var other=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Changed+=(record,_)=>{
            if(record.Evidence.ContainsKey("domain_age"))
                (record.Destination=="sample.com"?aged:other).TrySetResult();
        };
        try
        {
            var common=TrafficAt(host:"ordinary.com") with{Facts=new(Days:8)};
            db.Ages.Consider(common);
            db.Ages.Consider(TrafficAt(host:"static.sample.com") with{Facts=new(NewPair:true)});
            await aged.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(other.Task.IsCompleted);
            engine.Submit(Signal.From(common,"R-PATH",30,"New process location",new()));
            await other.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0,calls);
            Assert.Equal(2,engine.List().Single(x=>x.Destination=="ordinary.com").Tier);
        }
        finally{stop.Cancel();await worker;}
    }

    [Fact] public async Task PhaseFiveOfflineRestartHonoursLocalOptInEvenWithoutDetailedHistory()
    {
        await db.Feeds.ImportAsync("192.0.2.123",now);
        Assert.Empty(Indicators().Evaluate(TrafficAt()));
        var reopened=new Database(db.DbPath);
        reopened.Initialize();
        var saved=new Settings{Feeds=new(){Local=true}};
        reopened.Feeds.Configure(saved);
        options.Storage.TrackFlows=false;options.LearningMode=false;
        var alerts=new AlertEngine(reopened,()=>options);
        await using(var pipeline=new EventPipeline(reopened,()=>options,alerts,true,[],[]))
            await pipeline.WriteAsync(new(Flow:TrafficAt() with{Kind=FlowKind.Connect}));
        Assert.Equal(3,Assert.Single(alerts.List()).Tier);
        reopened.Feeds.Configure(new());
        await reopened.Feeds.Ready;
        Assert.True(reopened.Feeds.Index.Empty);
    }

    [Fact] public async Task PhaseFiveScheduledRefreshIsOptInAndNotRepeatedInsideInterval()
    {
        int calls=0;
        using var http=new HttpClient(new RankedServer(_=>{
            calls++;
            return new(HttpStatusCode.OK){Content=new StringContent("198.51.100.111\n")};
        }));
        await db.Feeds.RefreshAsync(default,null,http,now);
        Assert.Equal(0,calls);
        db.Feeds.Configure(new(){Feeds=new(){Tor=true}});
        await db.Feeds.Ready;
        await db.Feeds.RefreshAsync(default,null,http,now);
        await db.Feeds.RefreshAsync(default,null,http,now+11*Database.Hour);
        Assert.Equal(1,calls);
        await db.Feeds.RefreshAsync(default,null,http,now+12*Database.Hour);
        Assert.Equal(2,calls);
        Assert.Equal(1,db.Feeds.Status("Tor",now).Count);
    }

    [Fact] public async Task PhaseFiveOversizeOrRedirectCannotReplaceKnownGoodData()
    {
        EnableFeeds();
        await LoadFixture("Tor","192.0.2.123");
        using var http=new HttpClient(new RankedServer(_=>{
            var body=new StringContent("203.0.113.12");
            body.Headers.ContentLength=33*1024*1024;
            return new(HttpStatusCode.OK){Content=body};
        }));
        await db.Feeds.RefreshAsync(default,"Tor",http,now+1);
        Assert.NotNull(db.Feeds.Status("Tor",now).Error);
        using var redirect=new HttpClient(new RankedServer(_=>new(HttpStatusCode.Redirect)));
        await db.Feeds.RefreshAsync(default,"Tor",redirect,now+Database.Hour);
        Assert.Equal("HTTP 302",db.Feeds.Status("Tor",now).Error);
        Assert.Single(Indicators().Evaluate(TrafficAt()));
        Assert.Empty(Indicators().Evaluate(TrafficAt("203.0.113.12")));
    }

    [Fact] public void PhaseFiveMigrationFromSevenIsAdditiveAndIdempotent()
    {
        var path=Path.Combine(folder,"phase4.db");
        var old=new Database(path);
        using(var c=old.Open())
            c.Exec("""
                CREATE TABLE schema_version(version INTEGER NOT NULL);
                INSERT INTO schema_version VALUES(7);
                CREATE TABLE alerts(id INTEGER PRIMARY KEY,title TEXT);
                INSERT INTO alerts VALUES(1,'Existing alert');
                """);
        old.Initialize();old.Initialize();
        using var check=old.Open();
        Assert.Equal(10,check.Number("SELECT max(version) FROM schema_version"));
        Assert.Equal(1,check.Number("SELECT count(*) FROM alerts WHERE title='Existing alert'"));
        Assert.Equal(0,check.Number("SELECT count(*) FROM ioc_entries"));
        Assert.Equal(0,check.Number("SELECT count(*) FROM domain_age"));
        Assert.Single(Directory.GetFiles(folder,"phase4.db.before-v8*.bak"));
    }
}
