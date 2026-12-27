using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using NetWatch.Enrich;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    const string DummyKey="sample-not-a-real-credential-8793";
    private IndicatorDetector Indicators()=>new(db,()=>options,()=>engine.Trust.Active);
    private FlowEvent TrafficAt(string ip="192.0.2.123",int port=443,string? host=null)=>new(now,Synthetic.App,ip,port,Domain:host);
    private string Listed=>DateTimeOffset.FromUnixTimeMilliseconds(now).UtcDateTime.AddDays(-1).ToString("yyyy-MM-dd HH:mm:ss");
    private void EnableFeeds()
    {
        db.Feeds.Configure(new(){Feeds=new(){ThreatFox=true,Urlhaus=true,Feodo=true,Local=true,Tor=true},FeedKey=DummyKey});
        options.LearningMode=false;
    }
    private async Task LoadFixture(string name,string csv)
    {
        string path=Path.Combine(folder,name+".csv");
        await File.WriteAllTextAsync(path,csv);
        bool sent=false;
        using var http=new HttpClient(new RankedServer(req=>{
            bool keyed=name is "ThreatFox" or "URLhaus";
            sent=req.Headers.UserAgent.ToString().StartsWith("NETRA/") &&
                 req.Headers.Contains("Auth-Key")==keyed && req.RequestUri!.AbsoluteUri.Contains(DummyKey)==keyed &&
                 (!keyed || req.Headers.GetValues("Auth-Key").Single()==DummyKey);
            return new(HttpStatusCode.OK){Content=name=="ThreatFox"
                ?new ByteArrayContent(ZipNames(File.ReadAllText(path)).ToArray()):new StringContent(File.ReadAllText(path))};
        }));
        await db.Feeds.RefreshAsync(default,name,http,now);
        Assert.True(sent);
        Assert.Null(db.Feeds.Status(name,now).Error);
    }
    [Fact] public async Task SingleFlowMatchesKeylessFeedAndKeepsSourceDate()
    {
        db.Feeds.Configure(new(){Feeds=new(){Feodo=true,ThreatFox=true,Urlhaus=true}});
        options.LearningMode=false;
        Assert.False(db.Feeds.Enabled("URLhaus"));
        Assert.False(db.Feeds.Enabled("ThreatFox"));
        await LoadFixture("Feodo Tracker",$"#Firstseen,DstIP,DstPort,LastOnline,Malware\n{Listed},192.0.2.123,8080,2020-01-01,Fixture");
        await using(var pipeline=new EventPipeline(db,()=>options,engine,true,[],[]))
            await pipeline.WriteAsync(new(Flow:TrafficAt() with{Kind=FlowKind.Connect}));
        var record=Assert.Single(engine.List());
        Assert.Equal(3,record.Tier);Assert.Equal(100,record.Score);Assert.Equal("Critical",record.Severity);
        Assert.Contains("Matches Feodo Tracker (Fixture), listed "+Listed[..10],record.Why);
        Assert.Contains("T1071",record.AttackIds);
        Assert.Empty(Indicators().Evaluate(TrafficAt() with{TimeMs=now+3*Database.Day}));
        await db.Feeds.ClearAsync("Feodo Tracker");
        Assert.Empty(Indicators().Evaluate(TrafficAt()));
    }
    [Fact] public async Task ThreatFoxMatchesTupleAndParentAndSkipsWarningsAndExpired()
    {
        EnableFeeds();
        var expired=DateTimeOffset.FromUnixTimeMilliseconds(now).AddMonths(-6).AddDays(-1).ToString("yyyy-MM-dd");
        await LoadFixture("ThreatFox",$"""
            # first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware,malware_alias,malware_printable,last_seen_utc,confidence_level,warning
            "{Listed}","100","192.0.2.123:443","ip:port","test","test","x","Test, family","{Listed}","85",0
            {Listed},101,sample.example,domain,test,Fixture,x,Example,x,90,0
            {Listed},102,ignored.example,domain,test,Fixture,x,Ignored,x,70,1
            {expired},103,past.example,domain,test,Fixture,x,Past,x,80,0
            """);
        var detector=Indicators();
        Assert.Equal(2,db.Feeds.Status("ThreatFox",now).Count);
        Assert.Empty(detector.Evaluate(TrafficAt(port:80)));
        var s=Assert.Single(detector.Evaluate(TrafficAt()));
        Assert.Equal(85,s.Evidence["confidence"]!.GetValue<int>());
        Assert.Contains("Test, family",s.Title);
        Assert.Equal(3,engine.Submit(s)!.Tier);
        Assert.True(Controls.ScoreWindow.IsEntry(s.Evidence["entry_link"]!.ToString()));
        Assert.False(Controls.ScoreWindow.IsEntry("https://threatfox.abuse.ch/ioc/1/?extra=1"));
        DnsEvent Query(string q)=>new(now,Synthetic.App,q,1,"NOERROR",[]);
        foreach(string host in new[]{"ignored.example","past.example","notsample.example"})Assert.Empty(detector.Evaluate(Query(host)));
        await using(var pipeline=new EventPipeline(db,()=>options,engine,true,[],[]))
            await pipeline.WriteAsync(new(Dns:Query("sub.Sample.example.")));
        var dns=Assert.Single(engine.List(),a=>a.Destination=="sample.example");
        Assert.Equal(3,dns.Tier);Assert.Null(dns.Ip);
        Assert.DoesNotContain(DummyKey,dns.Json());
    }
    [Fact] public async Task UrlOnlyUsesExactHostFiltersTenantsAndNeedsProcessContext()
    {
        EnableFeeds();
        await LoadFixture("URLhaus",$"""
            # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
            23,{Listed},https://github.com/x,online,x,Test,tag,x,x
            24,{Listed},https://staging.example/fixture,online,x,Test,tag,x,x
            25,{Listed},https://popular.example/test,online,x,Test,tag,x,x
            """);
        var d=Indicators();
        var unsigned=Synthetic.App with{Signature="Unsigned",Path=@"C:\Temp\unknown.exe"};
        Assert.Empty(d.Evaluate(TrafficAt(host:"github.com") with{Process=unsigned}));
        Assert.Empty(d.Evaluate(TrafficAt(host:"other.staging.example")));
        using var zip=ZipNames("1,popular.example\n");
        db.Popularity.Import(zip,1,null,default);
        options.Behaviour.UsePopularityList=true;
        Assert.Empty(d.Evaluate(TrafficAt(host:"popular.example")));
        var flow=TrafficAt(host:"staging.example");
        var weak=Assert.Single(d.Evaluate(flow));
        Assert.False(weak.Ioc);
        Assert.Equal(1,engine.Submit(weak)!.Tier);
        var pair=d.Evaluate(flow with{Process=unsigned}).Select(engine.Submit).ToArray();
        Assert.Equal(2,pair.Length);Assert.Equal(2,pair.Last()!.Tier);
        Assert.DoesNotContain("/fixture",pair.Last()!.Json());
    }
    [Fact] public async Task LocalImportIsAtomicAndTorIsNeverCriticalOnItsOwn()
    {
        EnableFeeds();
        await db.Feeds.ImportAsync("type,value,port,tag\ncidr,192.0.2.0/25,,Test\ndomain,github.com,,Shared\n2001:db8::/32\n203.0.113.1:99",now);
        var d=Indicators();
        Assert.True(Assert.Single(d.Evaluate(TrafficAt())).Ioc);
        Assert.Empty(d.Evaluate(TrafficAt("192.0.2.128")));
        Assert.True(Assert.Single(d.Evaluate(TrafficAt("2001:db8::2"))).Ioc);
        Assert.Empty(d.Evaluate(TrafficAt("203.0.113.1")));
        var shared=Assert.Single(d.Evaluate(TrafficAt("203.0.113.1",host:"api.github.com")));
        Assert.Contains("low confidence",shared.Title);
        Assert.Equal(1,engine.Submit(shared)!.Tier);
        await Assert.ThrowsAsync<InvalidDataException>(()=>db.Feeds.ImportAsync("192.0.2.201\n!!!",now));
        Assert.Equal(4,db.Feeds.Status("Local",now).Count);
        await LoadFixture("Tor","198.51.100.123\n");
        var exit=TrafficAt("198.51.100.123");
        Assert.Equal(30,Assert.Single(d.Evaluate(exit with{Process=new("chrome.exe")})).Weight);
        var tor=Assert.Single(d.Evaluate(exit));
        Assert.Equal(60,tor.Weight);
        Assert.Equal(1,engine.Submit(tor)!.Tier);
    }

    [Fact] public async Task RetryAfterIsHonouredAndSecretsStayOutOfSettingsAuditLogsAndExports()
    {
        var path=Path.Combine(folder,"settings.json");
        var store=new SettingsStore(path);
        store.Save(new(){FeedKey=DummyKey,Feeds=new(){ThreatFox=true}});
        var saved=new SettingsStore(path).Current;
        Assert.Equal(DummyKey,saved.FeedKey);
        Assert.DoesNotContain(DummyKey,File.ReadAllText(path));
        Assert.DoesNotContain(DummyKey,JsonSerializer.Serialize(App.Snapshot(saved)));
        db.Feeds.Configure(saved);
        db.Logging=()=>options;
        int calls=0;
        using var http=new HttpClient(new RankedServer(req=>{
            calls++;
            var response=new HttpResponseMessage(HttpStatusCode.TooManyRequests){Content=new StringContent(req.RequestUri!.ToString())};
            response.Headers.RetryAfter=new(TimeSpan.FromMinutes(8));
            return response;
        }));
        await db.Feeds.RefreshAsync(default,"ThreatFox",http,now);
        await db.Feeds.RefreshAsync(default,"ThreatFox",http,now+60000);
        var state=db.Feeds.Status("ThreatFox",now);
        Assert.Equal(now+480000,state.Next);Assert.Equal(1,calls);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT count(*) FROM health_log WHERE kind='warning'"));
        Assert.DoesNotContain(DummyKey,File.ReadAllText(Path.Combine(folder,"health.log")));
        Assert.DoesNotContain(DummyKey,JsonSerializer.Serialize(state));
        Assert.DoesNotContain(DummyKey,engine.Tuning(now).Export(false));
        await db.Feeds.RefreshAsync(default,"ThreatFox",http,state.Next);
        Assert.Equal(state.Next+600000,db.Feeds.Status("ThreatFox",now).Next);
        Assert.False(new ThreatFoxFeed().Valid("https://example.test/v2/files/exports/{key}/full.csv.zip"));
    }

    [Fact] public async Task ConditionalRequestsAndMalformedUpdatesKeepLastGoodSnapshot()
    {
        EnableFeeds();
        bool conditional=false;
        int hits=0;
        using var client=new HttpClient(new RankedServer(req=>{
            hits++;
            if(hits==2)
            {
                conditional=req.Headers.IfNoneMatch.Count>0 && req.Headers.IfModifiedSince.HasValue;
                return new(HttpStatusCode.NotModified);
            }
            var response=new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(hits==1?"192.0.2.123":"<html>invalid</html>")};
            response.Content.Headers.LastModified=DateTimeOffset.UtcNow;
            response.Headers.ETag=new("\"abc\"");
            return response;
        }));
        for(int i=0;i<3;i++)await db.Feeds.RefreshAsync(default,"Tor",client,now+i);
        Assert.True(conditional);
        Assert.NotNull(db.Feeds.Status("Tor",now).Error);
        Assert.Single(Indicators().Evaluate(TrafficAt()));
    }
}
