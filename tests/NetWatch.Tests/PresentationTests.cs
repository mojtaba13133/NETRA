using NetWatch.Controls;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Models;
using NetWatch.Detect;
using System.IO;
using System.Text.Json.Nodes;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Theory]
    [InlineData("2.144.0.1",true)]
    [InlineData("::ffff:2.144.0.1",true)]
    [InlineData("2001:678:b0::1",true)]
    [InlineData("1.1.1.1",false)]
    [InlineData("2606:4700:4700::1111",false)]
    [InlineData("8.8.8.8",false)]
    [InlineData("example.ir",false)]
    [InlineData("unknown",false)]
    public void AddressClassificationUsesAllocationAndCloudflareException(string ip,bool expected)
        =>Assert.Equal(expected,RegionRanges.Current.Hidden(ip));

    [Fact] public void MoreSpecificExceptionWins()
    {
        var ranges=new RegionRanges(["2.144.0.0/16","2001:db8::/32"],["2.144.0.0/24","2001:db8:1::/48"]);
        Assert.False(ranges.Hidden("2.144.0.255"));
        Assert.True(ranges.Hidden("2.144.1.0"));
        Assert.False(ranges.Hidden("2001:db8:1::a"));
        Assert.True(ranges.Hidden("2001:db8:2::1"));
    }

    [Fact] public void HideIranAcrossReportsHistoryAndMapWithoutLosingEvidence()
    {
        db.HideIran=true;
        const string ir="2.144.0.1",foreign="203.0.113.1",cf="2.144.0.2";
        var a=F(End-901,ip:ir,host:"business.com",p:AnalystFixture);
        var b=F(End-902,ip:foreign,host:"business.ir",p:Chrome);
        var d=F(End-903,ip:cf,host:"cloud.example",p:Chrome);
        var flows=new[]{a,b,d};
        db.StoreEvents(flows,[Q(End-500,"business.com",ips:[ir]),Q(End-600,"mixed.example",ips:[ir,foreign])]);
        db.UpsertGeo(cf,"IR","Iran","Cloudflare, Inc.",13335);
        db.UpsertGeo(foreign,"IR","Iran","Cloudflare",13335);
        const string stamp="2026-03-01 10:03:00",start="2026-03-01 00:01",end="2026-03-02 00:01";
        db.UpsertSamples(flows.Select(f=>new ConnectionDelta{FirstSeen=stamp,LastSeen=stamp,Domain=f.Domain!,
            ProcessPath=f.Process.Path,ProcessName=f.Process.Name,Protocol="TCP",RemoteIp=f.RemoteIp,
            RemotePort=f.Port,BytesSent=10,BytesReceived=25}).ToList());
        Assert.Equal(20,db.GetTotals(start,end,[]).sent);
        Assert.Equal(2,db.GetDestinations(start,end,[]).Count);
        Assert.Equal(2,db.GetAllDestinations(start,end,[]).Count);
        Assert.Empty(db.LocalDomains(ir,[]));
        Assert.Single(db.LocalDomains(foreign,[]));
        Assert.Empty(db.Investigate(Filter("ip:"+ir)));
        Assert.DoesNotContain(db.Investigate(Filter()),x=>x.Ip==ir || x.Detail.Contains(ir));
        Assert.Equal(foreign,Assert.Single(db.Investigate(Filter("type:dns"))).Ip);
        Assert.Equal(2,db.Connections(Filter(),true,false,0).Count);
        Assert.DoesNotContain(db.Tree(Filter()),x=>x.Process.ImageKey==AnalystFixture.ImageKey);
        options.LearningMode=false;
        var alert=engine.Submit(Signal.From(a,"first_seen",90,"New",new()))!;
        Assert.False(db.Visible(alert));
        Assert.Empty(engine.List());
        Assert.Equal(3,db.Flows(End-H,End).Count());
        using(var c=db.Open())Assert.Equal(3,c.Number("SELECT COUNT(*) FROM samples"));
        db.HideIran=false;
        Assert.Single(engine.List());
        Assert.Equal(30,db.GetTotals(start,end,[]).sent);
        Assert.Single(db.LocalDomains(ir,[]));
        Assert.Equal(3,db.Connections(Filter(),true,false,0).Count);
        Assert.Equal(2,db.Investigate(Filter("type:dns")).Count);
    }

    [Fact] public void DisplayUsesReadOnlyDatabaseWithDnsOnlyNamesAndVisibleFingerprints()
    {
        db.StoreEvents([],[Q(End-50,"internal.example.",ips:["2.144.0.1"]),Q(End-52,"other.ir",ips:["8.8.8.8"])]);
        db.AddToWhitelist(new WhitelistEntry{Dest="INTERNAL.example"});
        db.AddToWhitelist(new WhitelistEntry{Dest="other.ir"});
        using(var c=db.Open())
            c.Exec("""
                INSERT INTO tls_fingerprints(image_key,observed_ms,remote_ip,remote_port,ja3,ja4)
                VALUES ('app',1,'2.144.0.1',443,'common','only-hidden'),('app',2,'8.8.8.8',443,'common','visible');
                """);
        var review=new Database(db.DbPath,true){HideIran=true};
        using(var c=review.Display())
        {
            Assert.Equal(1,c.Number("PRAGMA query_only"));
            Assert.Equal(1,c.Number("SELECT COUNT(*) FROM vt_whitelist"));
            Assert.Equal(2,c.Number("SELECT COUNT(*) FROM main.vt_whitelist"));
            Assert.Equal(1,c.Number("SELECT observations FROM image_fingerprints WHERE value='common'"));
            Assert.Equal(0,c.Number("SELECT COUNT(*) FROM image_fingerprints WHERE value='only-hidden'"));
        }
        Assert.Equal(2,review.Fingerprints().Count);
    }

    [Fact] public void RepeatedDnsRequestsDoNotRescanEveryAnswer()
    {
        db.HideIran=true;
        using(var c=db.Open())c.Exec("""
            WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<4000)
            INSERT INTO dns_events(ts_ms,qname,answers) SELECT i,'busy.example',CASE WHEN i%2=0 THEN '[]' ELSE '["8.8.8.8"]' END FROM seq;
            INSERT INTO dns_events(ts_ms,qname,answers) VALUES (10,'only.example','["2.144.0.1"]'),(12,'ONLY.example.','[]'),
                (13,'busy.example','["2.144.0.2"]');
            """);
        using var filtered=db.Display();
        int calls=0;
        filtered.CreateFunction<string,string?>("nw_answers",v=>{calls++;return v.Contains("2.144.")?null:v;},true);
        Assert.Equal(4000,filtered.Number("SELECT COUNT(*) FROM dns_events"));
        Assert.InRange(calls,4003,4100);
    }

    [Fact] public void PresentationSettingsDefaultToSimpleAndSurviveRestart()
    {
        var file=Path.Combine(folder,"choices.json");
        var store=new SettingsStore(file);
        Assert.True(store.Current.HideIran && store.Current.SimpleMode);
        store.Save(new(){UiLanguage="fa",HideIran=false,SimpleMode=false});
        var saved=new SettingsStore(file).Current;
        Assert.False(saved.HideIran || saved.SimpleMode);
        Assert.Equal("fa",saved.UiLanguage);
    }

    [Theory]
    [InlineData("T1059","https://attack.mitre.org/techniques/T1059/")]
    [InlineData("T1071.004","https://attack.mitre.org/techniques/T1071/004/")]
    [InlineData("DET0347","https://attack.mitre.org/detectionstrategies/DET0347/")]
    [InlineData("https://attack.mitre.org/","https://attack.mitre.org/")]
    [InlineData("javascript:alert(1)",null)]
    [InlineData("file:///C:/Windows/calc.exe",null)]
    [InlineData("https://safe.example@other.example",null)]
    [InlineData("https://127.0.0.1/",null)]
    public void ReferenceLinksOnlyUsePublicWebSyntax(string input,string? expected)
        =>Assert.Equal(expected,TextActions.Address(input));

    [Fact] public void ExplanationsHaveTranslationsMeasurementsAndNoAutomaticExecution()
    {
        foreach(var file in new[]{"simple","labels"})
        {
            var keys=Loc.Read(file).Select(r=>r[0]).ToList();
            Assert.Equal(keys.Count,keys.Distinct().Count());
        }
        Assert.All(Loc.Read("simple"),row=>Assert.Equal(4,row.Length));
        Assert.All(Loc.Read("reasons"),row=>Assert.Equal(7,row.Length));
        var json=JsonNode.Parse("""{"count":31,"median_interval_s":62,"weight":65}""");
        string words=FactGuide.Describe("beacon",json);
        Assert.Contains("31",words);
        Assert.Contains("62",words);
        Assert.NotEqual(FactGuide.Heading("beacon"),FactGuide.Heading("first_seen"));
        Assert.True(ProgramIcon.LocalPath(@"C:\Program Files\Example\app.exe"));
        Assert.False(ProgramIcon.LocalPath(@"\\host\share\app.exe"));
        Assert.False(ProgramIcon.LocalPath(@"C:\Users\app.exe:payload.exe"));
    }
}
