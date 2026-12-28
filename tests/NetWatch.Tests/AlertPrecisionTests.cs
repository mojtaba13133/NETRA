using System.Text.Json.Nodes;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Detect;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Fact]
    public void PendingReviewIsNeitherTrustNorFirstContact()
    {
        engine.State(now);
        var pair=db.StoreEvents([Flow(Temp,"cached.example")],[]).Single();
        Assert.True(pair.Facts.NewPair);
        engine.Submit(Signal.From(pair,"R-UNSIGNED",20,"Unsigned",new()));
        var repeat=db.StoreEvents([Flow(Temp,"cached.example",8)],[]).Single();
        Assert.False(repeat.Facts.NewPair);
        Assert.False(repeat.Facts.FirstImage);
        Assert.Equal(0,repeat.Facts.Days);
        Assert.DoesNotContain(new FirstSeenDetector(()=>options).Evaluate(repeat),s=>s.Detector=="first_seen");
        var other=db.StoreEvents([Flow(Temp,"another.example",8)],[]).Single();
        Assert.True(other.Facts.NewPair);
        Assert.False(other.Facts.FirstImage);
        var periodic=engine.Submit(Signal.From(repeat,"beacon",70,"Timing",new()))!;
        Assert.Equal(1,periodic.Tier);
        Assert.Equal(2,engine.Submit(Signal.From(repeat,"R-UNSIGNED",20,"Unsigned",new()))!.Tier);
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT needs_review FROM seen_pairs WHERE image_key=$p0 AND dest_key=$p1",Temp.ImageKey,pair.Destination));
    }

    [Fact]
    public void NewPairFactorsDoNotDuplicateProcessRules()
    {
        var flow=Flow(Temp,"sample.test") with{Facts=new(NewPair:true)};
        var detector=new FirstSeenDetector(()=>options);
        var single=Assert.Single(detector.Evaluate(flow));
        Assert.Equal(options.Weight("first_seen"),single.Weight);
        options.ProcessRules=false;
        Assert.Equal(single.Weight+options.Weight("unsigned")+options.Weight("writable"),Assert.Single(detector.Evaluate(flow)).Weight);
    }

    [Fact]
    public void DifferentHostnamesCannotCorroborateOrAcknowledgeOneAnother()
    {
        options.LearningMode=false;
        var a=engine.Submit(S("first_seen",30) with{ObservedDomain="a.host.example"})!;
        var b=engine.Submit(S("beacon",70,100) with{ObservedDomain="b.host.example"})!;
        Assert.NotEqual(a.Id,b.Id);
        Assert.Equal(1,b.Tier);
        engine.Respond(b,"Acknowledged","checked",null);
        var c=engine.Submit(S("beacon",70,200) with{ObservedDomain="a.host.example"})!;
        Assert.Equal(a.Id,c.Id);
        Assert.Equal(2,c.Tier);
    }

    [Fact]
    public void ScriptHostRarityAloneIsOneObservationUntilIndependentEvidenceArrives()
    {
        options.LearningMode=false;
        engine.Submit(S("R-LOLBIN-C",30) with{Evidence=new(){["prior_days"]=0}});
        var single=engine.Submit(S("first_seen",10,10) with{Evidence=new(){["factors"]=new JsonArray("first_seen")}})!;
        Assert.Equal(1,single.Tier);
        Assert.True(single.Evidence["first_seen"]!["context_only"]!.GetValue<bool>());
        var additional=engine.Submit(S("R-LOLBIN-CMD",15,20))!;
        Assert.Equal(2,additional.Tier);
        Assert.Null(additional.Evidence["first_seen"]!["context_only"]);
    }

    [Fact]
    public void WeakDestinationReportIsVisibleAndStrongerEvidenceEscalates()
    {
        options.LearningMode=false;
        engine.Submit(S("first_seen",20));
        Signal Report(int positives,int weight)=>S("vt_destination",weight,positives) with
            {Evidence=new(){["malicious"]=positives,["total"]=92}};
        var weak=engine.Submit(Report(1,20))!;
        Assert.Equal(1,weak.Tier);
        Assert.True(weak.Evidence["vt_destination"]!["context_only"]!.GetValue<bool>());
        Assert.Contains("92",weak.ReasonPreview);
        Assert.Equal(2,engine.Submit(Report(3,40))!.Tier);
        Assert.Equal(3,engine.Submit(Report(options.VtLevels[2],70))!.Tier);
    }

    [Fact]
    public void WeakTlsDetailsDoNotPromoteUnrelatedBackgroundActivity()
    {
        options.LearningMode=false;
        engine.Submit(S("long_flow",40));
        var weak=engine.Submit(S("tls_recent",15))!;
        Assert.Equal(1,weak.Tier);
        Assert.Equal(1,engine.Submit(S("tls_sni",15))!.Tier);
        var mismatch=engine.Submit(S("tls_sni",30,10) with{Evidence=new(){["expected"]="other.example"}})!;
        Assert.Equal(2,mismatch.Tier);
        Assert.Null(mismatch.Evidence["tls_sni"]!["context_only"]);
    }

    [Fact]
    public void MonitorContextRequiresMatchingBinaryHostAndPort()
    {
        var hash=new string('A',64);
        var s=S("beacon",45) with{Process=Temp with{Path=EvidencePolicy.InstalledPath,Sha256=hash},ObservedDomain="www.virustotal.com"};
        Assert.False(EvidencePolicy.IsMonitorLookup(s with{Process=Temp with{Path=@"C:\Temp\NETRA.exe"}},hash));
        Assert.True(EvidencePolicy.IsMonitorLookup(s,hash));
        Assert.False(EvidencePolicy.IsMonitorLookup(s,new string('B',64)));
        Assert.False(EvidencePolicy.IsMonitorLookup(s with{ObservedDomain="www.virustotal.com.example"},hash));
        Assert.False(EvidencePolicy.IsMonitorLookup(s with{Port=444},hash));
        Assert.False(EvidencePolicy.IsMonitorLookup(s with{Detector="upload_pair"},hash));
        var factors=JsonNode.Parse("""{"R-UNSIGNED":{"family":"process_context","weight":35},"beacon":{"monitor_lookup":true,"family":"behaviour","weight":45}}""")!.AsObject();
        Assert.Equal(1,EvidencePolicy.Grade(factors,64,options).Tier);
        factors["upload_pair"]=new JsonObject{["family"]="behaviour",["weight"]=30};
        Assert.Equal(2,EvidencePolicy.Grade(factors,74,options).Tier);
    }

    [Fact]
    public void EarlierJournalRemainsIntactButStaleFirstContactCannotEscalateANewSignal()
    {
        options.LearningMode=false;
        var f=db.StoreEvents([Flow(Temp,"cached.example")],[]).Single();
        var old=Signal.From(f with{TimeMs=now+Day},"first_seen",40,"New",new());
        var alert=engine.Submit(old)!;
        using var c=db.Open();
        AlertEngine.Quarantine(c,old);
        var current=engine.Submit(old with{Detector="beacon",Family="behaviour",TimeMs=now+Day+10})!;
        Assert.Equal(alert.Id,current.Id);
        Assert.Equal(1,current.Tier);
        Assert.False(current.Evidence.ContainsKey("first_seen"));
        Assert.Equal(2,c.Number("SELECT COUNT(*) FROM alert_signals WHERE alert_id=$p0",alert.Id));
    }

    [Fact]
    public void FluxDoesNotPoolOtherApplicationsOrHostsOrCorroborateItself()
    {
        var detector=new FluxDetector(Policy());
        var rows=Enumerable.Range(1,10).Select(i=>Q(End-i*10000,"cdn.test.example",ips:["192.0.2."+i],ttl:60)).ToArray();
        for(int i=1;i<=10;i++)db.UpsertGeo("192.0.2."+i,"US","USA","Sample",65000+i%3);
        Assert.Empty(detector.Detect(rows.Select((d,i)=>d with{QName=$"h{i}.test.example"}).ToArray(),End,0,[]));
        Assert.Empty(detector.Detect(rows.Select((d,i)=>i%2==0?d:d with{Process=Chrome}).ToArray(),End,0,[]));
        var sibling=Signal.From(F(End,host:"other.test.example"),"other",50,"sample",new());
        var self=Signal.From(F(End,host:"cdn.test.example"),"dns_flux",50,"sample",new());
        var hit=Assert.Single(detector.Detect(rows,End,0,[sibling,self]));
        Assert.False(hit.Evidence["corroborated"]!.GetValue<bool>());
    }

    [Fact]
    public void RepeatingOneShortNameAboveASmallBaselineIsNotTunnelling()
    {
        var start=End/H*H;
        var history=new FakeWindow { Queries=[Q(start-H,"abc.test.example")] };
        var rows=Enumerable.Range(1,8).Select(i=>Q(start+i*10000,"abc.test.example")).ToArray();
        Assert.Empty(new TunnelDetector(Policy()).Detect(rows,history,start+100000,0));
    }
}
