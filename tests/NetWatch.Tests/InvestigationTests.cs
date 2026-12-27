using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Collector;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    static readonly ProcessContext AnalystFixture=new(@"C:\Tools\Sample Client.exe",17,End-H,
        new string('A',64),Signature:"Unsigned");
    ExploreFilter Filter(string text="")=>new(End-H,End,text);
    void SeedSearch()
    {
        options.LearningMode=false;
        var a=AnalystFixture;
        var f=F(End-1000,11*MiB,321,"203.0.113.8",443,"cdn.fixture.xyz",a);
        db.StoreEvents([f,F(End-3000,p:Chrome),F(End+1,p:a)],
            [Q(End-2000,"abcdefghijklmnopqrstuv.fixture.xyz",p:a)]);
        engine.Submit(Signal.From(f,"example",89,"Fixture",new()));
    }
    [Fact] public void SearchCombinesBoundFiltersAndElevatedEvidence()
    {
        SeedSearch();
        var all=db.Investigate(Filter());
        Assert.Equal(4,all.Count);
        Assert.Equal(3,all.Select(x=>x.Kind).Distinct().Count());
        var hit=Assert.Single(db.Investigate(Filter("proc:\"Sample Client\" dest:203.0.113.* port:443 domain:*.xyz sent:>10MB score:>=70 internal:false signer:unsigned")));
        Assert.Equal("Flow",hit.Kind);
        Assert.Equal(11*MiB,hit.Sent);
        Assert.Equal(3,db.Investigate(Filter("hash:"+new string('a',64))).Count);
        Assert.Empty(db.Investigate(Filter("proc:\"' OR 1=1 --\"")));
        Assert.Empty(db.Investigate(Filter("proc:%")));
        Assert.Empty(db.Investigate(Filter("proc:Sample port:80")));
        Assert.Single(db.Investigate(Filter("type:alert score:>=70")));
        Assert.Empty(db.Investigate(Filter("domain:*.xyz") with{
            Exclusions=ExclusionFilter.FromSettings(new(){ExcludedDomains=["fixture.xyz"]})}));
    }
    [Fact] public void QueryNameRegexMatchesOnlyDnsOrRelatedTimeline()
    {
        SeedSearch();
        var query=Filter("dns:qname~\"^[a-z0-9]{20,}\"");
        Assert.Equal("DNS",Assert.Single(db.Investigate(query)).Kind);
        Assert.Equal("Flow",Assert.Single(db.Investigate(query,true)).Kind);
        Assert.Single(db.Investigate(query with{Text=query.Text+" sent:>10MB score:>=70 signer:unsigned"}));
        Assert.Empty(db.Investigate(Filter("dns:qname~\"^z+\"")));
        Assert.Throws<FormatException>(()=>db.Investigate(Filter("dns:qname~\"[\"")));
        Assert.Throws<FormatException>(()=>db.Investigate(Filter("sent:>=no")));
        Assert.Throws<FormatException>(()=>db.Investigate(Filter("foo:12")));
    }
    [Fact] public void TimelineIncludesBoundariesAndHistogramConservesCounts()
    {
        SeedSearch();
        var rows=db.Investigate(Filter(),true);
        var chart=TimelineSeries.From(rows,End-3000,End-1000,8);
        Assert.Equal(1,chart.Bins[0].Count);
        Assert.Equal(11*MiB,chart.Bins[^1].Sent);
        Assert.Equal(1,chart.Intervals.Sum());
        Assert.Equal(2,chart.MaxSeconds);
        Assert.Single(db.Investigate(Filter() with{Start=End-1500},true));
    }
    [Fact] public void ProcessTreeUsesVerifiedParentCreationTime()
    {
        var parent=new ProcessContext(@"C:\agent.exe",91,End-H*2);
        var child=AnalystFixture with {Parent=parent.Path,ParentPid=91,ParentCreatedMs=parent.CreatedMs};
        var reused=parent with {CreatedMs=End-400};
        var stale=child with {Pid=31,ParentUnverified=true};
        db.StoreEvents([F(End-5,p:child),F(End-4,p:stale),F(End-2,p:reused)],[],[parent]);
        var roots=db.Tree(Filter());
        Assert.Equal(3,roots.Count);
        var actual=Assert.Single(roots.Single(x=>x.Process==parent).Children);
        Assert.Equal(1,actual.External);
        Assert.Empty(roots.Single(x=>x.Process==reused).Children);
        Assert.Contains(roots,x=>x.Process==stale);
        Assert.Empty(db.Tree(Filter("proc:unseen")));
        var byParent=Assert.Single(db.Tree(Filter($"pid:91 created:{parent.CreatedMs}")));
        Assert.Equal(child,Assert.Single(byParent.Children).Process);
    }
    [Fact] public void CommunicationTotalsGroupingAndCoordinatesRespectFilters()
    {
        SeedSearch();
        db.UpsertGeo("203.0.113.8","DE","Germany","Example",64496,50.2,8.5);
        var link=Assert.Single(db.Connections(Filter(),false,false,MiB));
        Assert.Equal("fixture.xyz",link.Destination);
        Assert.Equal(11*MiB+321,link.Bytes);
        Assert.True(link.Level>0);
        Assert.Equal("AS64496",Assert.Single(db.Connections(Filter(),false,true,MiB)).Destination);
        var location=Assert.Single(db.Connections(Filter("ip:203.0.113.*"),true,false,0));
        Assert.Equal(50.2,location.Lat);
        Assert.Equal("Germany",location.Country);
        Assert.Empty(db.Connections(Filter() with{Network=2},true,false,0));
        db.UpsertGeo("203.0.113.8","DE","Germany","Bad",64496,-100,199);
        Assert.Equal(50.2,Assert.Single(db.Connections(Filter(),true,false,MiB)).Lat);
    }
    [Fact] public void PrivateHistoryAndFilterSettingsAreConsistentAcrossViews()
    {
        db.StoreEvents([F(End-5,ip:"10.1.1.3",host:null) with{Internal=true}],[]);
        Assert.Empty(db.Investigate(Filter("internal:true")));
        Assert.Empty(db.Connections(Filter(),false,false,0));
        db.HideInternal=false;
        Assert.Single(db.Investigate(Filter("internal:true")));
        Assert.Empty(db.Investigate(Filter("internal:false")));
        Assert.Single(db.Connections(Filter() with{Network=2},false,false,0));
        Assert.Empty(db.Connections(Filter(),true,false,0));
    }
    [Fact] public void SettingsRoundTripRestoresSavedSearchesAndMapSwitch()
    {
        string path=System.IO.Path.Combine(folder,"preferences.json");
        var store=new SettingsStore(path);
        var s=store.Current;
        Assert.False(s.RefreshTranco);
        Assert.True(s.AnalystTools);
        s.LiveMap=false;s.TrancoLimit=20000;
        s.SavedSearches=["proc:sample port:443","sent:>=10MB"];
        store.Save(s);
        var read=new SettingsStore(path).Current;
        Assert.False(read.LiveMap);
        Assert.Equal(20000,read.TrancoLimit);
        Assert.Equal(s.SavedSearches,read.SavedSearches);
    }
    [Fact] public void PhaseThreeUpgradePreservesOwnersAndStartsWithUnknownCoordinates()
    {
        var path=System.IO.Path.Combine(folder,"phase3.db");
        var previous=new Database(path);
        using(var c=previous.Open())
            c.Exec("""
                CREATE TABLE schema_version(version INTEGER NOT NULL);
                INSERT INTO schema_version VALUES(5);
                CREATE TABLE ip_info(ip TEXT PRIMARY KEY, country_code TEXT, country TEXT,org TEXT,
                  whois_org TEXT,whois_country TEXT,whois_net TEXT,updated TEXT);
                INSERT INTO ip_info VALUES('192.0.2.1','DE','Germany','Example','','','','');
                """);
        previous.Initialize();
        previous.Initialize();
        using var check=previous.Open();
        Assert.Equal(10,check.Number("SELECT max(version) FROM schema_version"));
        Assert.Equal(1,check.Number("SELECT count(*) FROM ip_info WHERE org='Example' AND latitude IS NULL AND longitude IS NULL"));
        Assert.Null(previous.Popularity.Metadata());
        Assert.Single(System.IO.Directory.GetFiles(folder,"phase3.db.before-v6*.bak"));
    }

    [Fact] public void GraphExpansionPrioritizesChosenNodeWithinBudget()
    {
        var rows=Enumerable.Range(0,400).Select(i=>new LinkStat("proc"+(i%4),"domain"+i,i+1,1,1)).ToList();
        var top=GraphLayout.Top(rows,999);
        Assert.Equal(300,top.SelectMany(e=>new[]{e.Image,e.Destination}).Distinct().Count());
        Assert.DoesNotContain(top,e=>e.Destination=="domain0");
        var expanded=GraphLayout.Top(rows,10,"domain0");
        Assert.Contains(expanded,e=>e.Destination=="domain0");
        Assert.Empty(GraphLayout.Top([],300));
    }
}
