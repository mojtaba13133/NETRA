using System.IO;
using NetWatch.Controls;
using NetWatch.Data;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Fact] public void MapApproximatesCountryOnlyWithoutWritingCoordinates()
    {
        SeedSearch();
        var search=Filter("ip:203.0.113.8");
        LinkStat Map()=>Assert.Single(db.Connections(search,true,false,0));
        Assert.Null(Map().Lat);
        db.UpsertGeo("203.0.113.8","DE","Germany","Example");
        var point=Map();
        Assert.True(point.Approximate);
        Assert.InRange(point.Lat!.Value,47,56);
        Assert.InRange(point.Lon!.Value,5,16);
        using(var c=db.Open())Assert.Equal(0,c.Number("SELECT COUNT(*) FROM ip_info WHERE latitude IS NOT NULL OR longitude IS NOT NULL"));
        db.UpsertGeo("203.0.113.8","DE","Germany","Example",64496,50.2,8.5);
        var exact=Map();
        Assert.Equal(50.2,exact.Lat);
        Assert.False(exact.Approximate);
        Assert.Null(CountryLabels.Position(point with{Country=null,Lat=null,Lon=null,Approximate=false},"ZZ").Lat);
        Assert.Equal(CountryLabels.Get("US"),CountryLabels.Get("United States"));
    }

    [Fact] public void PageBoundaryIsStableAcrossTiesAndDoesNotLimitMap()
    {
        int n=Database.ExploreLimit;
        db.StoreEvents(Enumerable.Range(0,n+9).Select(i=>F(End-5,port:1000+i)).ToArray(),[]);
        var page=db.Investigate(Filter());
        var next=db.Investigate(Filter(),page:1);
        Assert.Equal(n+1,page.Count);
        Assert.Equal(9,next.Count);
        Assert.Equal(page[^1].Id,next[0].Id);
        Assert.Equal(n+9,page.Take(n).Concat(next).Select(x=>x.Id).Distinct().Count());
        Assert.Equal(n+9,Assert.Single(db.Connections(Filter(),true,false,0)).Count);
        Assert.Single(db.Investigate(Filter("port:1001")));
        Assert.Throws<OperationCanceledException>(()=>db.Investigate(Filter(),cancel:new CancellationToken(true)));
        Assert.NotEmpty(db.Investigate(Filter()));
    }

    [Fact] public void HelpHasEquivalentSearchableLessonsAndAllTourSteps()
    {
        foreach(string language in Loc.Codes)
        {
            var lessons=Lesson.All.Where(l=>l.Locale==language).ToArray();
            Assert.True(lessons.Length>=27);
            Assert.Equal(Lesson.All.Where(l=>l.Locale=="en").Select(l=>l.Key),lessons.Select(l=>l.Key));
            foreach(string k in Lesson.Tour)Assert.Single(lessons,l=>l.Key==k);
            Assert.Contains(lessons,l=>l.Match("Ctrl+K"));
            Assert.All(lessons,l=>Assert.All(new[]{l.Title,l.Lead,l.Steps,l.Example,l.Caution},s=>Assert.False(string.IsNullOrWhiteSpace(s))));
        }
        var labels=Loc.Read("labels").ToArray();
        Assert.Equal(labels.Length,labels.DistinctBy(x=>x[0]).Count());
        Assert.All(labels,r=>{Assert.Equal(3,r.Length);Assert.All(r,s=>Assert.False(string.IsNullOrWhiteSpace(s)));});
    }

    [Fact] public void CountryNavigationAndLegacyProcessSurviveUpgrade()
    {
        SeedSearch();
        db.UpsertGeo("203.0.113.8","DE","Germany","Example");
        var group=Assert.Single(db.Connections(Filter(),true,false,MiB));
        var target="country:"+InvestigationQuery.Quote(group.Country!);
        Assert.Contains(db.Investigate(Filter(target)),x=>x.Kind=="Flow" && x.Ip=="203.0.113.8");
        var unknown=db.Investigate(Filter("country:unknown type:flow internal:false"));
        var unattributed=Assert.Single(unknown);
        Assert.Null(unattributed.Country);
        Assert.DoesNotContain(unknown,x=>x.Ip==group.Destination);
        var current=db.Tree(Filter()).Single(x=>x.Process.Path==AnalystFixture.Path).External;
        using(var c=db.Open())
        {
            using var q=c.Query("UPDATE flow_events SET body=json_object('Process',json((SELECT body FROM process_instances WHERE id=flow_events.process_instance_id))),process_instance_id=NULL WHERE process_instance_id IS NOT NULL");
            Assert.True(q.ExecuteNonQuery()>0);
        }
        Assert.True(current>0);
        Assert.Equal(current,db.Tree(Filter()).Single(x=>x.Process.Path==AnalystFixture.Path).External);
    }

    [Fact] public void LanguageAndTourChoiceSurviveSettingsReload()
    {
        var path=Path.Combine(folder,"preferences.json");
        var store=new SettingsStore(path);
        Assert.False(store.Current.TourSeen);
        foreach(var language in Loc.Codes)
        {
            var settings=store.Current.Copy();
            settings.UiLanguage=language;
            settings.TourSeen=true;
            store.Save(settings);
            var reloaded=new SettingsStore(path);
            Assert.True(reloaded.Current.TourSeen);
            Assert.Equal(language,reloaded.Current.UiLanguage);
        }
    }
}
