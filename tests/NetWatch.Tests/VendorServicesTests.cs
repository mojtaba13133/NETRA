using NetWatch.Alerts;
using NetWatch.Detect;
using NetWatch.Data;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    FlowEvent Browser(string host, int pid = 722) => new(now, new ProcessContext(
        $@"C:\Users\Public\app{pid}.exe",pid,now-30000,Signature:"Unsigned"),
        "192.0.2.221",443,Domain:host);

    [Theory]
    [InlineData("github.com")]
    [InlineData("api.github.com")]
    [InlineData("docs.github.com")]
    [InlineData("microsoft.com")]
    [InlineData("learn.microsoft.com")]
    [InlineData("login.microsoftonline.com")]
    [InlineData("ctldl.windowsupdate.com")]
    public void OfficialSiteOnlyQuietsWeakEvidenceAfterDnsProof(string host)
    {
        var flow = Browser(host);
        using var c = db.Open();
        var trust = engine.Trust;
        Assert.False(trust.Active.IsShared(host));
        Assert.Equal("None",trust.Evaluate(c,Noise(flow)).Action);
        db.StoreEvents([],[Answer(flow)]);
        Assert.Equal("Skip",trust.Evaluate(c,Noise(flow)).Action);
        Assert.Equal("None",trust.Evaluate(c,Noise(flow with {Port=9443})).Action);
        Assert.Equal("None",trust.Evaluate(c,Noise(flow with {RemoteIp="192.0.2.201"})).Action);
        Assert.Equal("None",trust.Evaluate(c,Noise(Browser(host,723))).Action);
        Assert.Equal("None",trust.Evaluate(c,Noise(flow) with {Ioc=true}).Action);
        foreach (var detector in new[]{"R-MASQ","DROP","beacon","unsigned_first","R-UNSIGNED","dns_tunnel"})
            Assert.Equal("None",trust.Evaluate(c,Signal.From(flow,detector,50,"Strong",new())).Action);
        Assert.Equal("None",trust.Evaluate(c,Signal.From(flow,"vt_destination",50,"Hit",new(){["malicious"]=1})).Action);
        options.TrustCatalog=false;
        Assert.Equal("None",trust.Evaluate(c,Noise(flow)).Action);
    }

    [Theory]
    [InlineData("github.com.other.example",false)]
    [InlineData("xgithub.com",false)]
    [InlineData("unlisted.microsoft.com",false)]
    [InlineData("github.io.attacker.example",false)]
    [InlineData("github.com.example.net",false)]
    [InlineData("a.github.io",true)]
    [InlineData("raw.githubusercontent.com",true)]
    [InlineData("tenant.azurewebsites.net",true)]
    [InlineData("tenant.blob.core.windows.net",true)]
    [InlineData("tenant.sharepoint.com",true)]
    [InlineData("gist.github.com",true)]
    public void NoInheritedTrustForHostedContentOrLookalikes(string host,bool shared)
    {
        var flow=Browser(host);
        db.StoreEvents([],[Answer(flow)]);
        using var c=db.Open();
        Assert.Equal(shared,engine.Trust.Active.IsShared(host));
        var result=engine.Trust.Evaluate(c,Noise(flow));
        Assert.Equal(shared,result.Abused);
        Assert.Equal("None",result.Action);
    }

    [Fact]
    public void OneHostSwitchCoversCurrentAndFutureAppsAndSurvivesRestart()
    {
        engine.State(now-2000);
        var a=Browser("api.github.com");
        var b=Browser("api.github.com",730);
        var site=Browser("github.com");
        db.StoreEvents([a,b,site],[Answer(a),Answer(b),Answer(site)]);
        var session=engine.Review(now+100);
        Assert.Equal(2,session.Vendors.Length);
        Assert.Empty(session.Changes(null));
        var row=session.Vendors.Single(v=>v.Host==a.Domain);
        Assert.True(row.AllPrograms && row.Enabled);
        Assert.Equal(2,row.Pairs.Length);
        row.Enabled=false;
        var off=Assert.Single(session.Changes(null));
        engine.Trust.SaveAll([off],"wizard",now);
        var restarted=new AlertEngine(db,()=>options);
        Assert.False(restarted.Review(now+101).Vendors.Single(v=>v.Host==a.Domain).Enabled);
        var future=Browser("api.github.com",750);
        db.StoreEvents([],[Answer(future)]);
        using var c=db.Open();
        foreach(var f in new[]{a,b,future})
            Assert.Equal("None",restarted.Trust.Evaluate(c,Noise(f)).Action);
        Assert.Equal("Skip",restarted.Trust.Evaluate(c,Noise(site)).Action);
        restarted.Trust.SaveAll([off with {Decision="trusted"}],"wizard",now);
        Assert.Single(restarted.Trust.Profile(now));
        Assert.Equal("Skip",restarted.Trust.Evaluate(c,Noise(future)).Action);
    }

    [Fact]
    public void LaterDnsProofCanRecoverAnInitiallyUnverifiedHost()
    {
        engine.State(now-2000);
        var first=Browser("api.github.com");
        var later=first with {TimeMs=now+120000};
        db.StoreEvents([first,later],[Answer(later)]);
        var review=engine.Review(now+120001);
        Assert.True(Assert.Single(review.Vendors).Enabled);
        using var c=db.Open();
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(first)).Action);
        Assert.Equal("Skip",engine.Trust.Evaluate(c,Noise(later)).Action);
    }

    [Fact]
    public void SharedSwitchIsNarrowReversibleAndCannotHideBehaviour()
    {
        engine.State(now-2000);
        var a=Browser(GitHubHost);
        var b=Browser(GitHubHost,730);
        db.StoreEvents([a,b],[Answer(a),Answer(b)]);
        var session=engine.Review(now+100);
        Assert.Equal(2,session.Vendors.Length);
        var row=session.Vendors.Single(v=>v.Image==a.Process.ImageKey);
        Assert.False(row.AllPrograms || row.Enabled);
        row.Enabled=true;
        engine.Trust.SaveAll(session.VendorChanges(now+1000),"wizard",now);
        using var c=db.Open();
        Assert.Equal("Skip",engine.Trust.Evaluate(c,Noise(a)).Action);
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(b)).Action);
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(a with {TimeMs=now+1000})).Action);
        Assert.Equal("None",engine.Trust.Evaluate(c,Signal.From(a,"beacon",85,"Pattern",new())).Action);
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(a) with {Ioc=true}).Action);
        engine.Trust.Revoke(Assert.Single(engine.Trust.Profile(now)).Id,now);
        Assert.Equal("None",engine.Trust.Evaluate(c,Noise(a)).Action);
    }
}
