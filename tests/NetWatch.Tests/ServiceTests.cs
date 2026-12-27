using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Capture;
using NetWatch.Data;
using NetWatch.Monitoring;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Fact] public void CollectorConfigOmitsSecretsAndDesktopDestinations()
    {
        var s=new Settings{
            VirusTotalApiKey="secret",VirusTotalApiKeyProtected="protected-secret",
            AbuseIpDbApiKey="secret",AbuseIpDbApiKeyProtected="secret",
            FeedKey="secret",FeedKeyProtected="secret",HecTokenProtected="secret",
            IpDbApiKeyProtected="secret",SavedSearches=["secret"],EnableOnlineLookups=true,
            ExcludedDomains=["example.com"],Feeds=new(){ThreatFox=true,Urlhaus=true,TorUrl="https://secret.test"}
        };
        s.Detectors.Export.Syslog=true;
        s.Detectors.Export.Host="secret";
        var config=CollectorInstall.SerializeConfig(s);
        Assert.DoesNotContain("secret",config);
        var copy=JsonSerializer.Deserialize<Settings>(config)!;
        Assert.False(copy.EnableOnlineLookups);
        Assert.True(copy.Feeds.ThreatFox && copy.Feeds.Urlhaus && copy.Detectors.Export.Syslog);
        Assert.Equal("example.com",Assert.Single(copy.ExcludedDomains));
        Assert.Equal("secret",s.Detectors.Export.Host);
        s.FeedKey="invalid key";
        Assert.False(JsonSerializer.Deserialize<Settings>(CollectorInstall.SerializeConfig(s))!.Feeds.ThreatFox);
    }

    [Fact] public void FullSetupRespectsPacketChoiceAndKeepsOriginal()
    {
        var s=new Settings{AnalystTools=false,LiveMap=false};
        s.Detectors.Enabled=s.Detectors.Storage.TrackFlows=s.Detectors.Behaviour.Enabled=false;
        var full=CollectorInstall.FullLocal(s,true);
        Assert.True(full.AnalystTools && full.LiveMap && full.Detectors.Enabled && full.Detectors.Behaviour.Enabled);
        Assert.True(full.Detectors.Storage.TrackFlows && full.Detectors.Storage.DnsEvents);
        Assert.True(full.Packets.Enabled && full.Packets.NoticeAccepted && full.Packets.Dns && full.Packets.Tls);
        Assert.True(full.Packets.SnapLength>=4096);
        Assert.False(full.Packets.Evidence);
        Assert.Null(full.Packets.Validate());
        Assert.False(CollectorInstall.FullLocal(full,false).Packets.Enabled);
        Assert.False(s.Packets.Enabled || s.Detectors.Enabled || s.Detectors.Storage.TrackFlows || s.LiveMap);
    }

    [Fact] public void ProtectedHistoryCopyIncludesWalAndNeverReplacesAnExistingHistory()
    {
        using var source=db.Open();
        SeedSearch();
        string dest=Path.Combine(folder,"copied.db");
        CollectorInstall.PrepareHistory(db.DbPath,dest);
        SeedSearch();
        CollectorInstall.PrepareHistory(db.DbPath,dest);
        using var saved=new Database(dest,true).Open();
        Assert.Equal(3,saved.Number("SELECT COUNT(*) FROM flow_events"));
        Assert.Equal(1,saved.Number("SELECT COUNT(*) FROM dns_events"));
        Assert.Equal(1,saved.Number("PRAGMA query_only"));
        Assert.Throws<SqliteException>(()=>saved.Exec("DELETE FROM flow_events"));
        Assert.Equal(6,source.Number("SELECT COUNT(*) FROM flow_events"));
    }

    [Fact] public void NewMachineCanStartWithoutAnyPreviousHistory()
    {
        var file=Path.Combine(folder,"new-machine.db");
        CollectorInstall.PrepareHistory(Path.Combine(folder,"absent.db"),file);
        using var c=new Database(file,true).Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM flow_events"));
    }

    [Theory]
    [InlineData("fa")]
    [InlineData("ar")]
    [InlineData("en")]
    public void LanguagePrecedesSetupAndSurvivesRestart(string code)
    {
        var file=Path.Combine(folder,"settings.json");
        var store=new SettingsStore(file);
        Assert.False(store.Current.SetupComplete);
        store.Save(new Settings{UiLanguage=code});
        var chosen=new SettingsStore(file);
        Assert.Equal(code,chosen.Current.UiLanguage);
        Assert.False(chosen.Current.SetupComplete);
        chosen.Current.SetupComplete=true;
        chosen.Save(chosen.Current);
        var next=new SettingsStore(file);
        Assert.True(next.Current.SetupComplete);
        Assert.False(next.Current.TourSeen);
        Assert.Equal(code,next.Current.UiLanguage);
    }

    [Fact] public void PacketBudgetIgnoresIsolatedCpuSamplesAndEnforcesInstantPacketCap()
    {
        var o=new PacketOptions{CpuPercent=15,MaxPacketsSecond=8000};
        int busy=0;
        for(int i=0;i<30;i++)Assert.False(PacketService.ShouldPause(2,25,100,o,ref busy));
        Assert.False(PacketService.ShouldPause(18,30,100,o,ref busy));
        Assert.False(PacketService.ShouldPause(2,28,500,o,ref busy));
        Assert.False(PacketService.ShouldPause(19,22,500,o,ref busy));
        Assert.True(PacketService.ShouldPause(16,25,500,o,ref busy));
        Assert.True(PacketService.ShouldPause(1,2,8001,o,ref busy));
        Assert.False(PacketService.ShouldPause(1,62,100,o,ref busy));
        Assert.True(PacketService.ShouldPause(1,58,100,o,ref busy));
    }

    [Fact] public void ExistingHistoryGetsPacketIndexesWithoutChangingSchemaVersion()
    {
        SeedSearch();
        using var c=db.Open();
        c.Exec("DROP INDEX ix_packet_socket; DROP INDEX ix_packet_dns; DROP INDEX ix_flow_last;");
        db.Initialize();
        db.Initialize();
        Assert.Equal(3,c.Number("SELECT count(*) FROM sqlite_master WHERE name IN ('ix_packet_socket','ix_packet_dns','ix_flow_last')"));
        Assert.Equal(3,c.Number("SELECT count(*) FROM flow_events"));
        Assert.Single(db.Transfers(End-H,End,new HashSet<string>{AnalystFixture.ImageKey}));
        Assert.False(db.Resolved("unknown.test","192.0.2.1",now));
    }
}
