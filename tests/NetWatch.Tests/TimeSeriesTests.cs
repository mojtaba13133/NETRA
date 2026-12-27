using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;
using NetWatch.Export;
using NetWatch.Monitoring;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    private FlowEvent Packet(long offset, FlowKind kind = FlowKind.Transfer, long tx = 0, long rx = 0, int port = 443,
        int local = 50001, string protocol = "TCP") =>
        new FlowEvent(now + offset, Chrome with { Pid = 11, CreatedMs = now - 5000 }, "192.0.2.9", port, protocol,
            "a.edge.example.co.uk", tx, rx, "10.0.0.5", local)
        { Kind = kind };

    private async Task Play(params FlowEvent[] events)
    {
        await using var runner = new EventPipeline(db, () => options, engine, true);
        foreach (var f in events) await runner.WriteAsync(new(Flow: f));
    }

    [Fact]
    public async Task TcpBoundariesPayloadAndFailures()
    {
        await Play(Packet(0, FlowKind.Connect), Packet(5, tx: 32), Packet(15, rx: 512),
            Packet(25, FlowKind.Disconnect), Packet(30, FlowKind.Accept), Packet(60, FlowKind.Reconnect),
            Packet(100, FlowKind.Fail), Packet(140, FlowKind.Disconnect), Packet(200, tx: 20),
            Packet(201, FlowKind.Disconnect), Packet(300, FlowKind.Connect), Packet(3300, FlowKind.Disconnect));
        var all = db.Flows(0, long.MaxValue, Packet(0).Process.ImageKey, "example.co.uk").ToArray();
        Assert.Equal(5, all.Length);
        Assert.Equal(new long[] { 0, 30, 60, 200, 300 }, all.Select(f => f.TimeMs - now));
        Assert.Equal(new[] { false, true, true, false, false }, all.Select(f => f.ShortFailed));
        Assert.Equal(25, all[0].LastMs - now);
        Assert.Equal(32, all[0].Sent);
        Assert.Equal(512, all[0].Received);
        Assert.All(all, x => Assert.True(x.Closed));
        using var c = db.Open();
        Assert.Equal(52, c.Number("SELECT SUM(bytes_sent) FROM samples"));
        Assert.Equal(512, c.Number("SELECT SUM(bytes_received) FROM connections"));
        Assert.Equal(1, c.Number("SELECT count(DISTINCT process_instance_id) FROM flow_events"));
        Assert.Empty(engine.List());
    }

    [Fact]
    public async Task TimeoutQuicTupleAndPidGenerations()
    {
        await Play(Packet(0, tx: 3), Packet(119999, rx: 1), Packet(239999, tx: 2), Packet(240000, tx: 1, local: 50002),
            Packet(240000, tx: 1) with { Process = Chrome with { Pid = 11, CreatedMs = now + 239000 } },
            Packet(240000, tx: 2, protocol: "UDP"), Packet(299999, rx: 4, protocol: "UDP"),
            Packet(359999, tx: 4, protocol: "UDP"), Packet(360000, tx: 12, port: 53, protocol: "UDP"));
        var all = db.Flows(0, long.MaxValue).ToArray();
        Assert.Equal(7, all.Length);
        Assert.Equal(2, all.Count(x => x.ProtoHint == "quic"));
        Assert.Equal(2, all.Where(x => x.Protocol == "TCP").Select(x => x.Process.CreatedMs).Distinct().Count());
        Assert.Equal(1, all[0].Received);
        Assert.Null(all[^1].ProtoHint);
        Assert.DoesNotContain(all, x => x.ShortFailed);
    }

    [Fact]
    public void OpenSnapshotUpdatesInPlaceAndClosesOnIdle()
    {
        var tracker = new FlowTracker();
        var o = options.Storage;
        void Save()
        {
            db.CommitSeries(tracker.Dirty, [], [], [], [], []);
            tracker.Committed();
        }
        tracker.Ingest(Packet(0, tx: 7), o);
        Save();
        var open = Assert.Single(db.Flows(0, long.MaxValue));
        Assert.False(open.Closed);
        Assert.True(open.FlowId > 0);
        tracker.Ingest(Packet(10000, tx: 4, rx: 2), o);
        Save();
        tracker.Advance(now + 129999, o);
        Assert.Equal(1, tracker.ActiveCount);
        tracker.Advance(now + 130000, o);
        Save();
        var end = Assert.Single(db.Flows(0, long.MaxValue));
        Assert.Equal(open.FlowId, end.FlowId);
        Assert.Equal(11, end.Sent);
        Assert.Equal(2, end.Received);
        Assert.Equal(now + 10000, end.LastMs);
        Assert.True(end.Closed);
        Assert.Empty(tracker.Dirty);
    }

    [Fact]
    public async Task BatchBoundaryNeverCountsCumulativeTotalsTwice()
    {
        await using (var pipeline = new EventPipeline(db, () => options, engine, true))
        {
            for (int i = 0; i < 1201; i++)
                await pipeline.WriteAsync(new(Flow: Packet(i * 200, tx: 2, rx: 3)));
        }
        var snapshot = Assert.Single(db.Flows(0, long.MaxValue));
        Assert.True(snapshot.Closed);
        Assert.Equal(2402, snapshot.Sent);
        Assert.Equal(3603, snapshot.Received);
        using var c = db.Open();
        Assert.Equal(2402, c.Number("SELECT SUM(bytes_sent) FROM connections"));
        Assert.Equal(3603, c.Number("SELECT SUM(bytes_received) FROM samples"));
        Assert.InRange(c.Number("SELECT COUNT(*) FROM samples"), 4, 5);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DisabledDetailedCaptureRetainsDashboard(bool engineOn)
    {
        options.Enabled = engineOn;
        options.Storage.TrackFlows = false;
        options.Storage.DnsEvents = false;
        await using (var pipeline = new EventPipeline(db, () => options, engine, true))
        {
            await pipeline.WriteAsync(new(Flow: Packet(1, tx: 123)));
            await pipeline.WriteAsync(new(Dns: new(now, Chrome, "example.test", 1, "NOERROR", [])));
        }
        Assert.Empty(db.Flows(0, long.MaxValue));
        Assert.Empty(db.Dns(0, long.MaxValue));
        using var c = db.Open();
        Assert.Equal(123, c.Number("SELECT SUM(bytes_sent) FROM samples"));
    }

    [Theory]
    [InlineData("api.site.co.uk.", "site.co.uk")]
    [InlineData("news.foo.github.io", "foo.github.io")]
    [InlineData("a.b.c.ck", "b.c.ck")]
    [InlineData("x.www.ck", "www.ck")]
    [InlineData("SHOP.BÜCHER.DE.", "xn--bcher-kva.de")]
    [InlineData("localhost", null)]
    [InlineData("co.uk", null)]
    [InlineData("192.0.2.1", null)]
    [InlineData("a..com", null)]
    public void OfflineSuffixRules(string name, string? expected)
    {
        Assert.True(PublicSuffixList.Current.Available);
        Assert.Equal(expected, PublicSuffixList.Current.Registered(name));
    }

    [Fact]
    public async Task DnsStatusEmptyAnswersDedupDebugAndProcessIsolation()
    {
        var p = Chrome with { Pid = 32, CreatedMs = now - 1500 };
        options.Storage.DnsDebug = true;
        var d = new DnsEvent(now, p, "Api.EXAMPLE.CO.UK.", 1, null, [], 800) { EventId = 3006, QueryOptions = "10" };
        await using (var runner = new EventPipeline(db, () => options, engine, true))
        {
            foreach (var e in new[]{
                d,d with{EventId=3020,QueryStatus=0},d with{TimeMs=now+30,EventId=3008,QueryStatus=9003},
                d with{TimeMs=now+400,EventId=3008,QueryStatus=9003},
                d with{TimeMs=now+410,EventId=3008,QueryStatus=9501,QType=28},
                d with{TimeMs=now+430,EventId=3008,QueryStatus=0,Process=p with{Pid=33},
                    Answers=DnsTracker.Addresses("type: 5 alias.test;::ffff:192.0.2.9;192.0.2.9;2001:db8::1;")},
                d with{TimeMs=now+1100,EventId=3008,QueryStatus=123456},
                d with{TimeMs=now+3000,QName="unanswered.example"}})
                await runner.WriteAsync(new(Dns: e));
        }
        var rows = db.Dns(0, long.MaxValue).ToArray();
        Assert.Equal(5, rows.Length);
        Assert.Equal(new string?[] { "NXDOMAIN", "NODATA", "NOERROR", "WINDOWS_123456", null }, rows.Select(r => r.Rcode));
        Assert.Empty(rows[0].Answers);
        Assert.Equal("example.co.uk", rows[0].RegisteredDomain);
        Assert.Equal(33, rows[2].Process!.Pid);
        Assert.Equal(new[] { "192.0.2.9", "2001:db8::1" }, rows[2].Answers);
        Assert.All(rows, r => Assert.Null(r.TtlSeconds));
        using var c = db.Open();
        Assert.Equal(8, c.Number("SELECT COUNT(*) FROM dns_debug"));
    }

    [Fact]
    public async Task DnsOnlyUsesAnswersAsObservations()
    {
        await using (var pipeline = new EventPipeline(db, () => options, engine, true))
        {
            await pipeline.WriteAsync(new(Dns: new DnsEvent(now, Chrome, "www.example.co.uk", 1, null, ["192.0.2.9"]) { EventId = 3008, QueryStatus = 0 }));
            await pipeline.WriteAsync(new(Flow: Packet(10, tx: 1) with { Domain = null }));
        }
        Assert.Equal("www.example.co.uk", Assert.Single(db.Flows(0, long.MaxValue)).Domain);
        Assert.Equal(0, db.StorageStats().Debug);
    }

    [Fact]
    public async Task BackgroundFlushPublishesOpenFlowBeforeShutdown()
    {
        options.ProcessContext = false; // use the actual 5-second worker without touching Windows processes
        long id;
        await using (var pipeline = new EventPipeline(db, () => options, engine, false))
        {
            pipeline.Post(new(Flow: Packet(0, tx: 32)));
            using var timeout = new CancellationTokenSource(12000);
            while (db.StorageStats().Active == 0) await Task.Delay(100, timeout.Token);
            var active = Assert.Single(db.Flows(0, long.MaxValue));
            Assert.False(active.Closed);
            id = active.FlowId;
            pipeline.Post(new(Flow: Packet(5500, rx: 512)));
            pipeline.Post(new(Flow: Packet(5700, FlowKind.Disconnect)));
        }
        var end = Assert.Single(db.Flows(0, long.MaxValue));
        Assert.True(end.Closed);
        Assert.Equal(id, end.FlowId);
        Assert.Equal(512, end.Received);
        Assert.Equal(32, end.Sent);
    }

    [Fact]
    public async Task ObservedHostnameIsPreservedForAlertAndVtPivots()
    {
        const string host = "a.edge.example.co.uk";
        db.AddToWhitelist(new() { Dest = host });
        await Play(Packet(0, tx: 1) with { Process = Temp }, Packet(10, tx: 4, local: 50008) with { Domain = "other.example.co.uk" });
        var alert = Assert.Single(engine.List());
        Assert.Equal("example.co.uk", alert.Destination);
        Assert.Equal(host, alert.Target);
        Assert.Equal(host, JsonDocument.Parse(alert.Json()).RootElement.GetProperty("destination").GetProperty("domain").GetString());
        using var c = db.Open();
        Assert.Equal(1, c.Number("SELECT COUNT(*) FROM vt_recheck WHERE dest=$p0", host));
        var vt = new VirusTotalService(db, new SettingsStore(Path.Combine(folder, "local.json"))) { Engine = engine };
        vt.Apply(new() { Item = host, Malicious = 6, Total = 70 }, false);
        var updated = Assert.Single(engine.List());
        Assert.Equal(Temp.Path, updated.Process.Path);
        Assert.Equal(host, updated.Target);
        Assert.Contains("vt_destination", updated.Detectors);
    }

    [Fact]
    public async Task HourlyExportsCountDeltasAcrossHourBoundary()
    {
        var settings = new Settings { Detectors = options };
        options.Export.File = options.Export.Flows = true;
        var boundary = now - now % Database.Hour;
        await Play(Packet(boundary - now - 300, tx: 11), Packet(boundary - now + 30, tx: 3, rx: 7));
        Assert.Equal(14, Assert.Single(db.Flows(0, long.MaxValue)).Sent);
        var fake = new FakeSender { Offline = false };
        using var delivery = new Delivery(db, () => settings, fake);
        await delivery.Drain(boundary + 5000);
        await delivery.Drain(boundary + Database.Hour + 5000);
        var rows = fake.Items.Where(x => x.Kind == "flow").Select(x => JsonDocument.Parse(x.Body).RootElement).ToArray();
        Assert.Equal(2, rows.Length);
        Assert.Equal(11, rows[0].GetProperty("sent").GetInt64());
        Assert.Equal(3, rows[1].GetProperty("sent").GetInt64());
        Assert.Equal(7, rows[1].GetProperty("received").GetInt64());
    }

    [Fact]
    public async Task TrackingCanBeDisabledWithoutDisablingProcessRules()
    {
        options.Storage.TrackFlows = false;
        await Play(Packet(1, tx: 27) with { Process = Temp });
        Assert.Empty(db.Flows(0, long.MaxValue));
        Assert.Contains("R-UNSIGNED", Assert.Single(engine.List()).Detectors);
    }

    [Fact]
    public void OpenHourWaitsForFinalCounters()
    {
        var storage = options.Storage;
        long before = -30 * Database.Day;
        var tracker = new FlowTracker();
        tracker.Ingest(Packet(before, tx: 12), storage);
        db.CommitSeries(tracker.Dirty, [], [], [], [], []);
        tracker.Committed();
        db.Retain(storage, now);
        Assert.Equal(1, db.StorageStats().Active);
        Assert.Equal(0, db.StorageStats().FlowHours);
        tracker.Ingest(Packet(before + 500, tx: 9), storage);
        tracker.Ingest(Packet(before + 800, FlowKind.Disconnect), storage);
        db.CommitSeries(tracker.Dirty, [], [], [], [], []);
        db.Retain(storage, now);
        using var c = db.Open();
        Assert.Equal(21, c.Number("SELECT bytes_sent FROM flow_rollup_hourly"));
        Assert.Equal(0, c.Number("SELECT COUNT(*) FROM flow_events"));
    }

    [Fact]
    public void RetentionRollsOnlyClosedHoursAndPreservesAlerts()
    {
        var storage = options.Storage;
        long hour = now - now % Database.Hour - 16 * Database.Day;
        long ancient = hour - 181 * Database.Day;
        FlowEvent At(long time, int port, long bytes) => Packet(0, tx: bytes, port: port) with { TimeMs = time, LastMs = time };
        DnsEvent D(long time, string label, string code) => new(time, Chrome, label + ".example.co.uk", 1, code, []);
        db.StoreEvents([At(hour,80,40),At(hour+5,443,10),At(hour+8,80,5) with{ShortFailed=true},
            At(ancient,25,100),At(now,53,4)],
            [D(hour,"foo","NXDOMAIN"),D(hour+2000,"foo","NOERROR"),D(hour+4000,"bar","NXDOMAIN"),
            D(ancient,"lost","NOERROR"),D(now,"present","NOERROR")]);
        engine.Submit(S("keep", 80));
        db.Retain(storage, now);
        db.Retain(storage, now);
        using (var c = db.Open())
        {
            Assert.Equal(1, c.Number("SELECT COUNT(*) FROM flow_rollup_hourly WHERE flows=3 AND bytes_sent=55 AND uniq_ports=2 AND failed=1"));
            Assert.Equal(1, c.Number("SELECT COUNT(*) FROM dns_rollup_hourly WHERE queries=3 AND nxdomain=2 AND uniq_subdomains=2 AND registered_domain='example.co.uk'"));
            Assert.Equal(1, c.Number("SELECT COUNT(*) FROM flow_events"));
            Assert.Equal(1, c.Number("SELECT COUNT(*) FROM dns_events"));
        }
        db.Retain(storage, now + 200 * Database.Day);
        Assert.Single(engine.List());
        Assert.Equal(0, db.StorageStats().FlowHours);
        Assert.Equal(0, db.StorageStats().DnsHours);
    }

    [Fact]
    public void InterruptedArchiveLeavesOriginalsAndNoDuplicates()
    {
        var o = options.Storage;
        long old = now - 20 * Database.Day;
        db.StoreEvents([], Enumerable.Range(0, 2103).Select(i => new DnsEvent(old, Chrome, $"x{i}.example.com", 1, "NXDOMAIN", [])));
        using var c = db.Open();
        c.Exec("""
            CREATE TRIGGER injected_failure BEFORE DELETE ON dns_events WHEN old.id=2050
             BEGIN SELECT RAISE(ABORT,'interrupted'); END;
            """);
        Assert.Throws<SqliteException>(() => db.Retain(o, now));
        Assert.Equal(2103, c.Number("SELECT COUNT(*) FROM dns_events"));
        Assert.Equal(0, c.Number("SELECT COUNT(*) FROM dns_rollup_hourly"));
        c.Exec("DROP TRIGGER injected_failure");
        db.Retain(o, now);
        Assert.Equal(2103, c.Number("SELECT uniq_subdomains FROM dns_rollup_hourly"));
        Assert.Equal(0, c.Number("SELECT COUNT(*) FROM dns_events"));
    }

    [Fact]
    public void MaintenanceRespectsPolicyAndVacuumSchedule()
    {
        var clock = DateTimeOffset.Now;
        var o = options.Storage;
        o.MaintenanceHour = clock.Hour; o.AutoRetention = false;
        using var service = new HistoryMaintenance(db, () => o);
        service.Run(clock);
        Assert.Null(db.GetMeta("series_maintenance"));
        o.AutoRetention = true;
        service.Run(clock);
        var first = db.GetMeta("series_vacuum");
        Assert.NotNull(first);
        service.Run(clock.AddDays(1));
        Assert.Equal(first, db.GetMeta("series_vacuum"));
        service.Run(clock.AddDays(7));
        Assert.NotEqual(first, db.GetMeta("series_vacuum"));
        o.RawDays = 190;
        Assert.NotNull(o.Validate());
    }

    [Fact]
    public void MigrationPreservesPhaseOneSnapshotsAndBackup()
    {
        var path = Path.Combine(folder, "phase1.db");
        var f = Packet(0, tx: 64);
        var d = new DnsEvent(now, Chrome, "old.example.com", 1, "NOERROR", []);
        using (var c = new SqliteConnection("Data Source=" + path))
        {
            c.Open();
            c.Exec("""
                CREATE TABLE schema_version(version INTEGER NOT NULL);
                INSERT INTO schema_version VALUES(1),(2);
                CREATE TABLE flow_events(id INTEGER PRIMARY KEY,ts_start_ms INTEGER,ts_last_ms INTEGER,image_key TEXT,
                  proto TEXT,local_ip TEXT,local_port INTEGER,remote_ip TEXT,remote_port INTEGER,domain TEXT,dest_key TEXT,
                  bytes_sent INTEGER,bytes_recv INTEGER,is_internal INTEGER,body TEXT);
                CREATE TABLE dns_events(id INTEGER PRIMARY KEY,ts_ms INTEGER,image_key TEXT,qname TEXT,qtype INTEGER,
                  rcode TEXT,answers TEXT,ttl INTEGER,body TEXT);
                CREATE TABLE process_instances(id INTEGER PRIMARY KEY,body TEXT);
                CREATE TABLE alerts(id INTEGER PRIMARY KEY,updated_ms INTEGER);
                CREATE TABLE seen_pairs(image_key TEXT,dest_key TEXT);
                CREATE TABLE health_log(id INTEGER PRIMARY KEY);
                INSERT INTO flow_events(id,ts_start_ms,ts_last_ms,body) VALUES(1,$p0,$p0,$p1);
                INSERT INTO dns_events(id,ts_ms,body) VALUES(1,$p0,$p2);
                """, now, JsonSerializer.Serialize(f), JsonSerializer.Serialize(d));
        }
        var upgraded = new Database(path);
        upgraded.Initialize();
        upgraded.Initialize();
        Assert.True(Assert.Single(upgraded.Flows(0, long.MaxValue)).Closed);
        Assert.Equal("example.com", Assert.Single(upgraded.Dns(0, long.MaxValue)).RegisteredDomain);
        Assert.Single(Directory.GetFiles(folder, "phase1.db.before-v3*.bak"));
        using var check = upgraded.Open();
        Assert.Equal(10, check.Number("SELECT MAX(version) FROM schema_version"));
    }
}
