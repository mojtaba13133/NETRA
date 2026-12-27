using System.IO;
using NetWatch.Data;
using NetWatch.Response;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    sealed class Profiles(Database db):IProfiles
    {
        internal readonly Dictionary<int,Profile> Data=new()
        {
            [1]=new(1,1,1,true),[2]=new(2,0,0,true),[4]=new(4,0,1,true)
        };
        internal readonly Dictionary<string,Permit> Allowed=[];
        public int FailSet;
        public bool FailRemove;
        public Profile Read(int profile)=>Data[profile];
        void Journaled()
        {
            using var c=db.Open();
            Assert.Equal(1,c.Number("SELECT COUNT(*) FROM response_session"));
        }
        public void Set(int profile,bool inbound,int action)
        {
            Journaled();
            if(profile==FailSet && action==0)throw new IOException("Synthetic failure");
            var p=Data[profile];
            Data[profile]=inbound?p with{Inbound=action}:p with{Outbound=action};
        }
        public void Allow(string name,Permit permit){Journaled();Allowed.Add(name,permit);}
        public void Remove(string name)
        {
            Journaled();
            if(FailRemove)throw new IOException();
            Allowed.Remove(name);
        }
    }

    [Fact] public void IsolationLockdownTimerAndExtensionRestoreAllDefaults()
    {
        long tick=0;
        var fw=new Profiles(db);
        var original=fw.Data.Values.ToArray();
        var manager=new Isolation(db,fw,()=>tick);
        manager.Start(false,[new("DNS","192.0.2.1",53,17)],15,now,true);
        Assert.All(fw.Data.Values,p=>Assert.Equal(0,p.Outbound));
        Assert.Equal(1,fw.Data[1].Inbound);
        Assert.Single(fw.Allowed);
        Assert.Throws<InvalidOperationException>(()=>manager.Start(true,[],1,now,true));
        Assert.Throws<InvalidOperationException>(()=>manager.Extend(15,now,false));
        tick=899999;manager.Tick(now+tick);
        Assert.NotNull(manager.Current);
        manager.Extend(15,now+tick,true);
        tick=900000;manager.Tick(now+tick);
        Assert.NotNull(manager.Current);
        tick=1800000;manager.Tick(now-100000); // wall clock moved backwards
        Assert.Null(manager.Current);
        Assert.Empty(fw.Allowed);
        Assert.Equal(original,fw.Data.Values);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM response_session"));
        Assert.Equal(1,c.Number("SELECT count(*) FROM config_audit WHERE action='isolation extended'"));
    }

    [Fact] public async Task IsolationQuarantineSurvivesRestartWithManagementOnly()
    {
        var o=new ResponseOptions{Management="192.0.2.0/24 3389 TCP\n2001:db8::1 22",Updates="192.0.2.5 443"};
        var permits=await Exceptions.Build(o,true,new(){Syslog=true},()=>throw new Exception(),(_,_)=>throw new Exception(),default);
        Assert.Equal(4,permits.Length);
        Assert.All(permits,p=>Assert.Equal("Management",p.Purpose));
        var fw=new Profiles(db);
        var original=fw.Data.Values.ToArray();
        var manager=new Isolation(db,fw);
        manager.Start(true,permits,15,now,true);
        Assert.All(fw.Data.Values,p=>Assert.True(p.Inbound==0 && p.Outbound==0));
        Assert.All(fw.Allowed.Keys,k=>Assert.StartsWith("NetWatch_quarantine_",k));
        new Isolation(db,fw).Recover();
        Assert.Empty(fw.Allowed);
        Assert.Equal(original,fw.Data.Values);
        new Isolation(db,fw).Recover();
    }

    [Fact] public void IsolationPartialStartAndFailedRestoreCanRetry()
    {
        var fw=new Profiles(db){FailSet=4,FailRemove=true};
        var original=fw.Data.Values.ToArray();
        var manager=new Isolation(db,fw);
        Assert.Throws<IOException>(()=>manager.Start(false,[new("DNS","192.0.2.2",53,6)],2,now,true));
        Assert.Equal("restoring",manager.Current!.State);
        Assert.Equal(original,fw.Data.Values);
        fw.FailRemove=false;
        manager.Tick(now);
        Assert.Null(manager.Current);Assert.Empty(fw.Allowed);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM response_session"));
    }

    [Fact] public void IsolationRefusesUnconfirmedOrUnboundedChanges()
    {
        var fw=new Profiles(db);
        var m=new Isolation(db,fw);
        Assert.Throws<InvalidOperationException>(()=>m.Start(false,[],15,now,false));
        Assert.Throws<InvalidDataException>(()=>m.Start(false,[],0,now,true));
        Assert.Throws<InvalidDataException>(()=>m.Start(true,[new("DNS","192.0.2.2",53,6)],1,now,true));
        fw.Data[1]=fw.Data[1] with{Enabled=false};
        Assert.Throws<InvalidOperationException>(()=>m.Start(true,[],15,now,true));
        Assert.Equal(1,fw.Data[1].Outbound);
        Assert.Null(m.Current);
    }

    [Fact] public async Task IsolationExceptionsScopeDnsAndExports()
    {
        var options=new ResponseOptions{Resolvers="192.0.2.53",Updates="192.0.2.80 443 TCP"};
        var permits=await Exceptions.Build(options,false,new(){Syslog=true,Host="sys.example",Port=514,Transport="UDP",
            Splunk=true,Url="https://reports.example:8088/collector"},()=>["192.0.2.53","2001:db8::53"],
            (_,_)=>Task.FromResult(new[]{"192.0.2.1"}),default);
        Assert.Equal(4,permits.Count(x=>x.Purpose=="DNS"));
        Assert.All(permits,x=>Assert.False(x.Inbound));
        Assert.Contains(permits,p=>p.Protocol==17 && p.Port==514 && p.App==Environment.ProcessPath);
        Assert.Contains(permits,p=>p.Port==8088 && p.Protocol==6 && p.App==Environment.ProcessPath);
        Assert.Contains(permits,p=>p.Purpose=="Updates");
    }
    [Theory]
    [InlineData("* 22")]
    [InlineData("0.0.0.0/0 3389 TCP")]
    [InlineData("192.0.2.8 70000")]
    [InlineData("203.0.113.1 22 BOTH")]
    public void IsolationRejectsBroadOrInvalidRules(string line)=>
        Assert.Throws<InvalidDataException>(()=>new ResponseOptions{Management=line}.Validate());

    [Fact] public void IsolationMigrationAndSettings()
    {
        var migrated=new Database(Path.Combine(folder,"v9.db"));
        using(var c=migrated.Open())c.Exec("""
            CREATE TABLE schema_version(version INTEGER);
            INSERT INTO schema_version VALUES(9);
            CREATE TABLE alerts(id INTEGER PRIMARY KEY,title TEXT);
            INSERT INTO alerts VALUES(3,'kept');
            """);
        migrated.Initialize();migrated.Initialize();
        using var check=migrated.Open();
        Assert.Equal(10,check.Number("SELECT max(version) FROM schema_version"));
        Assert.Equal(3,check.Number("SELECT id FROM alerts WHERE title='kept'"));
        Assert.Single(Directory.GetFiles(folder,"v9.db.before-v10*.bak"));
        var path=Path.Combine(folder,"settings.json");
        var store=new SettingsStore(path);
        Assert.Equal(15,store.Current.Response.Minutes);
        store.Current.Response=new(){Containment=false,DomainRefresh=false,Minutes=20};
        store.Save(store.Current);
        var read=new SettingsStore(path).Current.Response;
        Assert.False(read.Containment);Assert.False(read.DomainRefresh);Assert.Equal(20,read.Minutes);
    }
}
