using System.IO;
using System.Net.Sockets;
using NetWatch.Data;
using NetWatch.Response;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    sealed class DomainRules:IRuleStore
    {
        internal readonly Dictionary<string,string> Targets=[];
        internal int FailUpdates;
        public void Add(string name,string? app,string? ips,bool inbound)=>Targets.Add(name,ips!);
        public bool Exists(string name)=>Targets.ContainsKey(name);
        public void Remove(string name)=>Targets.Remove(name);
        public void Update(string name,string ips)
        {
            if(name.EndsWith("_out") && FailUpdates-->0)throw new IOException("Synthetic failure");
            Assert.True(Exists(name));
            Targets[name]=ips;
        }
    }

    [Fact] public async Task DomainBlockDnsMergesLiveAndCurrentAnswersWarnsOnSharedAddresses()
    {
        var b=new TimedBlocks(db,new DomainRules());
        db.StoreEvents([],[
            new(now-500,null,"cdn.example",1,"NOERROR",["192.0.2.1"],60),
            new(now-3000,null,"cdn.example",1,"NOERROR",["192.0.2.2"],1),
            new(now-500,null,"another.example",1,"NOERROR",["192.0.2.1"],30)]);
        var plan=await b.ResolveDomain("CDN.example.",now,(name,_)=>{
            Assert.Equal("cdn.example.",name);
            return Task.FromResult(new[]{"192.0.2.1","127.0.0.1","10.0.0.2","2001:db8::1","fc00::1","192.0.2.3"});
        },default);
        Assert.True(plan.Shared);
        Assert.Equal(["192.0.2.1","192.0.2.3","2001:db8::1"],plan.Addresses);
        var cached=await b.ResolveDomain("cdn.example",now,(_,_)=>throw new SocketException(),default);
        Assert.True(cached.Cached);
        Assert.Equal("192.0.2.1",Assert.Single(cached.Addresses));
        await Assert.ThrowsAsync<IOException>(()=>b.ResolveDomain("cdn.example",now,
            (_,_)=>Task.FromResult(new[]{"192.168.10.1"}),default));
    }
    [Fact] public async Task DomainBlockRefreshRotatesBothDirectionsAndCleansUp()
    {
        var fw=new DomainRules();
        var b=new TimedBlocks(db,fw);
        string name=b.Create("domain","host.example",["192.0.2.1"],null,false,"test",42,now,1,10);
        int count=0;
        Task<string[]> Lookup(string host,CancellationToken cancel)
        {
            count++;
            return Task.FromResult(new[]{"2001:db8::2","192.0.2.4"});
        }
        await b.RefreshDue(now+599999,()=>10,Lookup,default);
        await b.RefreshDue(now+600000,()=>null,Lookup,default);
        Assert.Equal(0,count);
        await b.RefreshDue(now+600000,()=>10,Lookup,default);
        Assert.Equal(1,count);
        var row=Assert.Single(b.List());
        Assert.Equal(now+1200000,row.Next);
        Assert.Equal("192.0.2.4,2001:db8::2",row.Addresses);
        Assert.All(fw.Targets.Values,a=>Assert.Equal(row.Addresses,a));
        b.Remove(name);
        Assert.Empty(fw.Targets);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT COUNT(*) FROM domain_refresh"));
        Assert.Equal(1,c.Number("SELECT COUNT(*) FROM config_audit WHERE action='domain refreshed'"));
    }
    [Fact] public async Task DomainBlockRollbackAndCrashRecoveryKeepOriginalPair()
    {
        var fw=new DomainRules{FailUpdates=2};
        var b=new TimedBlocks(db,fw);
        b.Create("domain","host.example",["192.0.2.1"],null,false,"test",42,now,1,10);
        await b.RefreshDue(now+600000,()=>10,(_,_)=>Task.FromResult(new[]{"192.0.2.2"}),default);
        Assert.Equal("Rollback pending",Assert.Single(b.List()).Issue);
        var next=new TimedBlocks(db,fw);
        await next.RefreshDue(now+601000,()=>null,(_,_)=>throw new Exception(),default);
        Assert.All(fw.Targets.Values,a=>Assert.Equal("192.0.2.1",a));
        Assert.Null(Assert.Single(b.List()).Restore);
        await b.RefreshDue(now+700000,()=>10,(_,_)=>throw new TimeoutException(),default);
        Assert.Equal("Refresh failed",Assert.Single(b.List()).Issue);
        Assert.Equal(2,fw.Targets.Count);
    }
    [Fact] public async Task DomainBlockLegacyAndExpiredSkipLookupAndConcurrentUnblockWins()
    {
        var fw=new DomainRules();
        var b=new TimedBlocks(db,fw);
        b.Create("domain","old.example",["192.0.2.1"],null,false,"legacy",null,now,1);
        b.Create("domain","expired.example",["192.0.2.2"],60000,false,"expires",null,now,1,10);
        string name=b.Create("domain","latest.example",["192.0.2.3"],null,false,"new",null,now,1,10);
        int count=0;
        await b.RefreshDue(now+600000,()=>10,(host,_)=>{
            count++;
            b.Remove(name);
            return Task.FromResult(new[]{"192.0.2.4"});
        },default);
        Assert.Equal(1,count);
        b.Sweep(now+600000,1);
        Assert.Equal("old.example",Assert.Single(b.List()).Key);
        Assert.Equal(2,fw.Targets.Count);
    }
}
