using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    static MemoryStream ZipNames(string names)
    {
        var buffer=new MemoryStream();
        using(var z=new ZipArchive(buffer,ZipArchiveMode.Create,true))
        using(var writer=new StreamWriter(z.CreateEntry("top.csv").Open()))
            writer.Write(names);
        buffer.Position=0;
        return buffer;
    }

    sealed class RankedServer(Func<HttpRequestMessage,HttpResponseMessage> handler):HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken cancel)
            =>Task.FromResult(handler(req));
    }

    [Fact] public async Task RankedDomainsRefreshAtomicallyWithValidation()
    {
        var p=db.Popularity;
        Assert.Null(p.Rank("www.example.org"));
        var stamp=DateTimeOffset.FromUnixTimeSeconds(1760000000);
        using var buffer=ZipNames("1,example.org\n2,domain.co.uk\n3,pastebin.com\n");
        using var client=new HttpClient(new RankedServer(req=>
        {
            Assert.Equal("https",req.RequestUri!.Scheme);
            if(req.Headers.IfModifiedSince==stamp)return new(HttpStatusCode.NotModified);
            var content=new ByteArrayContent(buffer.ToArray());
            content.Headers.LastModified=stamp;
            return new(HttpStatusCode.OK){Content=content};
        }));
        await p.Refresh(3,default,client);
        var generation=p.Generation;
        Assert.Equal(2,p.Rank("API.Domain.co.uk."));
        Assert.Null(p.Rank("longrandomfakevalue.xyz"));
        Assert.Equal(3,p.Metadata()!.Rows);
        await p.Refresh(3,default,client);
        Assert.Equal(generation,p.Generation);
        await Assert.ThrowsAsync<InvalidDataException>(()=>p.Refresh(4,default,client));
        Assert.Equal(1,p.Rank("example.org"));
        using var oversize=new HttpClient(new RankedServer(_=>{
            var content=new ByteArrayContent([]);
            content.Headers.ContentLength=50000001;
            return new(HttpStatusCode.OK){Content=content};
        }));
        await Assert.ThrowsAsync<InvalidDataException>(()=>p.Refresh(3,default,oversize));
        var store=new SettingsStore(Path.Combine(folder,"preferences.json"));
        var intelligence=new IpIntelligenceService(store,db);
        Assert.False(intelligence.SkipAge("example.org"));
        store.Current.Detectors.Behaviour.UsePopularityList=true;
        Assert.True(intelligence.SkipAge("cdn.example.org"));
        await p.Clear(default);
        Assert.Null(p.Metadata());
        Assert.False(intelligence.SkipAge("example.org"));
    }

    [Fact] public void PopularityNeverSuppressesSharedOrStrongEvidence()
    {
        using var zip=ZipNames("1,example.org\n2,github.com\n3,pastebin.com\n");
        db.Popularity.Import(zip,3,null,default);
        var detector=new TunnelDetector(Policy());
        Signal[] Run(string host,bool strong=false)
        {
            long t=End/H*H;
            var rows=Enumerable.Range(0,strong?210:50).Select(i=>Q(t+i*1000,(strong?LabelAt(i):"a"+i)+"."+host,type:16));
            return detector.Detect(rows,new FakeWindow(),t+300000,0).ToArray();
        }
        Assert.Single(Run("example.org"));
        options.Behaviour.UsePopularityList=true;
        Assert.Empty(Run("example.org"));
        Assert.Single(Run("github.com"));
        Assert.Single(Run("pastebin.com"));
        Assert.Single(Run("example.org",true));
        using var c=db.Open();
        c.Exec("UPDATE popular_domains SET rank=10001 WHERE domain='example.org'");
        Assert.Single(Run("example.org"));
    }

    [Fact] public void ModelRefreshesOnListChangeWithoutRestart()
    {
        options.Behaviour.UsePopularityList=true;
        var d=new DgaDetector(Policy());
        var rows=Enumerable.Range(0,25).Select(i=>Q(End-i*1000,LabelAt(i)+".test","NXDOMAIN")).ToList();
        Signal Run()=>d.Detect(rows,db,End,0).First(s=>s.Detector=="dns_nxdomain");
        Assert.Null(Run().Evidence["bigram_threshold"]);
        using var zip=ZipNames(string.Join("\n",Enumerable.Range(1,60).Select(i=>$"{i},sample{i}.test")));
        db.Popularity.Import(zip,60,null,default);
        Assert.True(Run().Evidence["bigram_threshold"]!.GetValue<double>()<0);
        options.Behaviour.UsePopularityList=false;
        Assert.Null(Run().Evidence["bigram_threshold"]);
    }
}
