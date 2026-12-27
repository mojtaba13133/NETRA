using System.IO;
using System.Net;
using NetWatch.Capture;
using NetWatch.Data;
using NetWatch.Detect;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    [Fact] public void PacketEvidenceMillisecondsRoundTripExactly()
    {
        long[] times=Enumerable.Range(0,1024).Select(i=>1797894605762L+i).ToArray();
        using var stream=new MemoryStream();
        CaptureFile.Write(stream,times.Select(t=>new Frame(t,1,[1],1)),1048576);
        stream.Position=0;
        Assert.Equal(times,CaptureFile.Read(stream).Select(p=>p.Time));
    }
    [Fact] public void PacketEvidenceIsOptInBoundedAndExpires()
    {
        var o=new PacketOptions{RingMiB=1,RingSeconds=60,FileMiB=1};
        var ring=new PacketRing(o);
        var big=Packet(now,new byte[15000]);
        ring.Add(Peer,big);Assert.Equal(0,ring.Bytes);
        o.Evidence=true;
        for(int i=0;i<200;i++)ring.Add(Peer,big with{Time=now+i});
        var matching=ring.For(Peer,now,now+200);
        Assert.InRange(matching.Length,1,69);Assert.InRange(ring.Bytes,1,1048576);
        Assert.Empty(ring.For(Peer with{Port=8080},now,now+200));
        ring.Trim(now+61000);Assert.Equal(0,ring.Bytes);
        db.SaveEvidence(23,now,Enumerable.Repeat(big,150).ToArray(),o);
        string file=db.EvidencePath(23)!;
        Assert.True(File.Exists(file));Assert.InRange(new FileInfo(file).Length,1,1048576);
        using(var input=File.OpenRead(file))
        {
            var packets=CaptureFile.Read(input).ToList();
            Assert.NotEmpty(packets);Assert.Equal(now,packets[0].Time);Assert.Equal(big.Bytes,packets[0].Bytes);
        }
        db.ExpireEvidence(now+29*Database.Day,30);Assert.True(File.Exists(file));
        db.ExpireEvidence(now+31*Database.Day,30);Assert.Null(db.EvidencePath(23));Assert.False(File.Exists(file));
    }
    [Fact] public void PacketEvidenceAttachesOnlyMatchingFlowAtHighSeverity()
    {
        var settings=PacketSettings();settings.Current.Packets.Evidence=true;
        var f=Correlated();
        using var inspector=new PacketInspector(db,settings,engine,new(),IsMine);
        inspector.Accept(Packet(now,HelloRecord(),port:8443));
        inspector.Accept(Packet(now,HelloRecord()));
        var low=engine.Submit(Signal.From(f,"low",35,"fixture",new()))!;
        inspector.Flush(now+10);
        Assert.Null(db.EvidencePath(low.Id));
        var high=engine.Submit(Signal.From(f,"R-TEST",64,"fixture",new()))!;
        Assert.Equal("High",high.Severity);
        inspector.Flush(now+20);
        using var stream=File.OpenRead(db.EvidencePath(high.Id)!);
        var frame=Assert.Single(CaptureFile.Read(stream));
        Assert.Equal(Peer,PacketReader.Decode(frame,IsMine)!.Socket);
    }
    [Fact] public void PacketDecoderUnderstandsV6AndRejectsFragmentsAndForeignTraffic()
    {
        byte[] bytes=new byte[48+8];bytes[0]=0x60;bytes[5]=16;bytes[6]=17;
        IPAddress.Parse("2001:db8::1").GetAddressBytes().CopyTo(bytes,8);
        IPAddress.Parse("2001:db8::3").GetAddressBytes().CopyTo(bytes,24);
        Two(58321).CopyTo(bytes,40);Two(443).CopyTo(bytes,42);Two(16).CopyTo(bytes,44);
        var packet=PacketReader.Decode(new(now,101,bytes,bytes.Length),a=>a.ToString()=="2001:db8::1");
        Assert.Equal(8,packet!.Length);Assert.Equal("UDP",packet.Socket.Protocol);
        var frag=Packet(now,HelloRecord());
        Assert.Null(PacketReader.Decode(frag,_=>false));
        frag.Bytes[20]=32;Assert.Null(PacketReader.Decode(frag,IsMine));
        var random=new Random(934);
        for(int n=0;n<1500;n++)
        {
            var data=new byte[random.Next(512)];
            random.NextBytes(data);
            PacketReader.Decode(new(now,n%2==0?1:101,data,data.Length),IsMine);
            PacketReader.Dns(data,false,out _);
        }
    }

    [Fact] public void PacketSocketOwnerTablesAvoidAmbiguousUdpBindings()
    {
        var tcp=new byte[28];tcp[0]=1;
        IPAddress.Parse(Peer.Local).GetAddressBytes().CopyTo(tcp,8);
        Two(Peer.LocalPort).CopyTo(tcp,12);
        IPAddress.Parse(Peer.Remote).GetAddressBytes().CopyTo(tcp,16);
        Two(Peer.Port).CopyTo(tcp,20);tcp[24]=56;
        Assert.Equal(56,SocketOwners.Parse(tcp,true,false)[Peer]);
        var udp=new byte[28];udp[0]=2;
        Two(53000).CopyTo(udp,8);Two(53000).CopyTo(udp,20);udp[12]=64;udp[24]=75;
        Assert.Equal(0,Assert.Single(SocketOwners.Parse(udp,false,false)).Value);
    }
    [Fact] public async Task PacketFallbackRotationAndDedupLeaveSystemFiltersAlone()
    {
        var calls=new List<string>();
        var status=new PacketMetrics();
        var input=Packet(now,HelloRecord());
        var dir=Path.Combine(folder,"packet-rotation");
        Task<bool> Fake(string[] args)
        {
            calls.Add(args[0]);
            if(args[0]=="start")File.WriteAllText(args[^1],"test");
            if(args[0]=="etl2pcap")
            {
                using var output=File.Create(args[^1]);
                CaptureFile.Write(output,[input,input with{Component=1},input with{Time=now+5}],50000);
            }
            return Task.FromResult(true);
        }
        var backend=new PktmonSource(new(),dir,Fake);
        var frames=new List<Frame>();
        Assert.True(await backend.Rotate(frames.Add,status,default,1));
        Assert.Equal(["start","stop","etl2pcap"],calls);
        Assert.Equal(2,frames.Count);Assert.Equal(1,status.Duplicates);
        Assert.Empty(Directory.GetFiles(dir));
        calls.Clear();
        var conflict=new PktmonSource(new(),dir,args=>{calls.Add(args[0]);return Task.FromResult(false);});
        Assert.False(await conflict.Rotate(frames.Add,status,default,1));
        Assert.Equal(["start"],calls);
        Assert.Contains("unavailable",status.State);
        calls.Clear();
        using var cancel=new CancellationTokenSource(40);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>backend.Rotate(frames.Add,status,cancel.Token));
        Assert.Equal(["start","stop"],calls);
        Assert.Empty(Directory.GetFiles(dir));
    }

    [Fact] public void PacketFirstNPerDirectionTruncationAndExclusions()
    {
        var s=PacketSettings();
        var m=new PacketMetrics();s.Current.Packets.FirstPackets=1;
        using var scanner=new PacketInspector(db,s,engine,m,IsMine);
        var bytes=HelloRecord();
        scanner.Accept(Packet(now,bytes[..45],wire:bytes.Length));
        scanner.Accept(Packet(now+10,bytes));scanner.Accept(Packet(now+11,HelloRecord(server:true),true));
        scanner.Flush(now+9000);
        Assert.Equal(1,m.Skipped);Assert.Equal(1,m.Truncated);
        using var c=db.Open();
        Assert.Equal(0,c.Number("SELECT count(*) FROM tls_fingerprints WHERE ja4 IS NOT NULL"));
        Assert.Equal(1,c.Number("SELECT count(*) FROM tls_fingerprints WHERE ja3s IS NOT NULL"));
        s.Current.ExcludedCidrs=["203.0.113.0/24"];s.Save(s.Current);
        using var excluded=new PacketInspector(db,s,engine,m,IsMine);
        excluded.Accept(Packet(now,bytes));excluded.Flush(now+9000);
        Assert.Equal(0,c.Number("SELECT count(*) FROM tls_fingerprints WHERE ja4 IS NOT NULL"));
    }
    sealed class SampleSource(Action entered,Action finished):IPacketSource
    {
        public async Task Run(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel)
        {
            entered();
            try{await Task.Delay(Timeout.Infinite,cancel);}
            finally{finished();}
        }
    }
    [Fact] public async Task PacketServiceStartsAndStopsOnSettingsWithoutRestart()
    {
        var store=PacketSettings();
        var start=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var service=new PacketService(db,store,engine,_=>new SampleSource(()=>start.TrySetResult(),()=>finish.TrySetResult()));
        Assert.False(store.Current.Packets.Enabled);Assert.False(start.Task.IsCompleted);
        store.Current.Packets=new(){Enabled=true};
        Assert.NotNull(store.Current.Packets.Validate());store.Save(store.Current);
        Assert.False(start.Task.IsCompleted);
        store.Current.Packets.NoticeAccepted=true;
        store.Save(store.Current);
        await start.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(PacketService.Overloaded(16,0,store.Current.Packets));
        Assert.True(PacketService.Overloaded(1,8001,store.Current.Packets));
        Assert.False(PacketService.Overloaded(1,500,store.Current.Packets));
        store.Current.Packets=new();store.Save(store.Current);
        await finish.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("Off",service.Metrics.State);
    }
    [Fact] public void PacketUpgradesV8WithoutLosingHistory()
    {
        var migrated=new Database(Path.Combine(folder,"v8.db"));
        using(var c=migrated.Open())c.Exec("""
            CREATE TABLE schema_version(version INTEGER);
            INSERT INTO schema_version VALUES(8);
            CREATE TABLE alerts(id INTEGER PRIMARY KEY,title TEXT);
            INSERT INTO alerts VALUES(4,'existing');
            """);
        migrated.Initialize();migrated.Initialize();
        using var check=migrated.Open();
        Assert.Equal(10,check.Number("SELECT max(version) FROM schema_version"));
        Assert.Equal(4,check.Number("SELECT id FROM alerts WHERE title='existing'"));
        Assert.Equal(0,check.Number("SELECT count(*) FROM packet_evidence"));
        Assert.Single(Directory.GetFiles(folder,"v8.db.before-v9*.bak"));
    }

    sealed class OverloadSource:IPacketSource
    {
        public async Task Run(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel)
        {
            for(int i=0;i<101;i++)receive(new(Data.Database.Now,1,[],0));
            await Task.Delay(Timeout.Infinite,cancel);
        }
    }

    [Fact] public async Task PacketServiceAutoPausesAndReportsDropsUnderLoad()
    {
        var settings=PacketSettings();
        settings.Current.Packets=new(){Enabled=true,NoticeAccepted=true,MaxPacketsSecond=50};
        using var service=new PacketService(db,settings,engine,_=>new OverloadSource());
        using var timeout=new CancellationTokenSource(6000);
        while(Interlocked.Read(ref service.Metrics.Paused)==0)await Task.Delay(50,timeout.Token);
        Assert.Equal(51,service.Metrics.Dropped);
        Assert.Equal(1,service.Metrics.Paused);
    }

    [Fact] public void PacketDetectionDefaultsValidationAndMissingAdapterGrace()
    {
        var o=new PacketOptions();Assert.Null(o.Validate());
        Assert.False(o.Enabled);Assert.False(o.Evidence);Assert.Equal(512,o.SnapLength);
        o.FileMiB=6;Assert.NotNull(o.Validate());
        o.FileMiB=5;o.RingMiB=21;Assert.NotNull(o.Validate());
        o.RingMiB=20;o.BadFingerprints=["invalid"];Assert.NotNull(o.Validate());
        if(!File.Exists(NpcapSource.Driver))Assert.False(NpcapSource.Available());
    }

    [Fact] public void PacketCompactionRemovesOrphanMetadataAndMaintainsBaseline()
    {
        var s=PacketSettings();
        var flow=Correlated();
        db.SavePacket(flow,new(now,Peer,true,"TLS",TlsMetadata.ParseHello(HelloRecord().AsSpan(9),false)));
        using var c=db.Open();
        Assert.Equal(1,c.Number("SELECT count(*) FROM tls_fingerprints"));
        db.Retain(s.Current.Detectors.Storage,now+(s.Current.Detectors.Storage.RawDays+2)*Database.Day);
        Assert.Equal(0,c.Number("SELECT count(*) FROM tls_fingerprints"));
        Assert.Equal(0,c.Number("SELECT count(*) FROM packet_protocol"));
        Assert.Equal(2,db.Fingerprints().Count);
    }

    [Fact] public async Task PacketFallbackPreservesExplicitComponentIdsAcrossConversion()
    {
        var dir=Path.Combine(folder,"packet-ids");
        var metrics=new PacketMetrics();
        var frames=new List<Frame>();
        List<int> seen=[];
        var backend=new PktmonSource(new(){PktmonComponents=[17,31]},dir,args=>{
            if(args[0]=="etl2pcap")
            {
                seen.Add(int.Parse(args[^1]));
                using var output=File.Create(args[3]);
                CaptureFile.Write(output,[Packet(now,HelloRecord())],4096);
            }
            return Task.FromResult(true);
        });
        Assert.True(await backend.Rotate(frames.Add,metrics,default,1));
        Assert.Equal([17,31],seen);Assert.Equal(17,Assert.Single(frames).Component);
        Assert.Equal(1,metrics.Duplicates);Assert.Empty(Directory.GetFiles(dir));
    }
}
