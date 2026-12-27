using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NetWatch.Capture;
using NetWatch.Data;
using NetWatch.Detect;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    static readonly SocketKey Peer=new("192.0.2.11",53000,"203.0.113.12",443,"TCP");
    static readonly int[] Suites6=[0x1301,0x1302,0x1303,0xc02b,0xc02f,0xc02c,0xc030,0xcca9,0xcca8,0xc013,0xc014,0x9c,0x9d,0x2f,0x35];
    static readonly int[] Ext6=[0x0005,0x000a,0x000b,0x000d,0x0012,0x0015,0x0017,0x001b,0x0023,0x002b,0x002d,0x0033,0x4469,0xff01];
    static readonly int[] Sig6=[0x0403,0x0804,0x0401,0x0503,0x0805,0x0501,0x0806,0x0601];
    static byte[] Two(int n)=>[(byte)(n>>8),(byte)n];
    static byte[] Vec(byte[] data)=>[..Two(data.Length),..data];
    static byte[] Three(byte[] data)=>[(byte)(data.Length>>16),..Two(data.Length),..data];
    static byte[] HelloRecord(bool reverse=false,bool server=false)
    {
        byte[] name=Encoding.ASCII.GetBytes("portal.example");
        byte[] extensions=[];
        foreach(int type in (reverse?Ext6.Reverse():Ext6).Append(0).Append(16).Append(0xbaba))
        {
            byte[] value=type switch{
                0=>Vec([0,..Vec(name)]),10=>Vec([0,29,0,23]),11=>[1,0],16=>Vec([2,104,50]),
                13=>Vec(Sig6.SelectMany(Two).ToArray()),43=>[4,3,4,3,3],_=>[]};
            extensions=[..extensions,..Two(type),..Vec(value)];
        }
        byte[] client=[3,3,..new byte[32],0,..Vec(Suites6.Append(0xaaaa).SelectMany(Two).ToArray()),1,0,..Vec(extensions)];
        byte[] chosen=[3,3,..new byte[32],0,0x13,1,0,..Vec([0,43,0,2,3,4])];
        byte[] handshake=[(byte)(server?2:1),..Three(server?chosen:client)];
        return [22,3,1,..Vec(handshake)];
    }
    static Frame Packet(long at,byte[] payload,bool reverse=false,bool udp=false,int port=443,int? wire=null)
    {
        byte[] bytes=new byte[14+20+(udp?8:20)+payload.Length];
        bytes[12]=8;bytes[14]=0x45;bytes[23]=(byte)(udp?17:6);
        Two(bytes.Length-14+(wire??payload.Length)-payload.Length).CopyTo(bytes,16);
        IPAddress.Parse(reverse?Peer.Remote:Peer.Local).GetAddressBytes().CopyTo(bytes,26);
        IPAddress.Parse(reverse?Peer.Local:Peer.Remote).GetAddressBytes().CopyTo(bytes,30);
        Two(reverse?port:Peer.LocalPort).CopyTo(bytes,34);Two(reverse?Peer.LocalPort:port).CopyTo(bytes,36);
        if(udp)Two(8+(wire??payload.Length)).CopyTo(bytes,38);else bytes[46]=0x50;
        payload.CopyTo(bytes,bytes.Length-payload.Length);
        return new(at,1,bytes,bytes.Length);
    }
    SettingsStore PacketSettings()
    {
        var settings=new SettingsStore(Path.Combine(folder,"packet.json"));
        settings.Current.Detectors=options;options.LearningMode=false;
        return settings;
    }
    static bool IsMine(IPAddress a)=>a.ToString()==Peer.Local;
    FlowEvent Correlated()=>db.StoreEvents([new(now,Synthetic.App,Peer.Remote,Peer.Port,Domain:"portal.example",
        LocalIp:Peer.Local,LocalPort:Peer.LocalPort)],[]).Single();

    [Fact] public void PacketGoldenClientAndServerVectors()
    {
        const string expected="t13d1516h2_8daaf6152771_e5627efa2ab1";
        Assert.Equal("6d807ffa2a79",TlsMetadata.ShortHash(string.Join(',',Ext6.Select(x=>x.ToString("x4")))));
        Assert.Equal(expected,TlsMetadata.ClientCode('t',0x304,true,Suites6,[..Ext6,0,16],Sig6,"h2"u8.ToArray()));
        Assert.Equal("dd2i000000_000000000000_000000000000",TlsMetadata.ClientCode('d',0xfefd,false,[],[],[],[]));
        Assert.EndsWith("6d807ffa2a79",TlsMetadata.ClientCode('t',0x303,false,[],Ext6,[],[]));
        Assert.StartsWith("q13i0000bd",TlsMetadata.ClientCode('q',0x304,false,[],[],[],[0xbd]));
        var client=TlsMetadata.ParseHello(HelloRecord().AsSpan(9),false);
        var shuffled=TlsMetadata.ParseHello(HelloRecord(true).AsSpan(9),false);
        Assert.Equal("portal.example",client.Sni);Assert.Equal("h2",client.Alpn);
        Assert.Equal(expected,client.Ja4);
        Assert.Equal(client.Ja4,shuffled.Ja4);Assert.NotEqual(client.Ja3,shuffled.Ja3);
        var reply=TlsMetadata.ParseHello(HelloRecord(server:true).AsSpan(9),true);
        Assert.Equal(0x304,reply.Version);Assert.Null(reply.Ja4);Assert.Equal(12,reply.ServerHash!.Length);
        Assert.Equal(Convert.ToHexStringLower(MD5.HashData("771,4865,43"u8)),reply.Ja3S);
    }
    [Fact] public void PacketSplitRetryTruncatedAndGapHandling()
    {
        var hello=HelloRecord();
        var stream=new HandshakeStream();
        Assert.Empty(stream.Push(hello[..37],300,false));
        Assert.Empty(stream.Push(hello[..37],300,false));
        Assert.Single(stream.Push(hello[37..],337,false));Assert.True(stream.Done);
        var cut=new HandshakeStream();
        Assert.Empty(cut.Push(hello[..90],440,true));Assert.True(cut.Done);
        var gap=new HandshakeStream();
        Assert.Empty(gap.Push(hello[..24],100,false));
        Assert.Empty(gap.Push(hello[26..],126,false));Assert.True(gap.Done);
        Assert.Null(new InitialHello().Read([0x40,0,0]));
        Assert.Throws<InvalidDataException>(()=>TlsMetadata.ParseHello([3,3],false));
    }
    [Fact] public void PacketMatchesByTupleTimeAndDoesNotSaveRawBytes()
    {
        var settings=PacketSettings();
        var flow=Correlated();
        Assert.Equal(flow.FlowId,db.MatchPacket(Peer,now+2000)!.FlowId);
        Assert.Null(db.MatchPacket(Peer,now+2001));Assert.Null(db.MatchPacket(Peer with{LocalPort=555},now));
        var m=new PacketMetrics();
        using var inspector=new PacketInspector(db,settings,engine,m,IsMine);
        inspector.Accept(Packet(now,HelloRecord()));inspector.Accept(Packet(now+200,HelloRecord(server:true),true));
        inspector.Flush(now+9000);
        Assert.Equal(2,m.Matches);
        var result=Assert.Single(db.Investigate(new(now-1000,now+1000,"sni:portal.example ja4:t13*")));
        Assert.Equal(Synthetic.App.Path,result.Process!.Path);Assert.NotNull(result.JA3S);Assert.NotNull(result.JA3);
        Assert.Equal("TLS",result.Detected);
        Assert.Single(db.Investigate(new(now-1,now+1,"ja3:"+result.JA3+" server:"+result.ServerHash)));
        Assert.Equal(4,db.Fingerprints(Synthetic.App.ImageKey).Count);
        Assert.Empty(engine.List());Assert.False(Directory.Exists(db.EvidenceDirectory));Assert.Equal(0,m.RingBytes);
    }
    [Fact] public void PacketFingerprintHistoryAndProfileSignals()
    {
        var f=Correlated();
        var h=TlsMetadata.ParseHello(HelloRecord().AsSpan(9),false);
        var e=new Observation(now,Peer,true,"TLS",h);
        Assert.False(db.SavePacket(f,e));Assert.False(db.SavePacket(f,e));
        Assert.False(db.SavePacket(f,e with{Hello=h with{Ja3=new string('a',32)}}));
        var novel=e with{Hello=h with{Ja4="t13d1516h2_8daaf6152771_000000000000"}};
        Assert.True(db.SavePacket(f,novel));
        var d=new PacketDetector(db,new(){BadFingerprints=[h.Ja4!]},()=>options);
        var all=d.Evaluate(f,e,true).ToList();
        Assert.Contains(all,x=>x.Weight==70 && x.Detector=="tls_list");
        Assert.Contains(all,x=>x.Weight==25 && x.Baseline);
        Assert.DoesNotContain(all,x=>x.Detector=="tls_profile");
        var system=new ProcessContext(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32","task.exe"),
            Signer:"CN=Microsoft Windows",Signature:"Valid");
        Assert.Contains(d.Evaluate(f with{Process=system},e,false),x=>x.Detector=="tls_profile" && x.Weight==45);
        var other=f with{Domain=null};
        Assert.Contains(d.Evaluate(other,e,false),x=>x.Detector=="tls_sni");
        db.StoreEvents([],[new(now-1000,Synthetic.App,"portal.example",1,"NOERROR",[Peer.Remote])]);
        Assert.DoesNotContain(d.Evaluate(other,e,false),x=>x.Detector=="tls_sni");
    }
    [Fact] public void PacketCertificateDetailsAndBenignValidity()
    {
        using var key=RSA.Create(2048);
        var request=new CertificateRequest("CN=portal.example",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        var san=new SubjectAlternativeNameBuilder();san.AddDnsName("portal.example");san.AddDnsName("alias.example");
        request.CertificateExtensions.Add(san.Build());
        using var x=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(2));
        var info=TlsMetadata.ReadCertificate(Three(Three(x.RawData)));
        Assert.Equal(2048,info.KeyBits);Assert.Equal(2,info.SanCount);Assert.True(info.SelfSigned);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(x.RawData)),info.Sha256);
        var d=new PacketDetector(db,new(),()=>options);
        var f=Correlated();
        var e=new Observation(now,Peer,false,Certificate:info);
        Assert.Equal([10,15,25],d.Evaluate(f,e,false).Select(s=>s.Weight).Order().ToArray());
        var normal=info with{SelfSigned=false,From=now-20*Database.Day,Until=now+200*Database.Day};
        Assert.Empty(d.Evaluate(f,e with{Certificate=normal},false));
        Assert.Empty(d.Evaluate(f with{Internal=true},e,false));
        var stream=new HandshakeStream();
        Assert.Single(stream.Push(HelloRecord(server:true),0,false));
        Assert.True(stream.Done);
        Assert.Empty(stream.Push([22,3,3,..Vec([11,..Three(Three(Three(x.RawData)))])],10,false));
        var certMessage=new HandshakeStream().Push([22,3,3,..Vec([11,..Three(Three(Three(x.RawData)))])],20,false);
        Assert.Equal(info,Assert.IsType<CertificateInfo>(Assert.Single(certMessage)));
    }
    static byte[] Reply()=>[0x11,1,0x81,0x80,0,1,0,1,0,0,0,0,6,.. "portal"u8,7,.. "example"u8,0,0,1,0,1,
        0xc0,12,0,1,0,1,0,0,0,92,0,4,203,0,113,12];
    [Fact] public void PacketDnsEnrichesEtwWithoutDuplicatesAndChecksCompression()
    {
        var wire=Reply();
        Assert.True(PacketReader.Dns(Vec(wire),true,out var tcp));
        Assert.Equal(92,tcp!.Ttl);
        var invalid=Reply();invalid[12]=0xc0;invalid[13]=12;
        Assert.False(PacketReader.Dns(invalid,false,out _));
        var s=PacketSettings();
        db.StoreEvents([],[new(now,Synthetic.App,"portal.example",1,null,[])]);
        using var processor=new PacketInspector(db,s,engine,new(),IsMine);
        processor.Accept(Packet(now+10,wire,true,true,53));processor.Flush(now+10000);
        var dns=Assert.Single(db.Dns(0,now+1000));Assert.Equal(92,dns.TtlSeconds);Assert.Equal("NOERROR",dns.Rcode);
        Assert.Contains(Peer.Remote,dns.Answers);Assert.Equal(Synthetic.App.Path,dns.Process!.Path);
        Assert.Empty(engine.List());
        wire[3]=0x83;wire[7]=0;
        Assert.True(PacketReader.Dns(wire,false,out var negative));Assert.Equal("NXDOMAIN",negative!.Code);
    }
    [Theory]
    [InlineData("GET / HTTP/1.1",443,"port_http",25)]
    [InlineData("SSH-2.0-test",443,"port_ssh",40)]
    [InlineData("random",53,"port_dns",40)]
    [InlineData("TLS",9444,"port_tls",20)]
    public void PacketProtocolUsesContextAndAllowlist(string banner,int port,string id,int weight)
    {
        var f=Correlated() with{Port=port,Process=Synthetic.App with{Signature="Unsigned"}};
        string? kind=PacketReader.Protocol(banner=="TLS"?HelloRecord():Encoding.ASCII.GetBytes(banner));
        var e=new Observation(now,Peer with{Port=port},true,kind??"Other");
        var o=new PacketOptions();var d=new PacketDetector(db,o,()=>options);
        Assert.Contains(d.Evaluate(f,e,false),s=>s.Detector==id && s.Weight==weight && s.Evidence["references"]!=null);
        Assert.Empty(d.Evaluate(f with{Internal=true},e,false));
        o.AllowedProcesses=[f.Process.Name];Assert.Empty(d.Evaluate(f,e,false));
        Assert.Equal("SMB",PacketReader.Protocol([0xfe,83,77,66]));
        Assert.Equal("RDP",PacketReader.Protocol([3,0,0,7,2,0xe0,0]));
    }
    [Fact] public void PacketIcmpRateSizeEntropyAndReplies()
    {
        var f=Correlated();Echo request=new(false,1,2,32,1);
        var d=new PacketDetector(db,new(),()=>options);
        Assert.Null(d.EchoStats(f,request));
        Assert.Null(d.EchoStats(f,request with{Reply=true}));
        d.EchoStats(f,request);
        Assert.True(d.EchoStats(f,request with{Reply=true,Bytes=42})!.Mismatch);
        var steady=new PacketDetector(db,new(),()=>options);
        for(int i=0;i<60;i++)Assert.Null(steady.EchoStats(f with{TimeMs=now+i*500},request));
        Assert.Contains("sustained",steady.EchoStats(f with{TimeMs=now+30000},request)!.Reason);
        var high=new PacketDetector(db,new(){MeanBytes=500},()=>options);
        byte[] packet=[8,0,0,0,0,1,0,2,..Enumerable.Range(0,256).Select(x=>(byte)x)];
        var echo=PacketReader.Icmp(packet,packet.Length,false);
        Assert.Equal(8d,echo!.Entropy);
        var s=Assert.Single(high.Evaluate(f,new(now,Peer,true,Echo:echo),false));
        Assert.Equal(55,s.Weight);Assert.Contains("T1095",s.Evidence.ToJsonString());
        Assert.Null(PacketReader.Icmp([3,0,0,0,0,0,0,0],8,false));
    }
}
