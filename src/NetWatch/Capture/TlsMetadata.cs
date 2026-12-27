using System.Buffers.Binary;
using System.Formats.Asn1;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NetWatch.Enrich;

namespace NetWatch.Capture;

// Network-order, length-delimited fields. A truncated vector never becomes a
// shorter but apparently valid fingerprint.
internal ref struct Wire(ReadOnlySpan<byte> data)
{
    internal ReadOnlySpan<byte> Rest=data;
    internal int Left=>Rest.Length;
    internal ReadOnlySpan<byte> Take(int size)
    {
        if((uint)size>(uint)Left)throw new InvalidDataException();
        var result=Rest[..size];Rest=Rest[size..];return result;
    }
    internal int Byte()=>Take(1)[0];
    internal int Short()=>BinaryPrimitives.ReadUInt16BigEndian(Take(2));
    internal int Three()=>(Byte()<<16)|Short();
    internal uint Long()=>BinaryPrimitives.ReadUInt32BigEndian(Take(4));
    internal Wire Vector8()=>new(Take(Byte()));
    internal Wire Vector16()=>new(Take(Short()));
    internal void End(){if(Left!=0)throw new InvalidDataException();}
}

internal static class TlsMetadata
{
    internal static bool Grease(int x)=>(x&0x0f0f)==0x0a0a && (x>>8)==(x&255);
    static int[] Values(Wire r)
    {
        List<int> values=[];
        while(r.Left>0){int x=r.Short();if(!Grease(x))values.Add(x);}
        return values.ToArray();
    }
    static string Legacy(string input)=>Convert.ToHexStringLower(MD5.HashData(Encoding.ASCII.GetBytes(input)));
    internal static string ShortHash(string input)=>input.Length==0?"000000000000":
        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(input)))[..12];
    static string Csv(IEnumerable<int> values)=>string.Join(',',values.Select(x=>x.ToString("x4")));
    static string AlpnCode(byte[] value)
    {
        if(value.Length==0)return "00";
        char first=(char)value[0],last=(char)value[^1];
        if(char.IsAsciiLetterOrDigit(first) && char.IsAsciiLetterOrDigit(last))return $"{first}{last}";
        const string hex="0123456789abcdef";
        return $"{hex[value[0]>>4]}{hex[value[^1]&15]}";
    }
    internal static string VersionCode(int version)=>version switch{
        0x304=>"13",0x303=>"12",0x302=>"11",0x301=>"10",0x300=>"s3",2=>"s2",
        0xfeff=>"d1",0xfefd=>"d2",0xfefc=>"d3",_=>"00"};

    internal static string ClientCode(char transport,int version,bool sni,int[] ciphers,int[] extensions,int[] signatures,byte[] alpn)
    {
        var cs=ciphers.Where(x=>!Grease(x)).Order().ToArray();
        var ex=extensions.Where(x=>!Grease(x)).Order().ToArray();
        var sig=Csv(signatures.Where(x=>!Grease(x)));
        string head=$"{transport}{VersionCode(version)}{(sni?'d':'i')}{Math.Min(99,cs.Length):00}{Math.Min(99,ex.Length):00}{AlpnCode(alpn)}";
        var ext=Csv(ex.Where(x=>x is not (0 or 16)));
        if(ext.Length>0 && sig.Length>0)ext+="_"+sig;
        return $"{head}_{ShortHash(Csv(cs))}_{ShortHash(ext)}";
    }

    // Only the clear ClientHello and ServerHello. The server hash is local
    // to NetWatch and intentionally has its own canonical representation.
    internal static Hello ParseHello(ReadOnlySpan<byte> body,bool server,char transport='t')
    {
        Wire r=new(body);
        int legacy=r.Short(),version=legacy;
        r.Take(32);r.Vector8();
        if(transport=='d' && !server)r.Vector8();
        int[] ciphers=server?[r.Short()]:Values(r.Vector16());
        if(server)r.Byte();else r.Vector8();
        List<int> ext=[];
        int[] groups=[],points=[],signatures=[];
        string? sni=null;
        byte[] alpn=[];
        Wire extensions=r.Left>0?r.Vector16():new([]);
        r.End();
        while(extensions.Left>0)
        {
            int type=extensions.Short();
            var value=extensions.Vector16();
            if(Grease(type))continue;
            ext.Add(type);
            switch(type)
            {
                case 0 when !server && value.Left>0:
                    var names=value.Vector16();
                    while(names.Left>0)
                    {
                        int nameType=names.Byte();
                        var name=names.Vector16();
                        if(nameType==0 && name.Left<=253)sni=PublicSuffixList.Normalize(Encoding.ASCII.GetString(name.Rest));
                    }
                    break;
                case 10 when !server:groups=Values(value.Vector16());break;
                case 11 when !server:points=value.Vector8().Rest.ToArray().Select(x=>(int)x).ToArray();break;
                case 13 when !server:signatures=Values(value.Vector16());break;
                case 16 when value.Left>0:
                    var protocols=value.Vector16();
                    if(protocols.Left>0)alpn=protocols.Vector8().Rest.ToArray();
                    break;
                case 43:
                    if(server)version=value.Short();
                    else
                    {
                        var versions=Values(value.Vector8());
                        if(versions.Length>0)version=transport=='d'?versions.Min():versions.Max();
                    }
                    break;
            }
        }
        string? app=alpn.Length==0?null:alpn.All(b=>b is >=32 and <=126)?Encoding.ASCII.GetString(alpn):Convert.ToHexStringLower(alpn);
        if(server)
        {
            string ja3s=Legacy($"{legacy},{ciphers[0]},{string.Join('-',ext)}");
            return new(Ja3S:ja3s,ServerHash:ShortHash($"{version:x4}/{ciphers[0]:x4}/{Csv(ext.Order())}"),Alpn:app,Version:version);
        }
        string ja3=Legacy($"{legacy},{string.Join('-',ciphers)},{string.Join('-',ext)},{string.Join('-',groups)},{string.Join('-',points)}");
        string ja4=ClientCode(transport,version,ext.Contains(0),ciphers,ext.ToArray(),signatures,alpn);
        // A client-family hint only. The Go default preference order may change.
        bool go=signatures is [0x0804,0x0403,0x0807,0x0805,0x0806,0x0401,0x0501,0x0601,0x0503,0x0603,..] &&
            ext.Contains(5) && ext.Contains(10) && ext.Contains(43);
        string? profile=go?"Go-like":ext.Contains(17513) && app=="h2" || ja4.StartsWith("t13d1516h2_8daaf6152771_",StringComparison.Ordinal)
            ?"browser-like":ja4 switch{
                "t12d2109h1_76e208dd3e22_7af1ed941c26"=>"curl-like",
                "t13d1712h1_ab0a1bf427ad_882d495ac381"=>"Python-like",
                _ when ja4.StartsWith("t13d1517h2_8daaf6152771_",StringComparison.Ordinal)=>"browser-like",
                _=>null};
        return new(Ja3:ja3,Ja4:ja4,Sni:sni,Alpn:app,Version:version,Profile:profile);
    }

    [DllImport("crypt32.dll",ExactSpelling=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptVerifyCertificateSignatureEx(IntPtr provider,uint encoding,uint subjectKind,
        IntPtr subject,uint issuerKind,IntPtr issuer,uint flags,IntPtr reserved);

    internal static CertificateInfo ReadCertificate(ReadOnlySpan<byte> body)
    {
        Wire r=new(body);
        var chain=new Wire(r.Take(r.Three()));
        var der=chain.Take(chain.Three());
        using var cert=X509CertificateLoader.LoadCertificate(der);
        int names=0;
        if(cert.Extensions["2.5.29.17"] is {} san)
        {
            var sequence=new AsnReader(san.RawData,AsnEncodingRules.DER).ReadSequence();
            while(sequence.HasData){sequence.ReadEncodedValue();names++;}
        }
        using var rsa=cert.GetRSAPublicKey();
        using var ec=cert.GetECDsaPublicKey();
        using var dsa=cert.GetDSAPublicKey();
        // Same-name issuers can sign rollover certificates. Check the actual signature locally.
        bool self=cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) &&
            CryptVerifyCertificateSignatureEx(IntPtr.Zero,1,2,cert.Handle,2,cert.Handle,0,IntPtr.Zero);
        GC.KeepAlive(cert);
        return new(Convert.ToHexStringLower(SHA256.HashData(der)),cert.Subject,cert.Issuer,
            new DateTimeOffset(cert.NotBefore).ToUnixTimeMilliseconds(),new DateTimeOffset(cert.NotAfter).ToUnixTimeMilliseconds(),
            names,self,rsa?.KeySize??ec?.KeySize??dsa?.KeySize??0);
    }
}

// Bounded, in-order reconstruction of clear handshake records. Stop on a gap,
// snaplen truncation or encrypted records. Never reassemble application data.
internal sealed class HandshakeStream
{
    private byte[] records=[],messages=[];
    private uint? next;
    internal bool Done {get;private set;}
    internal int Buffered=>records.Length+messages.Length;
    internal List<object> Push(ReadOnlySpan<byte> bytes,uint seq,bool truncated)
    {
        List<object> output=[];
        if(Done || bytes.Length==0)return output;
        uint end=unchecked(seq+(uint)bytes.Length);
        if(next is uint expected)
        {
            int gap=unchecked((int)(seq-expected));
            if(gap>0){End();return output;}
            if(gap<=-bytes.Length)return output;
            bytes=bytes[-gap..];
        }
        else if(bytes[0]!=22){End();return output;}
        next=end;
        if(Buffered+bytes.Length>65536){End();return output;}
        records=[..records,..bytes];
        while(records.Length>=5)
        {
            if(records[0]!=22 || records[1]!=3){End();break;}
            int len=BinaryPrimitives.ReadUInt16BigEndian(records.AsSpan(3));
            if(len>18432){End();break;}
            if(records.Length<5+len)break;
            messages=[..messages,..records.AsSpan(5,len)];
            records=records[(len+5)..];
            while(messages.Length>=4)
            {
                var r=new Wire(messages);
                int type=r.Byte(),size=r.Three();
                if(size>65532){End();break;}
                if(r.Left<size)break;
                var body=r.Take(size);
                if(type is 1 or 2)
                {
                    var hello=TlsMetadata.ParseHello(body,type==2);
                    output.Add(hello);
                    if(type==1 || hello.Version>=0x304){End();break;}
                }
                else if(type==11){output.Add(TlsMetadata.ReadCertificate(body));End();break;}
                messages=messages[(4+size)..];
            }
        }
        if(truncated)End();
        return output;
    }
    private void End(){records=[];messages=[];Done=true;}
}
