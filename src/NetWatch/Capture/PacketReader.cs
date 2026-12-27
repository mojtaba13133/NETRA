using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Text;
using NetWatch.Enrich;

namespace NetWatch.Capture;

internal static class PacketReader
{
    internal static int U16(ReadOnlySpan<byte> b,int i)=>BinaryPrimitives.ReadUInt16BigEndian(b[i..]);
    internal static uint U32(ReadOnlySpan<byte> b,int i)=>BinaryPrimitives.ReadUInt32BigEndian(b[i..]);
    internal static Segment? Decode(Frame frame,Func<IPAddress,bool> local)
    {
        var b=frame.Bytes.AsSpan();
        int offset=frame.Link switch{1=>14,101 or 12 or 228 or 229=>0,113=>16,276=>20,0 or 108=>4,_=>-1};
        if(offset<0 || b.Length<offset+20)return null;
        if(frame.Link==1)
        {
            int type=U16(b,12);
            while(type is 0x8100 or 0x88a8)
            {
                if(b.Length<offset+24)return null;
                type=U16(b,offset+2);offset+=4;
            }
            if(type is not (0x0800 or 0x86dd))return null;
        }
        IPAddress src,dst;
        int proto,end;
        if((b[offset]>>4)==4)
        {
            int h=(b[offset]&15)*4;
            if(h<20 || (U16(b,offset+6)&0x3fff)!=0)return null;
            end=offset+U16(b,offset+2);
            src=new(b.Slice(offset+12,4));dst=new(b.Slice(offset+16,4));proto=b[offset+9];offset+=h;
        }
        else if((b[offset]>>4)==6 && b.Length>=offset+40)
        {
            end=offset+40+U16(b,offset+4);
            src=new(b.Slice(offset+8,16));dst=new(b.Slice(offset+24,16));
            proto=b[offset+6];offset+=40;
            for(int i=0;i<8 && proto is 0 or 43 or 60;i++)
            {
                if(offset+2>b.Length)return null;
                int len=(b[offset+1]+1)*8;
                proto=b[offset];offset+=len;
            }
        }
        else return null;
        int limit=Math.Min(end,b.Length);
        if(limit<offset+8 || proto is not (1 or 58 or 6 or 17))return null;
        bool outbound=local(src);
        if(outbound==local(dst))return null;
        int sport=0,dport=0;uint seq=0;bool syn=false;
        if(proto is 6 or 17)
        {
            sport=U16(b,offset);dport=U16(b,offset+2);
            if(proto==6)
            {
                if(limit<offset+20)return null;
                int length=(b[offset+12]>>4)*4;
                if(length<20 || offset+length>limit)return null;
                seq=U32(b,offset+4);
                syn=(b[offset+13]&2)!=0;
                offset+=length;
            }
            else
            {
                int length=U16(b,offset+4);
                if(length<8 || offset+length>end)return null;
                end=offset+length;limit=Math.Min(end,limit);offset+=8;
            }
        }
        var key=new SocketKey((outbound?src:dst).ToString(),outbound?sport:dport,(outbound?dst:src).ToString(),
            outbound?dport:sport,proto switch{6=>"TCP",17=>"UDP",58=>"ICMPv6",_=>"ICMP"});
        return new(key,outbound,offset,limit-offset,end-offset,seq,syn);
    }

    private static string Name(ReadOnlySpan<byte> data,ref int pos)
    {
        var labels=new List<string>();
        int cursor=pos,after=-1;
        for(int hops=0;hops<128 && cursor<data.Length;hops++)
        {
            int size=data[cursor++];
            if(size==0){pos=after<0?cursor:after;return string.Join('.',labels);}
            if((size&192)==192)
            {
                if(cursor>=data.Length)break;
                int pointer=((size&63)<<8)|data[cursor++];
                if(pointer>=cursor-2 || pointer<12)break;
                if(after<0)after=cursor;
                cursor=pointer;continue;
            }
            if(size>63 || cursor+size>data.Length)break;
            labels.Add(Encoding.ASCII.GetString(data.Slice(cursor,size)));
            cursor+=size;
        }
        throw new InvalidDataException();
    }

    internal static bool Dns(ReadOnlySpan<byte> b,bool tcp,out DnsReply? answer)
    {
        answer=null;
        if(tcp)
        {
            if(b.Length<2 || U16(b,0)>b.Length-2)return false;
            b=b.Slice(2,U16(b,0));
        }
        if(b.Length<12 || U16(b,4)!=1 || (b[2]&0x78)!=0)return false;
        int pos=12;
        try
        {
            string? name=PublicSuffixList.Normalize(Name(b,ref pos));
            if(name==null || pos+4>b.Length || U16(b,pos+2)!=1)return false;
            int kind=U16(b,pos);pos+=4;
            if((b[2]&128)==0 || (b[2]&2)!=0)return true;
            int count=U16(b,6);
            if(count>512)return false;
            List<string> addresses=[];
            int? ttl=null;
            for(int i=0;i<count;i++)
            {
                Name(b,ref pos);
                if(pos+10>b.Length)return false;
                int type=U16(b,pos),size=U16(b,pos+8);
                uint age=U32(b,pos+4);pos+=10;
                if(pos+size>b.Length)return false;
                if(type==1 && size==4 || type==28 && size==16)
                    addresses.Add(new IPAddress(b.Slice(pos,size)).ToString());
                if(type==kind || type is 1 or 28 or 5)
                    ttl=Math.Min(ttl??int.MaxValue,age>int.MaxValue?0:(int)age);
                pos+=size;
            }
            int code=b[3]&15;
            answer=new(name,kind,ttl,code switch{0=>"NOERROR",1=>"FORMERR",2=>"SERVFAIL",3=>"NXDOMAIN",4=>"NOTIMP",5=>"REFUSED",_=>code.ToString()},addresses.ToArray());
            return true;
        }
        catch(InvalidDataException){return false;}
    }
    internal static string? Protocol(ReadOnlySpan<byte> data)
    {
        if(data.Length>=5 && data[0]==22 && data[1]==3 && data[2]<=4)return "TLS";
        if(data.StartsWith("SSH-"u8))return "SSH";
        if(data.StartsWith("HTTP/1."u8) || data.StartsWith("GET "u8) || data.StartsWith("POST "u8) ||
           data.StartsWith("HEAD "u8) || data.StartsWith("PUT "u8) || data.StartsWith("DELETE "u8) ||
           data.StartsWith("OPTIONS "u8) || data.StartsWith("PATCH "u8) || data.StartsWith("CONNECT "u8) ||
           data.StartsWith("TRACE "u8) || data.StartsWith("PRI * HTTP/2.0"u8))return "HTTP";
        if(data.Length>=8 && data[0]==0 && data[4] is 0xff or 0xfe or 0xfd && data.Slice(5,3).SequenceEqual("SMB"u8) ||
           data.Length>=4 && data[0] is 0xff or 0xfe or 0xfd && data.Slice(1,3).SequenceEqual("SMB"u8))return "SMB";
        if(data.Length>=7 && data[0]==3 && data[1]==0 && data[5] is 0xe0 or 0xd0 or 0xf0)return "RDP";
        return null;
    }
    internal static Echo? Icmp(ReadOnlySpan<byte> data,int wireLength,bool v6)
    {
        if(data.Length<8 || data[1]!=0 || (v6?data[0] is not (128 or 129):data[0] is not (0 or 8)))return null;
        var payload=data[8..];
        Span<int> bins=stackalloc int[256];bins.Clear();
        foreach(byte x in payload)bins[x]++;
        double entropy=0;
        foreach(int count in bins)
            if(count>0){double p=count/(double)payload.Length;entropy-=p*Math.Log2(p);}
        return new(data[0] is 0 or 129,U16(data,4),U16(data,6),wireLength-8,payload.Length==0?null:entropy);
    }
}
