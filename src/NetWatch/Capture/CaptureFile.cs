using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;

namespace NetWatch.Capture;

internal static class CaptureFile
{
    internal static IEnumerable<Frame> Read(Stream stream)
    {
        using var r=new BinaryReader(stream,System.Text.Encoding.UTF8,true);
        uint magic=r.ReadUInt32();
        bool swap=magic is 0xd4c3b2a1 or 0x4d3cb2a1;
        uint Num(uint n)=>swap?BinaryPrimitives.ReverseEndianness(n):n;
        uint ReadWord()=>Num(r.ReadUInt32());
        int Half()
        {
            ushort n=r.ReadUInt16();
            return swap?BinaryPrimitives.ReverseEndianness(n):n;
        }
        if(magic is 0xa1b2c3d4 or 0xd4c3b2a1 or 0xa1b23c4d or 0x4d3cb2a1)
        {
            stream.Position=20;
            int link=(int)(ReadWord()&65535);
            while(stream.Position<stream.Length)
            {
                long time=ReadWord()*1000L+ReadWord()/(magic is 0xa1b23c4d or 0x4d3cb2a1?1000000:1000);
                uint length=ReadWord(),original=ReadWord();
                if(length>65536 || stream.Length-stream.Position<length)throw new InvalidDataException();
                yield return new(time,link,r.ReadBytes((int)length),(int)original);
            }
            yield break;
        }
        if(magic!=0x0a0d0d0a)throw new InvalidDataException();
        stream.Position=0;
        List<(int Link,UInt128 Scale)> adapters=[];
        while(stream.Position<stream.Length)
        {
            long start=stream.Position;
            uint kind=ReadWord(),rawLength=r.ReadUInt32();
            if(kind==0x0a0d0d0a)
            {
                swap=r.ReadUInt32() switch{0x1a2b3c4d=>false,0x4d3c2b1a=>true,_=>throw new InvalidDataException()};
                adapters.Clear();
            }
            long len=Num(rawLength),end=start+len;
            if(len<12 || len%4!=0 || len>16777216 || end>stream.Length)throw new InvalidDataException();
            Frame? packet=null;
            if(kind==1)
            {
                if(len<20 || adapters.Count>=256)throw new InvalidDataException();
                int link=Half();Half();ReadWord();
                UInt128 scale=1000000;
                while(stream.Position+4<=end-4)
                {
                    int code=Half(),size=Half();
                    if(code==0)break;
                    long next=stream.Position+((size+3)&~3);
                    if(next>end-4)throw new InvalidDataException();
                    if(code==9 && size==1)
                    {
                        byte resolution=r.ReadByte();
                        uint radix=(resolution&128)==0?10u:2u;
                        scale=1;
                        for(int i=0;i<(resolution&127) && scale<=(UInt128)ulong.MaxValue*1000;i++)scale*=radix;
                    }
                    stream.Position=next;
                }
                adapters.Add((link,scale));
            }
            if(kind==6)
            {
                int component=(int)ReadWord();
                ulong t=((ulong)ReadWord()<<32)|ReadWord();
                uint size=ReadWord(),wire=ReadWord();
                if(len<32 || size>65536 || size>len-32 || component<0 || component>=adapters.Count)
                    throw new InvalidDataException();
                var a=adapters[component];
                // Multiplying a Unix microsecond timestamp by 1000 in double
                // can move a whole millisecond just below its exact boundary.
                var ms=(UInt128)t*1000/a.Scale;
                if(ms>long.MaxValue)throw new InvalidDataException();
                packet=new((long)ms,a.Link,r.ReadBytes((int)size),(int)wire,component);
            }
            stream.Position=end-4;
            if(ReadWord()!=len)throw new InvalidDataException();
            if(packet!=null)yield return packet;
        }
    }

    internal static int Write(Stream output,IEnumerable<Frame> packets,int limit)
    {
        using var w=new BinaryWriter(output,System.Text.Encoding.UTF8,true);
        w.Write(0x0a0d0d0a);w.Write(28);w.Write(0x1a2b3c4d);w.Write(1);w.Write(-1L);w.Write(28);
        Dictionary<(int,int),int> links=[];
        int written=0;
        foreach(var packet in packets)
        {
            int length=packet.Bytes.Length,padding=(-length)&3,size=32+length+padding;
            if(output.Position+size+20>limit)break;
            if(!links.TryGetValue((packet.Link,packet.Component),out int id))
            {
                id=links.Count;links[(packet.Link,packet.Component)]=id;
                w.Write(1);w.Write(20);w.Write(packet.Link);w.Write(65536);w.Write(20);
            }
            long micros=packet.Time*1000;
            w.Write(6);w.Write(size);w.Write(id);w.Write((int)(micros>>32));w.Write((int)micros);
            w.Write(length);w.Write(packet.Original);w.Write(packet.Bytes);
            for(int i=0;i<padding;i++)w.Write((byte)0);
            w.Write(size);written++;
        }
        return written;
    }
}

// pktmon can duplicate a frame as it passes several NIC components. Only
// coalesce byte-identical copies from different interfaces inside 2 ms.
internal sealed class ComponentFilter
{
    readonly Dictionary<ulong,(long Time,int Component)> seen=[];
    internal bool Duplicate(Frame f)
    {
        ulong hash=BitConverter.ToUInt64(SHA256.HashData(f.Bytes));
        if(seen.TryGetValue(hash,out var previous) && previous.Component!=f.Component &&
           Math.Abs(previous.Time-f.Time)<=2)return true;
        if(seen.Count>=8192)seen.Clear();
        seen[hash]=(f.Time,f.Component);
        return false;
    }
}

internal sealed class PacketRing(PacketOptions options)
{
    readonly Queue<(SocketKey Socket,Frame Frame)> frames=[];
    internal long Bytes {get;private set;}
    internal void Trim(long now)
    {
        while(frames.TryPeek(out var item) &&
            (item.Frame.Time<now-options.RingSeconds*1000L || Bytes>options.RingMiB*1048576L || frames.Count>50000))
        {
            Bytes-=frames.Dequeue().Frame.Bytes.Length+192;
        }
    }
    internal void Add(SocketKey key,Frame packet)
    {
        if(!options.Evidence)return;
        frames.Enqueue((key,packet));Bytes+=packet.Bytes.Length+192;
        Trim(packet.Time);
    }
    internal Frame[] For(SocketKey key,long start,long end)=>frames.Where(x=>x.Socket==key &&
        x.Frame.Time>=start && x.Frame.Time<=end).Select(x=>x.Frame).ToArray();
    internal void Clear(){frames.Clear();Bytes=0;}
}
