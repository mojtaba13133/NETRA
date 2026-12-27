using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace NetWatch.Capture;

// RFC 9001 §§5.1–5.4 and RFC 9369 §3. Only the public client Initial
// encryption level is defined here. No keys for Handshake, 0-RTT or 1-RTT.
internal sealed class InitialHello
{
    private byte[]? id;
    private readonly SortedDictionary<int,byte[]> pieces=[];
    internal int Buffered=>pieces.Values.Sum(x=>x.Length);
    private static byte[] Expand(byte[] material,string label,int count)
    {
        byte[] text=Encoding.ASCII.GetBytes("tls13 "+label);
        byte[] info=[0,(byte)count,(byte)text.Length,..text,0];
        return HKDF.Expand(HashAlgorithmName.SHA256,material,count,info);
    }
    private static int Number(ref Wire r)
    {
        int initial=r.Byte();
        long result=initial&63;
        for(int n=(1<<(initial>>6))-1;n>0;n--)result=(result<<8)|(byte)r.Byte();
        if(result>int.MaxValue)throw new InvalidDataException();
        return (int)result;
    }
    internal Hello? Read(ReadOnlySpan<byte> datagram)
    {
        if(datagram.Length<24 || (datagram[0]&0xc0)!=0xc0)return null;
        Wire r=new(datagram);
        int type=(r.Byte()>>4)&3;
        uint version=r.Long();
        bool v2=version==0x6b3343cf;
        if(v2?type!=1:version!=1 || type!=0)return null;
        byte[] dcid=r.Vector8().Rest.ToArray();
        if(dcid.Length is <1 or >20)return null;
        r.Vector8();
        int token=Number(ref r);r.Take(token);
        int length=Number(ref r),numberStart=datagram.Length-r.Left;
        if(length>r.Left || length<20)return null;
        var salt=Convert.FromHexString(v2?"0dede3def700a6db819381be6e269dcbf9bd2ed9":"38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
        var initial=Expand(HKDF.Extract(HashAlgorithmName.SHA256,dcid,salt),"client in",32);
        var label=v2?"quicv2 ":"quic ";
        using var protection=Aes.Create();
        protection.Key=Expand(initial,label+"hp",16);
        var mask=protection.EncryptEcb(r.Rest.Slice(4,16),PaddingMode.None);
        byte flags=(byte)(datagram[0]^(mask[0]&15));
        int size=(flags&3)+1;
        byte[] header=datagram[..(numberStart+size)].ToArray();
        header[0]=flags;
        var nonce=Expand(initial,label+"iv",12);
        for(int i=0;i<size;i++)
        {
            header[numberStart+i]^=mask[1+i];
            nonce[nonce.Length-size+i]^=header[numberStart+i];
        }
        byte[] plain=new byte[length-size-16];
        using var aead=new AesGcm(Expand(initial,label+"key",16),16);
        aead.Decrypt(nonce,r.Rest.Slice(size,plain.Length),r.Rest.Slice(length-16,16),plain,header);
        if(id==null || !dcid.AsSpan().SequenceEqual(id)){pieces.Clear();id=dcid;}
        Wire frames=new(plain);
        while(frames.Left>0)
        {
            int kind=Number(ref frames);
            if(kind is 0 or 1)continue;
            if(kind is 2 or 3)
            {
                Number(ref frames);Number(ref frames);int ranges=Number(ref frames);Number(ref frames);
                for(int i=0;i<ranges;i++){Number(ref frames);Number(ref frames);}
                if(kind==3){Number(ref frames);Number(ref frames);Number(ref frames);}
                continue;
            }
            if(kind!=6)break;
            int at=Number(ref frames),count=Number(ref frames);
            if((long)at+count>65536 || Buffered+count>65536 || pieces.Count>=64)throw new InvalidDataException();
            pieces[at]=frames.Take(count).ToArray();
        }
        int end=0;
        foreach(var p in pieces){if(p.Key!=end)return null;end+=p.Value.Length;}
        if(end<4)return null;
        var joined=pieces.Values.SelectMany(part=>part).ToArray();
        Wire body=new(joined);
        if(body.Byte()!=1)return null;
        int nHello=body.Three();
        if(nHello>body.Left)return null;
        pieces.Clear();
        return TlsMetadata.ParseHello(body.Take(nHello),false,'q');
    }
}
