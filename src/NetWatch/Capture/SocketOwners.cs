using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace NetWatch.Capture;

// IP Helper fallback is intentionally conservative. UDP tables have no
// remote endpoint. Ambiguous owners are left unattributed.
internal sealed class SocketOwners
{
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table,ref int length,bool sort,int family,int kind,uint reserved);
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable(IntPtr table,ref int length,bool sort,int family,int kind,uint reserved);
    readonly Dictionary<(bool Tcp,bool V6),(long At,Dictionary<SocketKey,int> Rows)> tables=[];
    internal int? Lookup(SocketKey key,long at)
    {
        if(Math.Abs(Data.Database.Now-at)>2000 || key.Protocol is not ("TCP" or "UDP"))return null;
        bool tcp=key.Protocol=="TCP",v6=key.Local.Contains(':');
        if(!tables.TryGetValue((tcp,v6),out var table) || Math.Abs(at-table.At)>500)
            tables[(tcp,v6)]=table=(at,Read(tcp,v6));
        if(tcp)return table.Rows.TryGetValue(key,out int pid) && pid>0?pid:null;
        var local=key with{Remote="",Port=0};
        var wildcard=local with{Local=v6?"::":"0.0.0.0"};
        int p=table.Rows.GetValueOrDefault(local,-1),q=table.Rows.GetValueOrDefault(wildcard,-1);
        if(p==0 || q==0 || p>0 && q>0 && p!=q)return null;
        return Math.Max(p,q)>0?Math.Max(p,q):null;
    }
    internal static Dictionary<SocketKey,int> TableForReview(bool v6)=>Read(true,v6);
    internal static SocketKey[] CurrentTcp(int pid)=>Read(true,false).Concat(Read(true,true))
        .Where(x=>x.Value==pid).Select(x=>x.Key).ToArray();
    static Dictionary<SocketKey,int> Read(bool tcp,bool v6)
    {
        int length=0,family=v6?23:2;
        uint Query(IntPtr ptr)=>tcp?GetExtendedTcpTable(ptr,ref length,false,family,5,0):
            GetExtendedUdpTable(ptr,ref length,false,family,1,0);
        if(Query(IntPtr.Zero)!=122 || length is <4 or >4194304)return [];
        int size=length;
        var buffer=Marshal.AllocHGlobal(size);
        try
        {
            if(Query(buffer)!=0 || length>size)return [];
            byte[] data=new byte[size];
            Marshal.Copy(buffer,data,0,size);
            return Parse(data,tcp,v6);
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    internal static Dictionary<SocketKey,int> Parse(byte[] data,bool tcp,bool v6)
    {
        Dictionary<SocketKey,int> result=[];
        int stride=tcp?(v6?56:24):(v6?28:12);
        int count=BitConverter.ToInt32(data,0);
        for(int i=0;i<count && i<(data.Length-4)/stride;i++)
        {
            int p=4+i*stride;
            int local=p+(tcp && !v6?4:0),remote=local+(v6?24:8);
            string Ip(int offset)=>new IPAddress(data.AsSpan(offset,v6?16:4)).ToString();
            int Port(int offset)=>BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset+(v6?20:4)));
            var key=new SocketKey(Ip(local),Port(local),tcp?Ip(remote):"",tcp?Port(remote):0,tcp?"TCP":"UDP");
            int owner=BitConverter.ToInt32(data,p+stride-4);
            if(result.TryGetValue(key,out var prior) && prior!=owner)owner=0;
            result[key]=owner;
        }
        return result;
    }
}
