using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace NetWatch.Data;

// No per-destination request. IP ownership and geolocation can disagree,
// especially for anycast providers. A Cloudflare match always wins.
internal sealed class RegionRanges
{
    readonly record struct SpanRange(UInt128 Start,UInt128 End);
    sealed class NetworkSet
    {
        readonly SpanRange[][] groups;
        internal NetworkSet(IEnumerable<string> lines)
        {
            var ranges=new List<SpanRange>[] {[],[]};
            foreach(var text in lines.Distinct())
            {
                if(!System.Net.IPNetwork.TryParse(text,out var prefix) ||
                   prefix.PrefixLength<(prefix.BaseAddress.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork?8:16))
                    throw new InvalidDataException("Invalid country network");
                var start=Number(prefix.BaseAddress,out int group);
                int bits=(group==0?32:128)-prefix.PrefixLength;
                ranges[group].Add(new(start,start+((UInt128.One<<bits)-1)));
            }
            groups=ranges.Select(Merge).ToArray();
        }
        static SpanRange[] Merge(List<SpanRange> input)
        {
            List<SpanRange> merged=[];
            foreach(var entry in input.OrderBy(x=>x.Start))
            {
                if(merged.Count==0 || merged[^1].End<entry.Start)merged.Add(entry);
                else if(merged[^1].End<entry.End)merged[^1]=new(merged[^1].Start,entry.End);
            }
            return merged.ToArray();
        }
        internal bool Has(UInt128 value,int group)
        {
            var entries=groups[group];
            int left=0,right=entries.Length-1;
            while(left<=right)
            {
                int mid=(left+right)/2;
                if(entries[mid].Start>value)right=mid-1;
                else if(entries[mid].End<value)left=mid+1;
                else return true;
            }
            return false;
        }
    }

    static UInt128 Number(IPAddress ip,out int group)
    {
        Span<byte> bytes=stackalloc byte[16];
        ip.TryWriteBytes(bytes,out int size);
        group=size==4?0:1;
        return size==4?BinaryPrimitives.ReadUInt32BigEndian(bytes):BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    readonly NetworkSet iran,cloudflare;
    readonly ConcurrentDictionary<string,bool> results=new(StringComparer.OrdinalIgnoreCase);
    internal RegionRanges(IEnumerable<string> ir,IEnumerable<string> cf)
    {
        iran=new(ir);cloudflare=new(cf);
    }
    internal bool Hidden(string? address)
    {
        if(string.IsNullOrEmpty(address))return false;
        if(results.TryGetValue(address,out var hit))return hit;
        if(!IPAddress.TryParse(address,out var ip))return false;
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        var value=Number(ip,out int group);
        bool hide=iran.Has(value,group) && !cloudflare.Has(value,group);
        if(results.Count<32768)results.TryAdd(address,hide);
        return hide;
    }

    static string[] Resource(string name)=>Loc.Read(name).Select(r=>r[0]).ToArray();
    record Snapshot(string[] IR,string[] CF);
    static string Cache=>Path.Combine(Path.GetDirectoryName(SettingsStore.DefaultPath())!,"ip-ranges.json");
    static readonly Lazy<RegionRanges> Embedded=new(()=>new(Resource("IR"),Resource("CF")));
    static volatile RegionRanges? active;
    internal static RegionRanges Current=>active??Embedded.Value;
    static RegionRanges Validate(Snapshot data)
    {
        if(data.IR.Length is <1000 or >20000 || data.CF.Length is <100 or >100000)
            throw new InvalidDataException();
        var next=new RegionRanges(data.IR,data.CF.Concat(Resource("CF")));
        if(!next.Hidden("2.144.0.1") || next.Hidden("1.1.1.1") || next.Hidden("8.8.8.8"))throw new InvalidDataException();
        return next;
    }

    static int busy;
    internal static async Task Refresh(bool online,CancellationToken cancel)
    {
        if(Interlocked.Exchange(ref busy,1)!=0)return;
        try
        {
            var info=new FileInfo(Cache);
            if(info.Exists && info.Length<4_000_000)
            {
                try
                {
                    active=Validate(JsonSerializer.Deserialize<Snapshot>(await File.ReadAllBytesAsync(Cache,cancel))!);
                    if(info.LastWriteTimeUtc>DateTime.UtcNow.AddDays(-1))return;
                }
                catch(Exception e) when(e is not OperationCanceledException){ /* use bundled data */ }
            }
            if(!online)return;
            using var client=new HttpClient(new HttpClientHandler{UseCookies=false,AllowAutoRedirect=false}){
                Timeout=TimeSpan.FromSeconds(25),MaxResponseContentBufferSize=4_000_000};
            async Task<JsonElement> Get(string url)=>JsonSerializer.Deserialize<JsonElement>(await client.GetByteArrayAsync(url,cancel));
            var country=(await Get("https://stat.ripe.net/data/country-resource-list/data.json?resource=IR&v4_format=prefix"))
                .GetProperty("data").GetProperty("resources");
            var cf=(await Get("https://api.cloudflare.com/client/v4/ips")).GetProperty("result");
            var routes=(await Get("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335"))
                .GetProperty("data").GetProperty("prefixes");
            IEnumerable<string> List(JsonElement root,string key)=>root.GetProperty(key).EnumerateArray().Select(x=>x.GetString()!);
            var data=new Snapshot([..List(country,"ipv4"),..List(country,"ipv6")],
                [..List(cf,"ipv4_cidrs"),..List(cf,"ipv6_cidrs"),..routes.EnumerateArray().Select(p=>p.GetProperty("prefix").GetString()!)]);
            var checkedRanges=Validate(data);
            Monitoring.CollectorInstall.Write(Cache,JsonSerializer.Serialize(data));
            active=checkedRanges;
        }
        catch(Exception ex){System.Diagnostics.Trace.WriteLine("Local range list retained · "+ex.GetType().Name);}
        finally{Volatile.Write(ref busy,0);}
    }
}
