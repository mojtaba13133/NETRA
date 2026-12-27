using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetWatch.Export;

namespace NetWatch.Response;

public sealed class ResponseOptions
{
    public bool Containment {get;set;}=true;
    public bool LockDown {get;set;}=true;
    public bool Quarantine {get;set;}=true;
    public bool DomainRefresh {get;set;}=true;
    public int Minutes {get;set;}=15;
    public int RefreshMinutes {get;set;}=10;
    public string Management {get;set;}="";
    public string Resolvers {get;set;}="";
    public string Updates {get;set;}="";
    public bool SystemDns {get;set;}=true;
    public bool AllowExport {get;set;}=true;
    internal void Validate()
    {
        if(Minutes is <1 or >120 || RefreshMinutes is <1 or >1440)
            throw new InvalidDataException("Use 1–120 minutes for isolation and 1–1440 minutes for DNS refresh.");
        _=Exceptions.Static(this,false).ToArray();
    }
}

internal record Permit(string Purpose,string Address,int Port,int Protocol,bool Inbound=false,string? App=null)
{
    internal string Summary=>$"{Purpose}  ·  {(Inbound?"in":"out")}  ·  {(Protocol==6?"TCP":"UDP")}  {Address}  ·  port {Port}";
}

internal static class Exceptions
{
    static IEnumerable<string> Lines(string text)=>(text??"").Split(['\n','\r',';',','],
        StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
    static string Address(string text,bool subnet)
    {
        var parts=text.Split('/');
        if(parts.Length>2 || !IPAddress.TryParse(parts[0],out var ip) || ip.Equals(IPAddress.Any) ||
           ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6Multicast || ip.IsIPv4MappedToIPv6 ||
           ip.AddressFamily==AddressFamily.InterNetwork && ip.GetAddressBytes()[0]>=224)
            throw new InvalidDataException("Use individual unicast IP addresses or management subnets.");
        if(parts.Length==1)return ip.ToString();
        if(!subnet || !int.TryParse(parts[1],out var bits) || bits<1 || bits>ip.GetAddressBytes().Length*8)
            throw new InvalidDataException("Check the management subnet prefix.");
        return new System.Net.IPNetwork(ip,bits).ToString();
    }
    static IEnumerable<Permit> Ports(string text,bool admin)
    {
        foreach(string row in Lines(text))
        {
            var fields=row.Split(' ',StringSplitOptions.RemoveEmptyEntries);
            if(fields.Length is <2 or >3 || !int.TryParse(fields[1],out int port) || port is <1 or >65535 ||
               fields.Length==3 && fields[2].ToUpperInvariant() is not ("TCP" or "UDP"))
                throw new InvalidDataException("Use one IP, port and optional TCP or UDP per line.");
            var allow=new Permit(admin?"Management":"Updates",Address(fields[0],admin),port,
                fields.Length==3 && fields[2].Equals("UDP",StringComparison.OrdinalIgnoreCase)?17:6);
            yield return allow;
            if(admin)yield return allow with{Inbound=true};
        }
    }
    internal static IEnumerable<Permit> Static(ResponseOptions options,bool quarantine)
    {
        foreach(var rule in Ports(options.Management,true))yield return rule;
        if(quarantine)yield break;
        foreach(var rule in Ports(options.Updates,false))yield return rule;
        foreach(string ip in Lines(options.Resolvers))
            foreach(int proto in new[]{6,17})yield return new("DNS",Address(ip,false),53,proto);
    }
    internal static IEnumerable<string> SystemResolvers()=>NetworkInterface.GetAllNetworkInterfaces()
        .Where(n=>n.OperationalStatus==OperationalStatus.Up)
        .SelectMany(n=>n.GetIPProperties().DnsAddresses).Where(ip=>!ip.IsIPv6SiteLocal).Select(ip=>ip.ToString()).Distinct();
    internal static async Task<string[]> Resolve(string host,CancellationToken cancel)=>
        (await Dns.GetHostAddressesAsync(host,cancel).WaitAsync(TimeSpan.FromSeconds(8),cancel)).Select(ip=>ip.ToString()).ToArray();

    internal static async Task<Permit[]> Build(ResponseOptions options,bool quarantine,ExportSettings export,
        Func<IEnumerable<string>> system,Func<string,CancellationToken,Task<string[]>> resolve,CancellationToken cancel)
    {
        options.Validate();
        var result=Static(options,quarantine).ToHashSet();
        if(!quarantine && options.SystemDns)
            foreach(string ip in system())
                foreach(int proto in new[]{6,17})result.Add(new("DNS",Address(ip,false),53,proto));
        async Task Include(string host,int port,int proto)
        {
            var ips=await resolve(host,cancel);
            if(ips.Length==0)throw new IOException("The export host did not resolve.");
            foreach(var ip in ips)result.Add(new("NetWatch export",Address(ip,false),port,proto,false,
                Environment.ProcessPath??throw new IOException("Cannot locate NetWatch.")));
        }
        if(!quarantine && options.AllowExport)
        {
            if(export.Syslog)await Include(export.Host,export.Port,export.Transport=="UDP"?17:6);
            if(export.Splunk){var uri=new Uri(export.Url);await Include(uri.DnsSafeHost,uri.Port,6);}
        }
        if(result.Count>128)throw new InvalidDataException("Reduce the list to at most 128 exceptions.");
        return result.ToArray();
    }
}
