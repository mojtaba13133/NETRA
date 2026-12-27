using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using Microsoft.VisualBasic.FileIO;

namespace NetWatch.Enrich;

public sealed class FeedOptions
{
    public bool Feodo {get;set;}
    public bool ThreatFox {get;set;}
    public bool Urlhaus {get;set;}
    public bool Tor {get;set;}
    public bool Local {get;set;}
    public bool DomainAge {get;set;}
    public int Hours {get;set;}=12;
    public string FeodoUrl {get;set;}="https://feodotracker.abuse.ch/downloads/ipblocklist.csv";
    public string ThreatFoxUrl {get;set;}="https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip";
    public string UrlhausUrl {get;set;}="https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv";
    public string TorUrl {get;set;}="https://check.torproject.org/torbulkexitlist";
    internal bool Active(string source,string key)=>source switch {
        "Feodo Tracker"=>Feodo,"ThreatFox"=>ThreatFox && ValidKey(key),
        "URLhaus"=>Urlhaus && ValidKey(key),"Tor"=>Tor,"Local"=>Local,_=>false};
    internal static bool ValidKey(string key)=>key.Length is >0 and <=256 &&
        key.All(c=>char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    internal string Endpoint(string source)=>source switch {
        "Feodo Tracker"=>FeodoUrl,"ThreatFox"=>ThreatFoxUrl,"URLhaus"=>UrlhausUrl,"Tor"=>TorUrl,_=>""};
}

internal sealed record IocEntry(string Type,string Value,int? Port,string Source,string Tag,
    int Confidence,long Added,long? Expires,string? Link=null)
{
    internal static IocEntry Parse(string type,string value,string source,string tag,long at,long? until,
        int? port=null,int confidence=100,string? link=null)
    {
        value=value.Trim();
        if(value.Length is 0 or >8192 || port is <1 or >65535 || confidence is <0 or >100 ||
            tag.Length>200 || tag.Any(char.IsControl) || until<=at)throw new InvalidDataException();
        type=type.ToLowerInvariant();
        if(type=="")type=value.Contains("://")?"url":value.Contains('/')?"cidr":
            IPAddress.TryParse(value,out _)?"ip":value.Contains(':')?"ip:port":"domain";
        if(type=="ip:port")
        {
            if(port==null)
            {
                if(!IPEndPoint.TryParse(value,out var ep) || ep.Port==0)throw new InvalidDataException();
                port=ep.Port;value=ep.Address.ToString();
            }
            type="ip";
        }
        if(type!="ip" && port!=null)throw new InvalidDataException();
        switch(type)
        {
            case "ip":
                if(!IPAddress.TryParse(value,out var ip))throw new InvalidDataException();
                value=(ip.IsIPv4MappedToIPv6?ip.MapToIPv4():ip).ToString();break;
            case "cidr":
                if(!IPNetwork.TryParse(value,out var network) || network.PrefixLength==0)throw new InvalidDataException();
                value=network.ToString();break;
            case "url":
                if(!Uri.TryCreate(value,UriKind.Absolute,out var uri) || uri.Scheme is not ("http" or "https" or "ftp"))
                    throw new InvalidDataException();
                value=uri.IdnHost.Trim('[',']');
                if(IPAddress.TryParse(value,out var address)){value=address.ToString();break;}
                goto case "domain";
            case "domain":
                value=PublicSuffixList.Normalize(value)??throw new InvalidDataException();
                if(!value.Contains('.'))throw new InvalidDataException();
                break;
            default:throw new InvalidDataException();
        }
        return new(type,value,port,source,tag,confidence,at,until,link);
    }
}

internal record FeedResult(IEnumerable<IocEntry>? Entries,string? Etag,string? Modified);
internal sealed class FeedFailure(string message,TimeSpan? delay=null):Exception(message)
{
    internal TimeSpan? RetryAfter=>delay;
}

internal interface IFeed
{
    string Name {get;}
    bool Keyed {get;}
    bool Valid(string endpoint);
    Task<FeedResult> FetchAsync(HttpClient client,FeedStatus state,string template,string key,long now,CancellationToken token);
}
internal abstract class Feed(string name,string? host=null):IFeed
{
    public string Name=>name;
    public bool Keyed=>host!=null;
    public bool Valid(string template)
    {
        if(string.IsNullOrEmpty(template) || template.Length>512 || template.Any(char.IsWhiteSpace) ||
           !Uri.TryCreate(template,UriKind.Absolute,out var url) || url.Scheme!="https" ||
           url.UserInfo!="" || url.Fragment!="" || url.Query!="")return false;
        return Keyed ? url.IsDefaultPort && url.IdnHost==host &&
            template.StartsWith($"https://{host}/v2/files/exports/{{key}}/",StringComparison.Ordinal) &&
            template.Split('/').Last().All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_' or '.') &&
            template.Split('/').Length==8 && template.Contains(".csv",StringComparison.Ordinal)
            : !template.Contains('{');
    }

    internal static async Task<byte[]> Limited(Stream stream,int max,CancellationToken token)
    {
        using var buffer=new MemoryStream();
        var chunk=new byte[65536];
        int n;
        while((n=await stream.ReadAsync(chunk,token))!=0)
        {
            if(buffer.Length+n>max)throw new InvalidDataException();
            buffer.Write(chunk,0,n);
        }
        return buffer.ToArray();
    }
    public async Task<FeedResult> FetchAsync(HttpClient client,FeedStatus state,string template,string key,long now,CancellationToken token)
    {
        if(!Valid(template) || Keyed && !FeedOptions.ValidKey(key))throw new FeedFailure("Check endpoint or key");
        using var request=new HttpRequestMessage(HttpMethod.Get,Keyed?template.Replace("{key}",key):template);
        request.Headers.UserAgent.ParseAdd(Agent);
        if(Keyed)request.Headers.Add("Auth-Key",key);
        if(state.Endpoint==template)
        {
            if(state.Etag!=null)request.Headers.Add("If-None-Match",state.Etag);
            if(state.Modified!=null)request.Headers.Add("If-Modified-Since",state.Modified);
        }
        using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
        if(response.StatusCode==HttpStatusCode.NotModified && state.Updated>0 && state.Endpoint==template)
            return new(null,state.Etag,state.Modified);
        if(response.StatusCode!=HttpStatusCode.OK)
        {
            var retry=response.Headers.RetryAfter;
            throw new FeedFailure($"HTTP {(int)response.StatusCode}",retry?.Delta ??
                (retry?.Date-DateTimeOffset.FromUnixTimeMilliseconds(now)));
        }
        const int cap=32*1024*1024;
        if(response.Content.Headers.ContentLength>cap)throw new InvalidDataException();
        var bytes=await Limited(await response.Content.ReadAsStreamAsync(token),cap,token);
        if(template.EndsWith(".zip",StringComparison.OrdinalIgnoreCase))
        {
            using var zip=new ZipArchive(new MemoryStream(bytes));
            if(zip.Entries.Count!=1 || !zip.Entries[0].Name.EndsWith(".csv",StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
            using var input=zip.Entries[0].Open();
            bytes=await Limited(input,128*1024*1024,token);
        }
        var body=new UTF8Encoding(false,true).GetString(bytes).TrimStart('\uFEFF');
        if(Keyed && body.Contains(key,StringComparison.Ordinal))throw new InvalidDataException();
        var etag=response.Headers.ETag?.ToString();
        return new(Read(body,now,token),etag?.Length>512 || Keyed && etag?.Contains(key)==true?null:etag,
            response.Content.Headers.LastModified?.ToString("R"));
    }
    internal static string Agent=>"NETRA/"+typeof(Feed).Assembly.GetName().Version;
    internal static long Date(string text)=>DateTimeOffset.Parse(text,CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal).ToUnixTimeMilliseconds();
    protected static string? Link(string kind,string id)=>id.Length is >0 and <20 && id.All(char.IsAsciiDigit)
        ? kind=="ioc"?$"https://threatfox.abuse.ch/ioc/{id}/":$"https://urlhaus.abuse.ch/url/{id}/":null;
    protected abstract IocEntry? Row(string[] row,long now);
    internal IEnumerable<IocEntry> Read(string body,long now,CancellationToken token=default)
    {
        using var parser=new TextFieldParser(new StringReader(body));
        parser.SetDelimiters(",");
        bool header=false,valid=false;
        int count=0,broken=0;
        int[] flags=[];
        while(!parser.EndOfData)
        {
            token.ThrowIfCancellationRequested();
            string line=parser.PeekChars(1)??"";
            string[] row;
            if(line=="#")
            {
                var comment=parser.ReadLine()!.TrimStart('#',' ');
                if(!comment.Contains(','))continue;
                row=comment.Split(',').Select(x=>x.Trim(' ','"')).ToArray();
            }
            else row=parser.ReadFields()??[];
            if(row.Length==0)continue;
            if(row[0].Trim().ToLowerInvariant() is "firstseen" or "first_seen_utc" or "id" or "type" or "first_seen")
            {
                flags=Enumerable.Range(0,row.Length).Where(i=>row[i].ToLowerInvariant() is "false_positive" or
                    "warning" or "is_false_positive" or "warninglist" or "is_warning" or "expired").ToArray();
                header=true;continue;
            }
            if(line=="#")continue;
            if(++count>600000)throw new InvalidDataException();
            if(flags.Any(i=>i<row.Length && row[i].ToLowerInvariant() is not ("" or "false" or "no" or "0" or "none")))
            {valid=true;continue;}
            IocEntry? item;
            try { item=Row(row,now); }
            catch(Exception e) when(e is ArgumentException or FormatException or InvalidDataException or IndexOutOfRangeException or OverflowException)
            {broken++;continue;}
            valid=true;
            if(item!=null && !(item.Expires<=now) && item.Added<=now+86400000L)yield return item;
        }
        if(!valid && !(header && Name=="Feodo Tracker" && count==0) ||
            broken>0 && (Name=="Local" || broken*20>count))throw new InvalidDataException();
    }
}

internal sealed class FeodoFeed():Feed("Feodo Tracker")
{
    protected override IocEntry Row(string[] r,long now)=>IocEntry.Parse("ip",r[1],Name,r[4],
        Date(r[0]),now+2*86400000L);
}
internal sealed class ThreatFoxFeed():Feed("ThreatFox","threatfox-api.abuse.ch")
{
    protected override IocEntry? Row(string[] r,long now)
    {
        long date=Date(r[0]);
        if(r[3] is not ("ip:port" or "domain" or "url" or "ip"))return null;
        return IocEntry.Parse(r[3],r[2],Name,r.Length>7 && r[7] is not ("" or "None")?r[7]:r[5],date,
            DateTimeOffset.FromUnixTimeMilliseconds(date).AddMonths(6).ToUnixTimeMilliseconds(),
            confidence:r.Length>9?int.Parse(r[9]):100,link:Link("ioc",r[1]));
    }
}
internal sealed class UrlhausFeed():Feed("URLhaus","urlhaus-api.abuse.ch")
{
    protected override IocEntry? Row(string[] r,long now)=>r[3].Equals("offline",StringComparison.OrdinalIgnoreCase)?null:
        IocEntry.Parse("url",r[2],Name,r[5],Date(r[1]),now+2*86400000L,link:Link("url",r[0]));
}
internal sealed class TorFeed():Feed("Tor")
{
    protected override IocEntry Row(string[] r,long now)=>IocEntry.Parse("ip",r.Single(),Name,"Exit relay",now,now+86400000L);
}
internal sealed class LocalFeed():Feed("Local")
{
    protected override IocEntry Row(string[] r,long now)=>r.Length==1?IocEntry.Parse("",r[0],Name,"User entry",now,null):
        IocEntry.Parse(r[0],r[1],Name,r.Length>3?r[3]:"User entry",r.Length>4 && r[4]!=""?Date(r[4]):now,
            r.Length>5 && r[5]!=""?Date(r[5]):null,r.Length>2 && r[2]!=""?int.Parse(r[2]):null);
}
