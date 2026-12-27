using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Data;

namespace NetWatch.Export;

public sealed class ExportSettings
{
    public bool File {get;set;}
    public int RotateMB {get;set;}=10;
    public bool Flows {get;set;}
    public bool Syslog {get;set;}
    public string Host {get;set;}="";
    public int Port {get;set;}=6514;
    public string Transport {get;set;}="TLS";
    public bool Cef {get;set;}
    public bool Splunk {get;set;}
    public string Url {get;set;}="";
    public string Index {get;set;}="";
    internal bool Active=>File || Syslog || Splunk;
    public bool Enabled(string sink)=>sink switch{"file"=>File,"syslog"=>Syslog,"hec"=>Splunk,_=>false};
    internal void Validate(string token)
    {
        if(RotateMB is <1 or >1000)throw new ArgumentException("Rotation must be between 1 and 1000 MB.");
        if(Syslog && (Uri.CheckHostName(Host)==UriHostNameType.Unknown || Port is <1 or >65535 ||
            Transport is not ("TCP" or "UDP" or "TLS")))throw new ArgumentException("Check the Syslog host and port.");
        if(Splunk && string.IsNullOrWhiteSpace(token) || (Splunk || Url.Length>0) && (!Uri.TryCreate(Url,UriKind.Absolute,out var uri)||
            uri.Scheme!="https" || uri.UserInfo!="" || uri.Query!="" || uri.Fragment!=""))
            throw new ArgumentException("Provide an HTTPS collector URL without credentials or query, and a separate HEC token.");
    }
}

internal record Envelope(long Id,string Sink,string Body,string Kind,int Attempts);
internal interface ISender
{
    Task Send(Envelope item,ExportSettings settings,string token,CancellationToken cancel);
}

internal sealed class Sender(string folder) : ISender
{
    static readonly HttpClient Http=new(new HttpClientHandler{AllowAutoRedirect=false});
    static readonly object FileGate=new();
    internal static string Syslog(Envelope item,bool cef)
    {
        using var doc=JsonDocument.Parse(item.Body);
        var obj=doc.RootElement;
        int sev=obj.TryGetProperty("severity",out var level)?level.GetString() switch{
            "critical"=>2,"high"=>3,"medium"=>4,"low"=>5,_=>6}:6;
        string host=string.Concat(Environment.MachineName.Where(c=>c is >' ' and <(char)127));
        string payload=item.Body;
        if(cef)
        {
            string escaped=payload.Replace(@"\",@"\\").Replace("=" ,@"\=").Replace("\n",@"\n").Replace("\r",@"\r");
            payload=$"CEF:0|NetWatch|NetWatch|1|{item.Kind}|NetWatch {item.Kind}|{(6-sev)*2}|msg={escaped}";
        }
        return $"<{128+sev}>1 {DateTime.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {(host.Length==0?"-":host)} NetWatch {Environment.ProcessId} {item.Kind} - {payload}";
    }
    public async Task Send(Envelope item,ExportSettings settings,string token,CancellationToken cancel)
    {
        if(item.Sink=="file")
        {
            lock(FileGate)
            {
                Directory.CreateDirectory(folder);
                var stem=Path.Combine(folder,$"{item.Kind}s-{DateTime.Now:yyyyMMdd}");
                string path=stem+".jsonl";
                var size=Encoding.UTF8.GetByteCount(item.Body)+2;
                for(int part=1;File.Exists(path)&&new FileInfo(path).Length+size>settings.RotateMB*1048576L;part++)
                    path=$"{stem}-{part:D3}.jsonl";
                File.AppendAllText(path,item.Body+"\n",new UTF8Encoding(false));
            }
            return;
        }
        if(item.Sink=="hec")
        {
            var uri=new Uri(settings.Url);
            if(uri.Scheme!="https" || uri.UserInfo!="" || uri.Query!="" || string.IsNullOrWhiteSpace(token))
                throw new InvalidDataException("Invalid collector settings");
            using var doc=JsonDocument.Parse(item.Body);
            var data=new Dictionary<string,object>{{"event",doc.RootElement},{"sourcetype","netwatch:"+item.Kind}};
            if(settings.Index.Length!=0)data.Add("index",settings.Index);
            using var req=new HttpRequestMessage(HttpMethod.Post,uri);
            req.Headers.Authorization=new("Splunk",token);
            req.Content=new StringContent(JsonSerializer.Serialize(data),Encoding.UTF8,"application/json");
            using var res=await Http.SendAsync(req,cancel);
            res.EnsureSuccessStatusCode();
            using var response=JsonDocument.Parse(await res.Content.ReadAsStringAsync(cancel));
            if(response.RootElement.GetProperty("code").GetInt32()!=0)throw new IOException("HEC rejected event.");
            return;
        }
        var body=Encoding.UTF8.GetBytes(Syslog(item,settings.Cef));
        if(settings.Transport=="UDP")
        {
            using var client=new UdpClient();
            await client.SendAsync(body,settings.Host,settings.Port,cancel);
            return;
        }
        using var tcp=new TcpClient();
        await tcp.ConnectAsync(settings.Host,settings.Port,cancel);
        using var stream=tcp.GetStream();
        using var secure=settings.Transport=="TLS"?new SslStream(stream):null;
        if(secure!=null)await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=settings.Host},cancel);
        Stream output=secure is null?stream:secure;
        await output.WriteAsync(Encoding.ASCII.GetBytes(body.Length+" "),cancel);
        await output.WriteAsync(body,cancel);
        await output.FlushAsync(cancel);
    }
}

// Transactional outbox. Failed deliveries remain durable. A crash between a
// successful send and DELETE can duplicate an event. Deduplicate by host/id/time.
internal sealed class Delivery(Database db,Func<Settings> current,ISender sender) : IDisposable
{
    static readonly string[] Sinks=["file","syslog","hec"];
    readonly CancellationTokenSource stop=new();
    Task? loop;

    internal static void Queue(SqliteConnection c,ExportSettings o,string body,string kind="alert",long limit=100*1024*1024)
    {
        if(!Sinks.Any(o.Enabled))return;
        int bytes=Encoding.UTF8.GetByteCount(body);
        foreach(string sink in Sinks.Where(o.Enabled))
            c.Exec("INSERT INTO export_queue(sink,body,attempts,due_ms,bytes,kind) VALUES($p0,$p1,0,0,$p2,$p3)",sink,body,bytes,kind);
        if(c.Number("SELECT bytes FROM export_size")<=limit)return;
        do c.Exec("DELETE FROM export_queue WHERE id=(SELECT MIN(id) FROM export_queue)");
        while(c.Number("SELECT bytes FROM export_size")>limit);
        c.Exec("INSERT INTO health_log(ts,kind,message) VALUES($p0,'warning','Export capacity reached · oldest records dropped')",Database.Now);
    }

    private void Rollup(ExportSettings o,long now)
    {
        long end=now-now%3600000;
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        long from=c.Number("SELECT through_ms FROM export_cursor");
        if(from==0)from=end-3600000;
        // Flush late transfer deltas after the cursor has advanced, without
        // ever counting the lifetime snapshot as another hour of bytes.
        long waiting=c.Number("SELECT MIN(hour_ms) FROM flow_export_hourly WHERE hour_ms<$p0",end);
        bool late=waiting>0 && waiting<from;
        if(late)from=waiting;
        if(from>=end)return;
        var rows=new List<string>();
        using(var q=c.Query("""
            SELECT image_key,dest_key,proto,port,SUM(sent),SUM(recv),SUM(observations),is_internal FROM (
                SELECT image_key,dest_key,proto,remote_port AS port,bytes_sent AS sent,bytes_recv AS recv,
                    1 AS observations,is_internal FROM flow_events
                WHERE streamed=0 AND NOT $p2 AND ts_start_ms>=$p0 AND ts_start_ms<$p1
                UNION ALL
                SELECT image_key,dest_key,proto,port,sent,recv,observations,is_internal
                FROM flow_export_hourly WHERE hour_ms=$p0
            ) GROUP BY 1,2,3,4,8
            """,from,from+3600000,late))
        using(var r=q.ExecuteReader())
            while(r.Read())rows.Add(JsonSerializer.Serialize(new{schema="netwatch.flow/1",host=Environment.MachineName,
                hour_ms=from,image=r.GetString(0),destination=r.GetString(1),protocol=r.GetString(2),port=r.GetInt32(3),
                sent=r.GetInt64(4),received=r.GetInt64(5),observations=r.GetInt64(6),is_internal=r.GetBoolean(7)}));
        foreach(string row in rows)Queue(c,o,row,"flow");
        c.Exec("DELETE FROM flow_export_hourly WHERE hour_ms=$p0",from);
        if(!late)c.Exec("UPDATE export_cursor SET through_ms=$p0",from+3600000);
        tx.Commit();
    }
    internal async Task Drain(long now)
    {
        var settings=current();
        var o=settings.Detectors.Export;
        if(!Sinks.Any(o.Enabled))return;
        if(o.Flows)Rollup(o,now);
        var rows=new List<Envelope>();
        using(var c=db.Open())
        foreach(string sink in Sinks.Where(o.Enabled))
        {
            using var q=c.Query("""
                SELECT id,body,kind,attempts FROM export_queue
                WHERE sink=$p0 AND due_ms<=$p1 AND ($p2 OR kind='alert') ORDER BY id LIMIT 32
                """,sink,now,o.Flows);
            using var r=q.ExecuteReader();
            while(r.Read())rows.Add(new(r.GetInt64(0),sink,r.GetString(1),r.GetString(2),r.GetInt32(3)));
        }
        var failed=new HashSet<string>();
        foreach(var row in rows)
        {
            if(stop.IsCancellationRequested || !ReferenceEquals(current(),settings))break;
            if(failed.Contains(row.Sink))continue;
            try
            {
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                await sender.Send(row,o,settings.HecToken,timeout.Token).ConfigureAwait(false);
                using var c=db.Open();
                c.Exec("DELETE FROM export_queue WHERE id=$p0",row.Id);
                db.SetMeta("last_export",DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+" · "+row.Sink);
            }
            catch(Exception e)
            {
                if(stop.IsCancellationRequested)return;
                using var c=db.Open();
                c.Exec("UPDATE export_queue SET attempts=attempts+1,due_ms=$p0 WHERE sink=$p1 AND due_ms<=$p2",
                    now+Math.Min(3600000L,5000L<<Math.Min(row.Attempts,10)),row.Sink,now);
                db.Health("warning",$"Export {row.Sink} deferred · {e.GetType().Name}");
                failed.Add(row.Sink);
            }
        }
    }
    internal void Start()=>loop=Task.Run(async()=>{
        while(!stop.IsCancellationRequested)
        {
            try {await Drain(Database.Now);}
            catch(Exception e){try{db.Health("warning","Delivery · "+e.GetType().Name);}catch(Exception){}}
            await Task.Delay(5000,stop.Token);
        }
    });
    public void Dispose()
    {
        stop.Cancel();
        try {loop?.Wait(2000);}catch(AggregateException){}
    }
}
