using System.Collections.Concurrent;
using System.IO;
using System.Net;
using NetWatch.Alerts;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;

namespace NetWatch.Capture;

internal sealed class PacketMetrics
{
    internal long Received,Parsed,Truncated,Dropped,Invalid,Skipped,DriverDrops,Paused,Matches,Unattributed,Duplicates;
    internal long RingBytes;
    internal volatile string State="Off";
    internal volatile int Adapters;
    internal readonly PacketCpu Work=new();
    internal double Cpu,ProcessCpu;
    internal string Summary=>$"{State}   ·   {Adapters} adapters   ·   {Received:N0} packets   ·   {Dropped+DriverDrops:N0} drops";
}

internal sealed class PacketInspector:IDisposable
{
    private readonly Database db;
    private readonly SettingsStore settings;
    private readonly PacketOptions options;
    private readonly AlertEngine engine;
    private readonly PacketDetector detector;
    private readonly Func<IPAddress,bool> local;
    private readonly PacketRing ring;
    private readonly SocketOwners? owners;
    private readonly PacketMetrics metrics;
    private readonly ConcurrentQueue<AlertRecord> alerts=new();
    private readonly Queue<Observation> delayed=[];
    private readonly Dictionary<(SocketKey,bool),Direction> directions=[];
    private sealed class Direction
    {
        internal long Last;
        internal int Count;
        internal bool Classified;
        internal HandshakeStream? Handshake;
        internal InitialHello? Initial;
        internal int Buffered=0;
    }
    private int buffered;
    internal PacketInspector(Database db,SettingsStore settings,AlertEngine engine,PacketMetrics metrics,
        Func<IPAddress,bool>? isLocal=null)
    {
        this.db=db;this.settings=settings;this.engine=engine;this.metrics=metrics;
        options=settings.Current.Packets;
        detector=new(db,options,()=>settings.Current.Detectors);
        local=isLocal??NetUtil.IsLocalMachineAddress;
        if(isLocal==null)owners=new();
        ring=new(options);
        if(options.Evidence)engine.Changed+=Alert;
    }
    public void Dispose()
    {
        engine.Changed-=Alert;
        ring.Clear();directions.Clear();delayed.Clear();alerts.Clear();metrics.RingBytes=0;
    }
    private void Alert(AlertRecord row,bool notify)
    {
        if(!row.Learning && row.Status is "New" or "Updated" && row.Severity is "High" or "Critical" && alerts.Count<256)
            alerts.Enqueue(row);
    }
    internal void Accept(Frame frame)
    {
        var parsed=PacketReader.Decode(frame,local);
        if(parsed is not {} p)return;
        if(p.Syn && directions.Remove((p.Socket,p.Outbound),out var previous))buffered-=previous.Buffered;
        if(p.Length==0)return;
        var k=p.Socket;
        var ip=IPAddress.Parse(k.Remote);
        bool dnsPort=k.Port==53 || k.LocalPort==53;
        bool excluded=settings.Filter.IsIpExcluded(ip);
        if(settings.Filter.SkipPeer(ip) || excluded && !dnsPort)return;
        var data=frame.Bytes.AsSpan(p.Offset,p.Length);
        bool truncated=p.Length<p.WireLength;
        if(truncated)metrics.Truncated++;
        if(k.Protocol.StartsWith("ICMP",StringComparison.Ordinal))
        {
            if(options.Icmp && PacketReader.Icmp(data,p.WireLength,k.Protocol=="ICMPv6") is {} echo &&
                (p.Outbound!=echo.Reply))
            {
                ring.Add(k,frame);
                Queue(new(frame.Time,k,p.Outbound,Echo:echo));
            }
            return;
        }
        bool tcp=k.Protocol=="TCP";
        if(dnsPort)
        {
            if(PacketReader.Dns(data,tcp,out var dns))
            {
                if(options.Dns && dns!=null && !p.Outbound && settings.Current.Detectors.Storage.DnsEvents &&
                   !settings.Filter.IsDomainExcluded(dns.Name))
                    Queue(new(frame.Time,k,false,Dns:dns));
                return;
            }
            if(excluded || truncated || tcp && PacketReader.Protocol(data)==null &&
                (data.Length<14 || PacketReader.U16(data,0)>data.Length-2 && PacketReader.U16(data,6)==1))return;
        }
        if(!tcp && !dnsPort && k.Port!=443 && (data.Length<13 || data[0]!=22 || data[1]!=254))return;
        var key=(k,p.Outbound);
        if(!directions.TryGetValue(key,out var state) || frame.Time-state.Last>120000 || p.Syn)
        {
            if(state!=null)buffered-=state.Buffered;
            if(directions.Count>=16384){metrics.Dropped++;return;}
            directions[key]=state=new();
        }
        state.Last=frame.Time;
        if(state.Count>=options.FirstPackets){metrics.Skipped++;return;}
        state.Count++;
        ring.Add(k,frame);
        string? proto=state.Classified?null:PacketReader.Protocol(data);
        if(dnsPort && !state.Classified)proto??="Other";
        try
        {
            if(options.Tls && tcp && (proto=="TLS" || state.Handshake!=null))
            {
                state.Handshake??=new();
                foreach(var message in state.Handshake.Push(data,p.Sequence,truncated))
                {
                    if(message is Hello hello && !settings.Filter.IsDomainExcluded(hello.Sni))
                        Queue(new(frame.Time,k,p.Outbound,proto,hello));
                    if(message is CertificateInfo cert)Queue(new(frame.Time,k,p.Outbound,Certificate:cert));
                    proto=null;
                }
            }
            else if(options.Tls && !tcp && !truncated && p.Outbound && k.Port==443 && (data[0]&192)==192)
            {
                state.Initial??=new();
                if(state.Initial.Read(data) is {} hello && !settings.Filter.IsDomainExcluded(hello.Sni))
                {
                    Queue(new(frame.Time,k,true,"QUIC",hello));state.Initial=null;
                }
            }
            else if(options.Tls && !tcp && !truncated && data.Length>=25 && data[0]==22 && data[1]==254 && data[13]==1)
            {
                var h=new Wire(data[14..]);
                int length=h.Three();h.Short();
                if(h.Three()==0 && h.Three()==length)
                {
                    var hello=TlsMetadata.ParseHello(h.Take(length),false,'d');
                    if(!settings.Filter.IsDomainExcluded(hello.Sni))Queue(new(frame.Time,k,p.Outbound,"DTLS",hello));
                }
            }
            if(options.Protocol && proto!=null)Queue(new(frame.Time,k,p.Outbound,proto));
        }
        catch(Exception ex) when(ex is InvalidDataException or ArgumentException or System.Security.Cryptography.CryptographicException
            or System.Formats.Asn1.AsnContentException or OverflowException)
        {metrics.Invalid++;state.Initial=null;state.Handshake=null;}
        finally
        {
            state.Classified=true;
            buffered-=state.Buffered;
            state.Buffered=(state.Handshake?.Buffered??0)+(state.Initial?.Buffered??0);
            if(buffered+state.Buffered>4*1048576 || state.Count>=options.FirstPackets)
            {state.Handshake=null;state.Initial=null;state.Buffered=0;}
            buffered+=state.Buffered;
        }
    }

    private void Queue(Observation observation)
    {
        if(delayed.Count>=4096){metrics.Dropped++;return;}
        int? pid=owners?.Lookup(observation.Key,observation.Time);
        delayed.Enqueue(observation with{Owner=pid});metrics.Parsed++;
    }

    internal void Flush(long now,bool final=false)
    {
        foreach(var key in directions.Where(x=>now-x.Value.Last>120000).Select(x=>x.Key).ToArray())
            if(directions.Remove(key,out var state))buffered-=state.Buffered;
        int remaining=final?int.MaxValue:128;
        long deadline=Environment.TickCount64+250;
        while(remaining-->0 && delayed.TryPeek(out var item) && (final || item.Time<=now-7500))
        {
            delayed.Dequeue();
            Process(item);
            if(!final && Environment.TickCount64>=deadline)break;
        }
        while(alerts.TryDequeue(out var alert))
        {
            try{Attach(alert);}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException)
            {metrics.State="Evidence folder unavailable";}
        }
        ring.Trim(now);metrics.RingBytes=ring.Bytes;
    }
    private void Process(Observation item)
    {
        var k=item.Key;
        var flow=item.Echo==null?db.MatchPacket(k,item.Time):null;
        if(flow!=null)metrics.Matches++;
        ProcessContext? process=flow?.Process;
        if(process==null && item.Owner is int pid)
        {
            try
            {
                using var owner=System.Diagnostics.Process.GetProcessById(pid);
                long started=new DateTimeOffset(owner.StartTime).ToUnixTimeMilliseconds();
                if(started<=item.Time && started>0)
                    process=new(new ProcessResolver().Resolve(pid).path,pid,started);
            }
            catch(Exception e) when(e is ArgumentException or System.ComponentModel.Win32Exception or InvalidOperationException){}
        }
        if(item.Dns is {} response)
        {
            if(settings.Current.Detectors.Storage.DnsEvents)db.MergeDns(response,item.Time,process);
            return;
        }
        if(process==null)metrics.Unattributed++;
        flow??=new(item.Time,process??new(item.Echo!=null?"Host ICMP":"Unattributed"),k.Remote,k.Port,k.Protocol,
            LocalIp:k.Local,LocalPort:k.LocalPort,Internal:NetUtil.IsPrivate(IPAddress.Parse(k.Remote)));
        if(settings.Filter.IsDomainExcluded(flow.Domain))return;
        bool novel=item.Echo==null && db.SavePacket(flow,item);
        foreach(var signal in detector.Evaluate(flow,item,novel))
        {
            var record=engine.Submit(signal);
            if(record is {Learning:false,Severity:"High" or "Critical"} && options.Evidence)
                db.SaveEvidence(record.Id,item.Time,ring.For(k,flow.TimeMs-2000,item.Time+2000),options);
        }
    }
    private void Attach(AlertRecord row)
    {
        if(row.Ip==null || settings.Filter.IsDomainExcluded(row.ObservedDomain??row.Destination) ||
           db.EvidencePath(row.Id)!=null)return;
        using var c=db.Open();
        using var q=c.Query("""
            SELECT local_ip,local_port,remote_ip,remote_port,proto,ts_start_ms,ts_last_ms FROM flow_events
            WHERE image_key=$p0 AND remote_ip=$p1 AND ($p2 IS NULL OR remote_port=$p2)
              AND ts_start_ms<=$p3+2000 AND ts_last_ms>=$p3-$p4
            ORDER BY abs(ts_last_ms-$p3) LIMIT 1
            """,row.Process.ImageKey,row.Ip,row.Port,row.TimeMs,options.RingSeconds*1000);
        using var r=q.ExecuteReader();
        if(!r.Read() || r.IsDBNull(0) || r.IsDBNull(1))return;
        var key=new SocketKey(r.GetString(0),r.GetInt32(1),r.GetString(2),r.GetInt32(3),r.GetString(4));
        db.SaveEvidence(row.Id,row.TimeMs,ring.For(key,Math.Max(row.TimeMs-options.RingSeconds*1000,r.GetInt64(5)-2000),
            Math.Min(row.TimeMs+2000,r.GetInt64(6)+2000)),options);
    }
}
