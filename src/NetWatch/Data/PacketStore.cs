using System.IO;
using System.Text.Json;
using NetWatch.Capture;
using NetWatch.Detect;
using NetWatch.Enrich;

namespace NetWatch.Data;

internal sealed record FingerprintRow(string Image,string Kind,string Value,long First,long Last,long Count)
{
    public string App=>Path.GetFileName(Image.Split('#')[0]);
    public string Since=>DateTimeOffset.FromUnixTimeMilliseconds(First).LocalDateTime.ToString("yyyy-MM-dd HH:mm");
}

public sealed partial class Database
{
    internal FlowEvent? MatchPacket(SocketKey key,long at)
    {
        using var c=Open();
        using var q=c.Query("""
            SELECT f.id,f.domain,coalesce(p.body,json_extract(f.body,'$.Process')),f.ts_start_ms,f.ts_last_ms,f.inbound
            FROM flow_events f INDEXED BY ix_packet_socket LEFT JOIN process_instances p ON p.id=f.process_instance_id
            WHERE f.remote_ip=$p0 AND f.remote_port=$p1 AND f.proto=$p2 AND f.local_ip=$p3 AND f.local_port=$p4
              AND f.ts_start_ms<=$p5+2000 AND f.ts_last_ms>=$p5-2000
            ORDER BY max(f.ts_start_ms-$p5,0,$p5-f.ts_last_ms),f.ts_start_ms DESC LIMIT 1
            """,key.Remote,key.Port,key.Protocol,key.Local,key.LocalPort,at);
        using var r=q.ExecuteReader();
        if(!r.Read() || r[2] is not string process)return null;
        return new FlowEvent(r.GetInt64(3),JsonSerializer.Deserialize<ProcessContext>(process)!,key.Remote,key.Port,
            key.Protocol,r[1] as string,LocalIp:key.Local,LocalPort:key.LocalPort)
            {FlowId=r.GetInt64(0),LastMs=r.GetInt64(4),Inbound=r.GetBoolean(5)};
    }
    internal void MergeDns(DnsReply dns,long at,ProcessContext? process)
    {
        using var c=Open();
        using var tx=c.BeginTransaction();
        long row=c.Number("""
            SELECT id FROM dns_events WHERE ts_ms BETWEEN $p0-2000 AND $p0+2000 AND
            rtrim(qname,'.')=$p1 COLLATE NOCASE AND qtype=$p2
            ORDER BY abs(ts_ms-$p0) LIMIT 1
            """,at,dns.Name,dns.Type);
        if(row!=0)c.Exec("""
            UPDATE dns_events SET ttl=coalesce($p0,ttl),rcode=$p1,
              answers=CASE WHEN answers IS NULL OR answers='[]' THEN $p2 ELSE answers END WHERE id=$p3
            """,dns.Ttl,dns.Code,JsonSerializer.Serialize(dns.Answers),row);
        else c.Exec("""
            INSERT INTO dns_events(ts_ms,qname,qtype,registered_domain,rcode,answers,ttl,process_instance_id,image_key,source_event)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,0)
            """,at,dns.Name,dns.Type,PublicSuffixList.Current.Registered(dns.Name),dns.Code,
            JsonSerializer.Serialize(dns.Answers),dns.Ttl,process==null?null:RecordProcess(c,process,at),process?.ImageKey);
        tx.Commit();
    }
    internal bool Resolved(string host,string ip,long at)
    {
        using var c=Open();
        return c.Number("""
            SELECT EXISTS(SELECT 1 FROM dns_events INDEXED BY ix_packet_dns WHERE ts_ms BETWEEN $p0 AND $p1 AND
            rtrim(qname,'.')=$p2 COLLATE NOCASE AND EXISTS(SELECT 1 FROM json_each(answers) WHERE value=$p3))
            """,at-Day,at+2000,host,ip)!=0;
    }
    internal bool SavePacket(FlowEvent flow,Observation o)
    {
        using var c=Open();
        using var tx=c.BeginTransaction();
        if(flow.FlowId>0 && o.Protocol!=null)
            c.Exec("INSERT OR REPLACE INTO packet_protocol VALUES($p0,$p1)",flow.FlowId,o.Protocol);
        bool novel=false;
        var h=o.Hello;
        if(h!=null || o.Certificate!=null)
        {
            string image=flow.Process.ImageKey;
            c.Exec("""
                INSERT INTO tls_fingerprints(flow_id,image_key,observed_ms,remote_ip,remote_port,ja3,ja3s,ja4,server_hash,sni,alpn,tls_version,certificate_json)
                VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10,$p11,$p12)
                ON CONFLICT(flow_id) DO UPDATE SET ja3=coalesce(excluded.ja3,ja3),ja3s=coalesce(excluded.ja3s,ja3s),
                ja4=coalesce(excluded.ja4,ja4),server_hash=coalesce(excluded.server_hash,server_hash),
                sni=coalesce(excluded.sni,sni),alpn=coalesce(excluded.alpn,alpn),
                tls_version=coalesce(excluded.tls_version,tls_version),certificate_json=coalesce(excluded.certificate_json,certificate_json)
                """,flow.FlowId>0?flow.FlowId:null,image,o.Time,flow.RemoteIp,flow.Port,h?.Ja3,h?.Ja3S,h?.Ja4,h?.ServerHash,h?.Sni,
                h?.Alpn,h?.Version,o.Certificate==null?null:JsonSerializer.Serialize(o.Certificate));
            if(flow.Process.Pid>0)
            {
                bool prior=h?.Ja3!=null && c.Number("SELECT EXISTS(SELECT 1 FROM image_fingerprints WHERE image_key=$p0 AND kind IN ('JA3','JA4'))",image)>0;
                foreach(var (kind,value) in new[]{("JA3",h?.Ja3),("JA4",h?.Ja4),("JA3S",h?.Ja3S),("Server",h?.ServerHash),("Certificate",o.Certificate?.Sha256)})
                {
                    if(value==null)continue;
                    bool first=c.Exec("INSERT OR IGNORE INTO image_fingerprints VALUES($p0,$p1,$p2,$p3,$p3,1)",image,kind,value,o.Time)>0;
                    if(!first)c.Exec("""
                        UPDATE image_fingerprints SET observations=observations+1,first_ms=min(first_ms,$p3),last_ms=max(last_ms,$p3)
                        WHERE image_key=$p0 AND kind=$p1 AND value=$p2
                        """,image,kind,value,o.Time);
                    // JA4 is order-independent. Ignore JA3-only variation when it is available.
                    if(prior && first && (kind=="JA4" || kind=="JA3" && h?.Ja4==null))novel=true;
                }
            }
        }
        tx.Commit();
        return novel;
    }
    internal List<FingerprintRow> Fingerprints(string? image=null)
    {
        using var c=Display();
        using var q=c.Query("""
            SELECT image_key,kind,value,first_ms,last_ms,observations FROM image_fingerprints
            WHERE ($p0 IS NULL OR image_key=$p0) ORDER BY last_ms DESC,kind LIMIT 1000
            """,image);
        using var r=q.ExecuteReader();
        List<FingerprintRow> rows=[];
        while(r.Read())rows.Add(new(r.GetString(0),r.GetString(1),r.GetString(2),r.GetInt64(3),r.GetInt64(4),r.GetInt64(5)));
        return rows;
    }
    internal string EvidenceDirectory=>Path.Combine(Path.GetDirectoryName(DbPath)!,"evidence");
    internal string EvidenceFile(long id)=>Path.Combine(EvidenceDirectory,$"alert-{id}.pcapng");
    internal string? EvidencePath(long id)
    {
        var path=EvidenceFile(id);
        if(!File.Exists(path))return null;
        try
        {
            if(File.GetAttributes(EvidenceDirectory).HasFlag(FileAttributes.ReparsePoint) ||
               File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))return null;
            using var c=Open();
            return c.Number("SELECT count(*) FROM packet_evidence WHERE alert_id=$p0",id)>0?path:null;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException){return null;}
    }
    internal void SaveEvidence(long id,long now,Frame[] frames,PacketOptions settings)
    {
        if(!settings.Evidence || frames.Length==0 || id<=0)return;
        var directory=Directory.CreateDirectory(EvidenceDirectory);
        if(directory.Attributes.HasFlag(FileAttributes.ReparsePoint))return;
        string path=EvidenceFile(id);
        if(File.Exists(path))return;
        string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try
        {
            using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                if(CaptureFile.Write(file,frames,Math.Min(5,settings.FileMiB)*1048576)==0)return;
            File.Move(temp,path);
            using var c=Open();
            c.Exec("INSERT OR REPLACE INTO packet_evidence VALUES($p0,$p1,$p2)",id,now,new FileInfo(path).Length);
        }
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
    internal void ExpireEvidence(long now,int days)
    {
        if(!Directory.Exists(EvidenceDirectory) || File.GetAttributes(EvidenceDirectory).HasFlag(FileAttributes.ReparsePoint))return;
        using var c=Open();
        List<long> ids=[];
        using(var q=c.Query("SELECT alert_id FROM packet_evidence WHERE created_ms<=$p0",now-days*Day))
        using(var r=q.ExecuteReader())while(r.Read())ids.Add(r.GetInt64(0));
        foreach(long id in ids)
        {
            File.Delete(EvidenceFile(id));
            c.Exec("DELETE FROM packet_evidence WHERE alert_id=$p0",id);
        }
    }
}
