using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using NetWatch.Data;
using NetWatch.Collector;
using NetWatch.Enrich;
using NetWatch.Models;

namespace NetWatch.Response;

internal record Resolution(string Domain,string[] Addresses,bool Shared,bool Cached);

internal sealed partial class TimedBlocks
{
    internal async Task<Resolution> ResolveDomain(string name,long now,
        Func<string,CancellationToken,Task<string[]>> lookup,CancellationToken cancel)
    {
        if(PublicSuffixList.Normalize(name) is not {} domain || !domain.Contains('.') || domain.Contains('_'))
            throw new InvalidDataException("Use a complete DNS name.");
        string[] live=[];
        try{live=await lookup(domain+".",cancel).ConfigureAwait(false);}
        catch(Exception ex) when(ex is SocketException or TimeoutException){}
        cancel.ThrowIfCancellationRequested();
        using var c=db.Open();
        var ips=new SortedSet<string>(StringComparer.Ordinal);
        void Add(string value)
        {
            if(!IPAddress.TryParse(value,out var ip))return;
            if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
            if(NetUtil.IsSupportedPeer(ip) && !NetUtil.IsPrivate(ip) && !NetUtil.IsLocalMachineAddress(ip))ips.Add(ip.ToString());
        }
        foreach(string value in live)Add(value);
        if(live.Length>0 && ips.Count==0)throw new IOException("No safe public address in the DNS response.");
        using(var query=c.Query("""
            SELECT DISTINCT j.value FROM dns_events d,json_each(d.answers) j
            WHERE rtrim(qname,'.')=$p0 COLLATE NOCASE AND ts_ms BETWEEN $p1-86400000 AND $p1
            AND ts_ms+coalesce(ttl,300)*1000>$p1 AND json_valid(d.answers) LIMIT 257
            """,domain,now))
        using(var r=query.ExecuteReader())while(r.Read())if(r[0] is string value)Add(value);
        if(ips.Count is 0 or >256)throw new IOException("No current public DNS result or over 256 addresses. No rules changed.");
        var json=JsonSerializer.Serialize(ips);
        bool shared=c.Number("""
            SELECT EXISTS(SELECT 1 FROM flow_events WHERE ts_last_ms>$p2 AND domain<>'' AND domain<>$p0 COLLATE NOCASE
                AND remote_ip IN (SELECT value FROM json_each($p1)))
            OR EXISTS(SELECT 1 FROM dns_events d,json_each(d.answers) j WHERE ts_ms>$p2 AND json_valid(d.answers)
                AND rtrim(qname,'.')<>$p0 COLLATE NOCASE AND j.value IN (SELECT value FROM json_each($p1)))
            OR EXISTS(SELECT 1 FROM ip_info WHERE ip IN (SELECT value FROM json_each($p1)) AND
                (org LIKE '%cloudflare%' OR org LIKE '%akamai%' OR org LIKE '%fastly%' OR org LIKE '%cloudfront%'
                    OR org LIKE '%cdn%' OR org LIKE '%amazon%' OR org LIKE '%azure%'))
            """,domain,json,now-Database.Day)!=0;
        return new(domain,ips.ToArray(),shared,live.Length==0);
    }

    // Only confirmed, refreshable domain rules are scheduled. A legacy static
    // block never causes a new network request. Do not hold Gate during DNS.
    internal async Task RefreshDue(long now,Func<int?> interval,
        Func<string,CancellationToken,Task<string[]>> lookup,CancellationToken cancel)
    {
        foreach(var row in List().Where(x=>x.Next!=null && x.State=="active"))
        {
            if(row.Expires<=now || row.Reboot && Math.Abs(Boot-row.Boot)>60000)continue;
            try
            {
                if(row.Restore!=null)
                {
                    lock(Gate)
                    {
                        using var c=db.Open();
                        if(!Active(c,row))continue;
                        Replace(row.RuleName,row.Addresses!);
                        c.Exec("UPDATE domain_refresh SET pending=NULL,error='Refresh failed' WHERE rule_name=$p0",row.RuleName);
                        Database.Audit(c,"domain rollback recovered",row.RuleName,row.Addresses);
                    }
                }
                if(row.Next>now || interval()==null)continue;
                var result=await ResolveDomain(row.Key,now,lookup,cancel);
                cancel.ThrowIfCancellationRequested();
                lock(Gate)
                {
                    using var c=db.Open();
                    if(interval() is not int minutes || !Active(c,row) || row.Expires<=Database.Now)continue;
                    string addresses=string.Join(",",result.Addresses);
                    if(row.Addresses!=addresses)
                    {
                        c.Exec("UPDATE domain_refresh SET pending=$p1 WHERE rule_name=$p0",row.RuleName,addresses);
                        try{Replace(row.RuleName,addresses);}
                        catch
                        {
                            Replace(row.RuleName,row.Addresses!);
                            c.Exec("UPDATE domain_refresh SET pending=NULL WHERE rule_name=$p0",row.RuleName);
                            throw;
                        }
                    }
                    using var tx=c.BeginTransaction();
                    c.Exec("UPDATE timed_blocks SET addresses=$p1 WHERE rule_name=$p0",row.RuleName,addresses);
                    c.Exec("UPDATE domain_refresh SET pending=NULL,shared=$p1,next_ms=$p2,error=$p3 WHERE rule_name=$p0",
                        row.RuleName,result.Shared,now+minutes*60000L,result.Cached?"DNS cache":null);
                    Database.Audit(c,"domain refreshed",row.Addresses,new{row.RuleName,result.Domain,addresses,result.Shared});
                    tx.Commit();
                }
            }
            catch(Exception e) when(e is not OperationCanceledException)
            {
                using var c=db.Open();
                c.Exec("UPDATE domain_refresh SET next_ms=$p1,error=CASE WHEN pending IS NULL THEN 'Refresh failed' ELSE 'Rollback pending' END WHERE rule_name=$p0",
                    row.RuleName,now+60000L);
                db.Audit("domain refresh failed",row.RuleName,e.GetType().Name);
            }
        }
    }
    static bool Active(Microsoft.Data.Sqlite.SqliteConnection c,BlockEntry row)=>c.Number("""
        SELECT count(*) FROM timed_blocks WHERE rule_name=$p0 AND state='active' AND kind='domain' AND addresses=$p1
        """,row.RuleName,row.Addresses)==1;
    void Replace(string name,string addresses)
    {
        if(!name.StartsWith(Prefix,StringComparison.Ordinal) || !Guid.TryParseExact(name[Prefix.Length..],"N",out _) ||
           addresses.Split(',').Any(s=>!IPAddress.TryParse(s,out var ip) || !NetUtil.IsSupportedPeer(ip) || NetUtil.IsPrivate(ip)))
            throw new InvalidDataException("Invalid rule or addresses.");
        rules.Update(name+"_in",addresses);
        rules.Update(name+"_out",addresses);
    }
}
