using System.IO;
using System.Net;
using NetWatch.Data;
using NetWatch.Models;

namespace NetWatch.Response;

internal interface IRuleStore
{
    void Add(string name,string? app,string? ips,bool inbound);
    bool Exists(string name);
    void Remove(string name);
    void Update(string name,string addresses)=>throw new NotSupportedException();
}

internal sealed class WindowsRules : IRuleStore
{
    private static dynamic Create(string progId)=>Activator.CreateInstance(Type.GetTypeFromProgID(progId,true)!)!;
    public void Add(string name,string? app,string? ips,bool inbound)
    {
        dynamic rule=Create("HNetCfg.FWRule");
        rule.Name=name;
        rule.Grouping="NetWatch";
        rule.Direction=inbound?1:2;
        rule.Action=0;
        if(app!=null)rule.ApplicationName=app;
        else rule.RemoteAddresses=ips;
        rule.Enabled=true;
        Create("HNetCfg.FwPolicy2").Rules.Add(rule);
    }
    public bool Exists(string name)
    {
        try {return Create("HNetCfg.FwPolicy2").Rules.Item(name).Grouping=="NetWatch";}
        catch(Exception ex) when(ex.HResult==unchecked((int)0x80070002)){return false;}
    }
    public void Update(string name,string addresses)
    {
        if(!Exists(name))throw new IOException("NetWatch rule missing.");
        dynamic rule=Create("HNetCfg.FwPolicy2").Rules.Item(name);
        rule.RemoteAddresses=addresses;
    }
    public void Remove(string name)
    {
        if(Exists(name))Create("HNetCfg.FwPolicy2").Rules.Remove(name);
    }
}

// One durable intent, two directional rules. Persist before calling COM so the
// next start can clean up after a crash between Add(in) and Add(out).
internal sealed partial class TimedBlocks(Database db,IRuleStore rules)
{
    private static readonly object Gate=new();
    private const string Prefix="NetWatch_tmp_";
    internal static long Boot=>Database.Now-Environment.TickCount64;
    internal string[] Snapshot(string domain)
    {
        using var c=db.Open();
        using var q=c.Query("""
            SELECT DISTINCT remote_ip FROM flow_events WHERE domain=$p0 COLLATE NOCASE
              AND ts_last_ms>$p1 AND is_internal=0 LIMIT 33
            """,domain,Database.Now-86400000);
        using var r=q.ExecuteReader();
        var ips=new List<string>();
        while(r.Read())ips.Add(r.GetString(0));
        return ips.ToArray();
    }
    internal string Create(string kind,string target,string[] addresses,long? duration,bool reboot,
        string reason,long? alert,long now,long boot,int? refreshMinutes=null,bool shared=false)
    {
        if(refreshMinutes!=null && (kind!="domain" || refreshMinutes is <1 or >1440 ||
            Enrich.PublicSuffixList.Normalize(target)!=target))throw new InvalidDataException("Invalid refresh plan.");
        if(kind is not ("app" or "domain" or "ip"))throw new ArgumentException("Unsupported scope.");
        if(kind=="app" && (!Path.IsPathFullyQualified(target)||target.StartsWith(@"\\")||
            !target.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||!File.Exists(target)))
            throw new InvalidDataException("A local executable is required.");
        if(kind=="ip")addresses=[target];
        if(kind!="app" && ((addresses.Length==0 || addresses.Length>(refreshMinutes.HasValue?256:32)) ||
            addresses.Any(x=>!IPAddress.TryParse(x,out var ip)||!Collector.NetUtil.IsSupportedPeer(ip)||
            kind=="domain" && Collector.NetUtil.IsPrivate(ip))))throw new InvalidDataException("Check the number and scope of individual addresses.");
        string name=Prefix+Guid.NewGuid().ToString("N");
        string? ips=kind=="app"?null:string.Join(",",addresses);
        string? app=kind=="app"?target:null;
        lock(Gate)
        {
            using var c=db.Open();
            c.Exec("INSERT INTO timed_blocks VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,'pending')",
                name,kind,target,now,now+duration,reboot,boot,reason,alert,ips);
            try
            {
                rules.Add(name+"_in",app,ips,true);
                rules.Add(name+"_out",app,ips,false);
                using var tx=c.BeginTransaction();
                c.Exec("UPDATE timed_blocks SET state='active' WHERE rule_name=$p0",name);
                if(refreshMinutes is int minutes)c.Exec("INSERT INTO domain_refresh VALUES($p0,$p1,$p2,NULL,NULL)",
                    name,now+minutes*60000L,shared);
                Database.Audit(c,"block created",null,new{name,kind,target,ips,duration,reboot,reason,alert,refreshMinutes,shared});
                tx.Commit();
            }
            catch {Remove(name,"block failed");throw;}
        }
        return name;
    }
    internal void Remove(string name,string reason="unblocked")
    {
        if(!name.StartsWith(Prefix,StringComparison.Ordinal)||!Guid.TryParseExact(name[Prefix.Length..],"N",out _))
            throw new InvalidDataException("Unrecognised rule.");
        lock(Gate)
        {
            using var c=db.Open();
            if(c.Exec("UPDATE timed_blocks SET state='removing' WHERE rule_name=$p0",name)==0)return;
            rules.Remove(name+"_in");
            rules.Remove(name+"_out");
            using var tx=c.BeginTransaction();
            c.Exec("DELETE FROM domain_refresh WHERE rule_name=$p0",name);
            c.Exec("DELETE FROM timed_blocks WHERE rule_name=$p0",name);
            Database.Audit(c,reason,name,null);
            tx.Commit();
        }
    }
    internal List<BlockEntry> List()
    {
        using var c=db.Open();
        using var q=c.Query("SELECT t.*,d.next_ms,d.shared,d.error,d.pending FROM timed_blocks t LEFT JOIN domain_refresh d USING(rule_name) ORDER BY created_ms DESC");
        using var r=q.ExecuteReader();
        var rows=new List<BlockEntry>();
        while(r.Read())rows.Add(new(){RuleName=r.GetString(0),Kind=r.GetString(1),Key=r.GetString(2),
            Created=DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(3)).LocalDateTime.ToString("g"),
            Expires=r.IsDBNull(4)?null:r.GetInt64(4),Reboot=r.GetBoolean(5),Boot=r.GetInt64(6),Label=r.GetString(7),
            AlertId=r.IsDBNull(8)?null:r.GetInt64(8),State=r.GetString(10),Addresses=r[9] as string,Next=r.IsDBNull(11)?null:r.GetInt64(11),
            Shared=!r.IsDBNull(12) && r.GetBoolean(12),Issue=r[13] as string,Restore=r[14] as string});
        return rows;
    }
    internal void Sweep(long now,long boot)
    {
        lock(Gate)
        foreach(var row in List())
        {
            try
            {
                var name=row.RuleName;
                if(row.State!="active")Remove(name,"incomplete block recovered");
                else if(row.Expires<=now || row.Reboot && Math.Abs(boot-row.Boot)>60000)Remove(name,"block expired");
                else if(!rules.Exists(name+"_in") || !rules.Exists(name+"_out"))Remove(name,"firewall rule deleted outside NetWatch");
            }
            catch(Exception e){db.Health("warning","Firewall cleanup pending · "+e.GetType().Name);}
        }
    }
}
