using System.IO;
using System.Reflection;
using System.Text.Json;
using NetWatch.Data;

namespace NetWatch.Response;

internal record Profile(int Id,int Inbound,int Outbound,bool Enabled);
internal record Plan(Profile[] Profiles,Permit[] Rules);
internal record Session(Guid Id,bool Quarantine,long Expires,string State,Plan Plan)
{
    internal string Title=>Quarantine?"Host quarantine":"Lock Down";
    internal string Rule(int index)=>$"NetWatch_{(Quarantine?"quarantine":"lockdown")}_{Id:N}_{index}";
}
internal interface IProfiles
{
    Profile Read(int profile);
    void Set(int profile,bool inbound,int action);
    void Allow(string name,Permit permit);
    void Remove(string name);
}

internal sealed class WindowsProfiles:IProfiles
{
    static object Com(string id)=>Activator.CreateInstance(Type.GetTypeFromProgID(id,true)!)!;
    static int Read(object policy,string name,int id)=>Convert.ToInt32(policy.GetType()
        .InvokeMember(name,BindingFlags.GetProperty,null,policy,[id]));
    public Profile Read(int profile)
    {
        var policy=Com("HNetCfg.FwPolicy2");
        return new(profile,Read(policy,"DefaultInboundAction",profile),Read(policy,"DefaultOutboundAction",profile),
            Read(policy,"FirewallEnabled",profile)!=0);
    }
    public void Set(int profile,bool inbound,int action)
    {
        var policy=Com("HNetCfg.FwPolicy2");
        string property=inbound?"DefaultInboundAction":"DefaultOutboundAction";
        policy.GetType().InvokeMember(property,BindingFlags.SetProperty,null,policy,[profile,action]);
        if(Read(policy,property,profile)!=action)throw new IOException("Windows policy did not accept the requested default.");
    }
    internal static object Prepare(string name,Permit permit)
    {
        dynamic rule=Com("HNetCfg.FWRule");
        rule.Name=name;
        rule.Grouping="NetWatch";
        rule.Direction=permit.Inbound?1:2;
        rule.Action=1;
        rule.Protocol=permit.Protocol;
        rule.RemoteAddresses=permit.Address;
        if(permit.Inbound)rule.LocalPorts=permit.Port.ToString();
        else rule.RemotePorts=permit.Port.ToString();
        if(permit.App!=null)rule.ApplicationName=permit.App;
        rule.Enabled=true;
        return rule;
    }
    public void Allow(string name,Permit permit)
    {
        dynamic policy=Com("HNetCfg.FwPolicy2");
        policy.Rules.Add(Prepare(name,permit));
        if(!new WindowsRules().Exists(name))throw new IOException("Allow rule was not applied.");
    }
    public void Remove(string name)=>new WindowsRules().Remove(name);
}

// Persist the entire undo plan before any COM call that changes the host.
// Retain it until every compensating operation succeeds, including after a crash.
internal sealed class Isolation(Database db,IProfiles firewall,Func<long>? clock=null)
{
    readonly object gate=new();
    readonly Func<long> ticks=clock??(()=>Environment.TickCount64);
    long deadline;
    volatile Session? current;
    internal Session? Current=>current;
    internal long Remaining(long now)=>current is {} item?
        Math.Max(0,Math.Min(item.Expires-now,Interlocked.Read(ref deadline)-ticks())):0;
    internal void Recover()
    {
        lock(gate)
        {
            using var c=db.Open();
            using var cmd=c.Query("SELECT session_id,mode,expires_ms,state,plan_json FROM response_session");
            using(var row=cmd.ExecuteReader())
            {
                if(!row.Read())return;
                var plan=JsonSerializer.Deserialize<Plan>(row.GetString(4))??throw new InvalidDataException();
                if(!plan.Profiles.Select(p=>p.Id).SequenceEqual([1,2,4]) || plan.Rules.Length>128 ||
                    plan.Profiles.Any(p=>p.Inbound is not (0 or 1) || p.Outbound is not (0 or 1)))
                    throw new InvalidDataException("Invalid firewall recovery record.");
                current=new(Guid.Parse(row.GetString(0)),row.GetString(1)=="quarantine",row.GetInt64(2),row.GetString(3),plan);
            }
            Exit("startup recovery");
        }
    }
    internal void Start(bool quarantine,Permit[] rules,int minutes,long now,bool confirmed)
    {
        lock(gate)
        {
            if(!confirmed)throw new InvalidOperationException("Confirmation required.");
            if(current!=null)throw new InvalidOperationException("Exit the current session first.");
            if(minutes is <1 or >120 || rules.Length>128 ||
               rules.Any(r=>quarantine && r.Purpose!="Management" || r.Port is <1 or >65535 || r.Protocol is not (6 or 17)))
                throw new InvalidDataException("Invalid exceptions or duration.");
            var profiles=new[]{1,2,4}.Select(firewall.Read).ToArray();
            if(profiles.Any(p=>!p.Enabled || p.Inbound is not (0 or 1) || p.Outbound is not (0 or 1)))
                throw new InvalidOperationException("All three Windows Firewall profiles must be enabled.");
            var item=new Session(Guid.NewGuid(),quarantine,now+minutes*60000L,"applying",new(profiles,rules));
            using var c=db.Open();
            using(var tx=c.BeginTransaction())
            {
                c.Exec("INSERT INTO response_session VALUES(1,$p0,$p1,$p2,$p3,$p4)",item.Id.ToString(),
                    quarantine?"quarantine":"lockdown",item.Expires,item.State,JsonSerializer.Serialize(item.Plan));
                Database.Audit(c,"isolation requested",profiles,item);
                tx.Commit();
            }
            deadline=ticks()+minutes*60000L;
            current=item;
            try
            {
                for(int i=0;i<rules.Length;i++)firewall.Allow(item.Rule(i),rules[i]);
                foreach(var p in profiles)
                {
                    if(p.Outbound!=0)firewall.Set(p.Id,false,0);
                    if(quarantine && p.Inbound!=0)firewall.Set(p.Id,true,0);
                }
                c.Exec("UPDATE response_session SET state='active'");
                current=item with{State="active"};
                db.Audit("isolation active",null,current.Id);
            }
            catch
            {
                Exit("failed start");
                throw;
            }
        }
    }
    internal void Extend(int minutes,long now,bool confirmed)
    {
        lock(gate)
        {
            if(!confirmed || current is not {State:"active"} s || Remaining(now)==0 ||
               minutes is <1 or >120 || Remaining(now)+minutes*60000L>7200000)
                throw new InvalidOperationException("Use an active timer with at most 120 minutes remaining after extension.");
            var updated=s with{Expires=now+Remaining(now)+minutes*60000L};
            using var c=db.Open();
            using var tx=c.BeginTransaction();
            c.Exec("UPDATE response_session SET expires_ms=$p0",updated.Expires);
            Database.Audit(c,"isolation extended",s.Expires,updated.Expires);
            tx.Commit();
            deadline=ticks()+updated.Expires-now;
            current=updated;
        }
    }
    internal void Tick(long now)
    {
        lock(gate)
            if(current!=null && (current.State=="restoring" || Remaining(now)<=0))Exit("timer or recovery");
    }
    internal void Exit(string reason)
    {
        lock(gate)
        {
            if(current is not {} item)return;
            current=item with{State="restoring"};
            List<Exception> failures=[];
            void Try(Action action){try{action();}catch(Exception e){failures.Add(e);}}
            Try(()=>db.Audit("isolation restoring",item.Id,reason));
            foreach(var p in item.Plan.Profiles)
            {
                if(p.Outbound!=0)Try(()=>firewall.Set(p.Id,false,p.Outbound));
                if(item.Quarantine && p.Inbound!=0)Try(()=>firewall.Set(p.Id,true,p.Inbound));
            }
            for(int i=0;i<item.Plan.Rules.Length;i++)Try(()=>firewall.Remove(item.Rule(i)));
            using var c=db.Open();
            if(failures.Count>0)
            {
                c.Exec("UPDATE response_session SET state='restoring'");
                db.Audit("isolation recovery pending",item.Id,failures.Count);
                throw new IOException("Firewall restoration incomplete. NetWatch will retry.",failures[0]);
            }
            using var tx=c.BeginTransaction();
            c.Exec("DELETE FROM response_session WHERE session_id=$p0",item.Id.ToString());
            Database.Audit(c,"isolation restored",item.Id,reason);
            tx.Commit();
            current=null;
        }
    }
}
