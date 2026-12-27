using System.IO;
using NetWatch.Data;

namespace NetWatch.Response;

// A separate clock keeps rollback alive when dashboard refresh, ETW or DNS is paused.
internal sealed class ResponseService:IDisposable
{
    readonly Database db;
    readonly SettingsStore settings;
    readonly CancellationTokenSource stop=new();
    readonly System.Threading.Timer timer;
    readonly TimedBlocks domains;
    readonly FileStream lease;
    readonly Task refresh;
    internal Isolation Policy {get;}
    int busy;
    long retry;
    internal ResponseService(Database db,SettingsStore settings)
    {
        this.db=db;this.settings=settings;
        lease=new FileStream(db.DbPath+".response.lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        Policy=new(db,new WindowsProfiles());
        domains=new(db,new WindowsRules());
        try{Policy.Recover();}
        catch(Exception e){Warn("Firewall recovery pending",e);}
        timer=new System.Threading.Timer(_=>Tick(),null,1000,1000);
        refresh=Task.Run(()=>Refresh(stop.Token));
    }
    void Warn(string message,Exception e)
    {
        try{db.Health("error",message+" · "+e.GetType().Name);}catch(Exception){}
    }
    void Tick()
    {
        if(Interlocked.Exchange(ref busy,1)!=0)return;
        try
        {
            if(!stop.IsCancellationRequested && Policy.Current!=null && Environment.TickCount64>=retry)
                Policy.Tick(Database.Now);
        }
        catch(Exception e){retry=Environment.TickCount64+10000;Warn("Firewall rollback will retry",e);}
        finally{Volatile.Write(ref busy,0);}
    }
    async Task Refresh(CancellationToken cancel)
    {
        int? Minutes()=>settings.Current.Response.DomainRefresh && settings.Current.Detectors.TimedBlocks
            ?Math.Clamp(settings.Current.Response.RefreshMinutes,1,1440):null;
        while(!cancel.IsCancellationRequested)
        {
            try
            {

                await domains.RefreshDue(Database.Now,Minutes,Exceptions.Resolve,cancel);
            }
            catch(OperationCanceledException) when(cancel.IsCancellationRequested){break;}
            catch(Exception e){Warn("Domain refresh incomplete",e);}
            try{await Task.Delay(15000,cancel);}catch(OperationCanceledException){break;}
        }
    }
    public void Dispose()
    {
        stop.Cancel();
        timer.Dispose();
        try{Policy.Exit("application exit");}
        catch(Exception e){Warn("Restore on next startup",e);}
        try{refresh.Wait(2000);}catch(AggregateException){}
        lease.Dispose();
    }
}
