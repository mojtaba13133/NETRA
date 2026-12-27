using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Reflection;

namespace NetWatch.Monitoring;

// The original tray app predates service mode. Ask Restart Manager to let
// that single interactive NetWatch flush and exit. Never use force shutdown.
internal static class DesktopUpgrade
{
    [StructLayout(LayoutKind.Sequential)]
    struct Identity {internal uint Pid;internal System.Runtime.InteropServices.ComTypes.FILETIME Created;}
    [DllImport("rstrtmgr.dll",CharSet=CharSet.Unicode)]
    static extern int RmStartSession(out uint session,uint flags,StringBuilder key);
    [DllImport("rstrtmgr.dll",CharSet=CharSet.Unicode)]
    static extern int RmRegisterResources(uint session,uint files,IntPtr names,uint apps,[In]Identity[] identities,uint services,IntPtr serviceNames);
    [DllImport("rstrtmgr.dll")]
    static extern int RmShutdown(uint session,uint flags,IntPtr callback);
    [DllImport("rstrtmgr.dll")]
    static extern int RmEndSession(uint session);

    internal static void RequestExit(string? installed=null)
    {
        if(installed==null && (!CollectorInstall.SessionActive() || CollectorInstall.Registered))return;
        using var self=Process.GetCurrentProcess();
        var previous=Process.GetProcessesByName("NetWatch").Concat(Process.GetProcessesByName("Radbin")).Concat(Process.GetProcessesByName("NETRA")).Where(p=>p.Id!=self.Id && p.SessionId==self.SessionId).ToArray();
        try
        {
            if(previous.Length==0)return;
            if(previous.Length!=1)
            {
                if(installed!=null)throw new InvalidOperationException("Exit the other NetWatch dashboards first.");
                return;
            }
            var old=previous[0];
            var exe=old.MainModule?.FileName;
            if(installed!=null && !string.Equals(exe,installed,StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The running dashboard differs from the installed version.");
            if(exe==null || Path.GetFileName(exe) is not ("NetWatch.exe" or "Radbin.exe" or "NETRA.exe") ||
                AssemblyName.GetAssemblyName(Path.ChangeExtension(exe,".dll")).Name!=Path.GetFileNameWithoutExtension(exe) ||
                FileVersionInfo.GetVersionInfo(exe).CompanyName!=(Path.GetFileName(exe)=="NetWatch.exe"?"Zaraban Security":Path.GetFileName(exe)=="Radbin.exe"?"Radbin contributors":"NETRA contributors"))
            {
                if(installed!=null)throw new InvalidOperationException("Unable to identify the installed dashboard.");
                return;
            }
            long created=old.StartTime.ToFileTimeUtc();
            Identity id=new(){Pid=(uint)old.Id,Created=new(){dwHighDateTime=(int)(created>>32),dwLowDateTime=(int)created}};
            if(RmStartSession(out var session,0,new StringBuilder(33))!=0)
            {
                if(installed!=null)throw new InvalidOperationException("Windows could not request dashboard shutdown.");
                return;
            }
            try
            {
                if(RmRegisterResources(session,0,IntPtr.Zero,1,[id],0,IntPtr.Zero)==0 &&
                    RmShutdown(session,0,IntPtr.Zero)==0)old.WaitForExit(15000);
                if(installed!=null && !old.HasExited)throw new InvalidOperationException(
                    Loc.Pick("Save your work, exit NetWatch from the tray, then retry.",
                        "تغییرات را ذخیره کنید و از کنار ساعت ویندوز از برنامه خارج شوید. بعد دوباره امتحان کنید.",
                        "احفظ عملك وأغلق البرنامج من شريط المهام ثم أعد المحاولة."));
            }
            finally{RmEndSession(session);}
        }
        finally{foreach(var p in previous)p.Dispose();}
    }
}
