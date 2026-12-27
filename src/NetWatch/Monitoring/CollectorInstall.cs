using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Diagnostics.Tracing.Session;
using NetWatch.Data;
using NetWatch.Collector;

namespace NetWatch.Monitoring;

// The privileged service never starts an executable in Downloads, the source
// tree or a per-user profile. Its working files live below a restricted ACL.
internal static class CollectorInstall
{
    internal const string Name="NetWatchCollector";
    internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"NetWatch");
    internal static readonly string Private=Path.Combine(Root,"ServiceData");
    internal static readonly string Db=Path.Combine(Private,"netwatch.db");
    internal static readonly string Config=Path.Combine(Private,"collector.json");
    internal static readonly string Status=Path.Combine(Root,"status.json");
    internal static readonly string StartError=Path.Combine(Private,"start-error.txt");
    internal static string Marker=>Path.Combine(Private,"initialized");
    internal static bool UsesServiceData=>File.Exists(Marker) && File.Exists(Db);
    internal static string CurrentDatabase=>UsesServiceData?Db:Database.DefaultDbPath();
    internal static bool Registered
    {
        get
        {
            using var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Name);
            return key!=null;
        }
    }

    internal static void Write(string path,string content)
    {
        var temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{File.WriteAllText(temp,content);File.Move(temp,path,true);}
        finally{if(File.Exists(temp))File.Delete(temp);}
    }

    internal static string SerializeConfig(Settings settings)
    {
        // Explicit allow-list. Keep DPAPI material, remote URLs, API credentials
        // and the analyst's searches out of the machine-level settings.
        var feeds=settings.Feeds;
        var copy=new Settings{
            HideIran=settings.HideIran,ExcludePrivateRanges=settings.ExcludePrivateRanges,IncludeLoopback=settings.IncludeLoopback,
            ExcludedDomains=settings.ExcludedDomains,ExcludedCidrs=settings.ExcludedCidrs,
            Packets=settings.Packets,
            Detectors=JsonSerializer.Deserialize<Detect.DetectorSettings>(JsonSerializer.Serialize(settings.Detectors))!,
            Feeds=new(){Local=feeds.Local,Feodo=feeds.Feodo,Tor=feeds.Tor,
                ThreatFox=feeds.Active("ThreatFox",settings.FeedKey),Urlhaus=feeds.Active("URLhaus",settings.FeedKey),
                DomainAge=feeds.DomainAge}
        };
        // Delivery runs only in the desktop. Preserve flags for the alert queue.
        var export=copy.Detectors.Export;
        copy.Detectors.Export=new(){Splunk=export.Splunk,Syslog=export.Syslog,File=export.File,Flows=export.Flows};
        return JsonSerializer.Serialize(copy);
    }
    internal static void Update(Settings s)=>Write(Config,SerializeConfig(s));
    internal static Pulse? Read()
    {
        try
        {
            using var file=new FileStream(Status,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            return JsonSerializer.Deserialize<Pulse>(file);
        }
        catch(Exception){return null;}
    }
    internal static bool SessionActive()=>TraceEventSession.GetActiveSessionNames()
        .Contains(EtwCollector.SessionName,StringComparer.OrdinalIgnoreCase);
    static void Secure(string path,bool privateData)
    {
        var folder=Directory.CreateDirectory(path);
        if(folder.Attributes.HasFlag(FileAttributes.ReparsePoint))throw new IOException("Unexpected installation link");
        var acl=folder.GetAccessControl();
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var owner=acl.GetOwner(typeof(SecurityIdentifier));
        if(!admin.Equals(owner) && !system.Equals(owner) && !Equals(owner,WindowsIdentity.GetCurrent().User))
            throw new UnauthorizedAccessException("Unexpected installation directory owner.");
        var safe=new DirectorySecurity();
        safe.SetAccessRuleProtection(true,false);
        safe.SetOwner(admin);
        void Allow(SecurityIdentifier identity,FileSystemRights rights)=>safe.AddAccessRule(new FileSystemAccessRule(
            identity,rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        Allow(admin,FileSystemRights.FullControl);Allow(system,FileSystemRights.FullControl);
        if(!privateData)Allow(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null),FileSystemRights.ReadAndExecute);
        folder.SetAccessControl(safe);
    }
    internal static void PrepareHistory(string source,string destination)
    {
        if(File.Exists(destination))return;
        if(!File.Exists(source)){new Database(destination).Initialize();return;}
        string temp=destination+"."+Guid.NewGuid().ToString("N")+".tmp";
        try
        {
            using(var old=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=source,Mode=SqliteOpenMode.ReadOnly,Pooling=false}.ToString()))
            using(var copy=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=temp,Pooling=false}.ToString()))
            {
                old.Open();copy.Open();old.BackupDatabase(copy);
                using var check=copy.CreateCommand();check.CommandText="PRAGMA quick_check";
                if(check.ExecuteScalar()?.ToString()!="ok")throw new InvalidDataException("Database verification failed");
            }
            File.Move(temp,destination);
        }
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
    static string Deploy()
    {
        string source=AppContext.BaseDirectory;
        string folder=Path.Combine(Root,"App-"+Guid.NewGuid().ToString("N"));
        Secure(folder,false);
        // Only deploy runtime assets named in the published dependency graph.
        using var manifest=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(source,"NETRA.deps.json")));
        var allowed=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var target in manifest.RootElement.GetProperty("targets").EnumerateObject())
            foreach(var package in target.Value.EnumerateObject())
                foreach(var group in package.Value.EnumerateObject())
                    if(group.Name is "runtime" or "native" or "runtimeTargets" or "resources")
                        foreach(var entry in group.Value.EnumerateObject())
                            allowed.Add(Path.GetFileName(entry.Name));
        void Copy(string from,string to,bool nested)
        {
            if(File.GetAttributes(from).HasFlag(FileAttributes.ReparsePoint))throw new IOException("Unexpected package link");
            Directory.CreateDirectory(to);
            foreach(string path in Directory.EnumerateFiles(from))
            {
                if(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))continue;
                var file=Path.GetFileName(path);
                string relative=Path.GetRelativePath(source,path).Replace('\\','/');
                bool dll=file.EndsWith(".dll",StringComparison.OrdinalIgnoreCase)
                    && (allowed.Contains(file) || (file.EndsWith(".resources.dll",StringComparison.OrdinalIgnoreCase)
                    && allowed.Contains(file[..^14]+".dll")) || relative is "amd64/KernelTraceControl.dll" or "amd64/msdia140.dll");
                bool data=relative is "NETRA.exe" or "NETRA.runtimeconfig.json" or "NETRA.deps.json"
                    or "Resources/public_suffix_list.dat" or "trust/catalog.json" or "trust/manifest.json" or "trust/manifest.sig"
                    || relative.StartsWith("rules/",StringComparison.Ordinal) && relative.EndsWith(".json",StringComparison.Ordinal);
                if(!dll && !data)continue;
                File.Copy(path,Path.Combine(to,file));
            }
            foreach(string sub in Directory.EnumerateDirectories(from))
            {
                string name=Path.GetFileName(sub);
                if(nested || name is "amd64" or "Resources" or "rules" or "trust" or "runtimes" ||
                    System.Text.RegularExpressions.Regex.IsMatch(name,"^[a-z]{2}(-[A-Z]{2}|-Han[st])?$"))
                    Copy(sub,Path.Combine(to,name),true);
            }
        }
        Copy(source,folder,false);
        foreach(var file in new[]{"NETRA.exe","NETRA.dll","NETRA.deps.json","NETRA.runtimeconfig.json",
            "System.ServiceProcess.ServiceController.dll","rules/process_rules.json","trust/catalog.json","Resources/public_suffix_list.dat"})
            if(!File.Exists(Path.Combine(folder,file)))throw new FileNotFoundException("Missing installation file "+file);
        return Path.Combine(folder,"NETRA.exe");
    }

    static void Sc(params string[] args)
    {
        var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe")){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(var item in args)psi.ArgumentList.Add(item);
        using var process=Process.Start(psi)!;
        string output=process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if(process.ExitCode!=0)throw new IOException($"Windows service operation {args[0]} failed ({process.ExitCode}) "+output);
    }

    internal static Settings FullLocal(Settings current,bool useNpcap)
    {
        var s=current.Copy();
        s.Detectors=JsonSerializer.Deserialize<Detect.DetectorSettings>(JsonSerializer.Serialize(current.Detectors))!;
        s.Packets=JsonSerializer.Deserialize<Capture.PacketOptions>(JsonSerializer.Serialize(current.Packets))!;
        s.AnalystTools=s.LiveMap=true;
        var d=s.Detectors;
        d.Enabled=d.ProcessContext=d.ProcessRules=d.InternalTraffic=d.Baseline=d.PriorityChecks=d.HealthMonitoring=true;
        d.Storage.TrackFlows=d.Storage.DnsEvents=d.Storage.AutoRetention=d.Behaviour.Enabled=true;
        if(useNpcap)
        {
            var p=s.Packets;
            p.Enabled=p.NoticeAccepted=p.Tls=p.Dns=p.Icmp=p.Protocol=true;
            p.SnapLength=Math.Max(4096,p.SnapLength);p.Backend="Npcap";
        }
        else s.Packets.Enabled=false;
        return s;
    }

    internal static void Install(Settings s)
    {
        if(Registered)throw new InvalidOperationException("The collector is already installed.");
        if(SessionActive())throw new InvalidOperationException(Loc.Pick("Exit the previous NetWatch from the tray first.",
            "ابتدا از منوی کنار ساعت نسخهٔ قبلی NetWatch را ببندید.","أغلق النسخة السابقة من شريط النظام أولًا."));
        Secure(Root,false);Secure(Private,true);
        string exe=Deploy();
        PrepareHistory(Database.DefaultDbPath(),Db);
        Update(s);
        if(File.Exists(StartError))File.Delete(StartError);
        Sc("create",Name,"binPath=","\""+exe+"\" --collector-service","start=","auto",
           "DisplayName=","NETRA · Network data collector");
        try
        {
            Sc("description",Name,"Collects local network activity for NETRA even when the dashboard is closed. Manage in NETRA Settings or Windows Services.");
            Sc("failure",Name,"reset=","86400","actions=","restart/15000/restart/60000/restart/300000");
            Start();
            Write(Marker,exe);
        }
        catch(Exception ex)
        {
            try{Remove();}catch{}
            string reason=File.Exists(StartError)?File.ReadAllText(StartError):ex.GetBaseException().Message;
            throw new InvalidOperationException(reason,ex);
        }
    }
    internal static string RegisteredExecutable()
    {
        if(!Registered || !UsesServiceData)throw new InvalidOperationException("The collector is not installed.");
        using var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Name);
        string previous=File.ReadAllText(Marker);
        string Image(string path)=>"\""+path+"\" --collector-service";
        if(!File.Exists(previous) || !string.Equals(Path.GetDirectoryName(Path.GetDirectoryName(previous)),Root,StringComparison.OrdinalIgnoreCase)
            || !string.Equals(key?.GetValue("ImagePath") as string,Image(previous),StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Collector registration differs from the installation record.");
        return previous;
    }

    internal static string Upgrade(bool reopen=false)
    {
        string previous=RegisteredExecutable();
        string Image(string path)=>"\""+path+"\" --collector-service";
        using var service=new ServiceController(Name);
        bool running=service.Status==ServiceControllerStatus.Running;
        if(!running && service.Status!=ServiceControllerStatus.Stopped)throw new InvalidOperationException("Wait for the collector to finish starting or stopping.");
        string next=Deploy();
        if(reopen)DesktopUpgrade.RequestExit(previous);
        if(running)Stop();
        try
        {
            Sc("config",Name,"binPath=",Image(next),"DisplayName=","NETRA · Network data collector");
            Sc("description",Name,"Collects local network activity for NETRA even when the dashboard is closed. Manage in NETRA Settings or Windows Services.");
            if(running)Start();
            Write(Marker,next);
            return next;
        }
        catch
        {
            Stop();
            Sc("config",Name,"binPath=",Image(previous));
            if(running)Start();
            throw;
        }
    }

    internal static void Start()
    {
        using var service=new ServiceController(Name);
        if(service.Status==ServiceControllerStatus.Stopped)service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(60));
    }
    internal static void Stop()
    {
        using var service=new ServiceController(Name);
        if(service.Status is ServiceControllerStatus.Running or ServiceControllerStatus.Paused)service.Stop();
        service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(40));
    }
    internal static void Remove(){Stop();Sc("delete",Name);}
}
