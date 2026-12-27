using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using NetWatch.Capture;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;

namespace NetWatch.Response;

internal record ModuleInfo(string Name,string Path,string? Sha256,FileTrust Signature);
internal record LiveEvidence(ProcessContext Root,ProcessContext[] Descendants,ProcessContext[] Parents,
    ModuleInfo[] Modules,SocketKey[] Tcp,string[] Notes);

internal interface IProcesses
{
    LiveEvidence Inspect(ProcessContext subject,bool commands);
    void Verify(ProcessContext subject);
    void End(ProcessContext subject);
}

internal sealed class WindowsProcesses:IProcesses
{
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool IsProcessCritical(SafeProcessHandle handle,out bool critical);

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct ProcessEntry
    {
        public uint Size,Usage;
        public int Pid;
        public nuint Heap;
        public uint Module,Threads;
        public int Parent,Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string? Exe;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    static extern bool Process32FirstW(SafeFileHandle snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    static extern bool Process32NextW(SafeFileHandle snapshot,ref ProcessEntry entry);
    static Dictionary<int,List<int>> Children()
    {
        using var snapshot=CreateToolhelp32Snapshot(2,0);
        ProcessEntry item=new(){Size=(uint)Marshal.SizeOf<ProcessEntry>()};
        if(snapshot.IsInvalid || !Process32FirstW(snapshot,ref item))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        Dictionary<int,List<int>> children=[];
        do
        {
            if(!children.TryGetValue(item.Parent,out var list))children[item.Parent]=list=[];
            list.Add(item.Pid);
        }while(Process32NextW(snapshot,ref item));
        int code=Marshal.GetLastWin32Error();
        if(code!=18)throw new System.ComponentModel.Win32Exception(code);
        return children;
    }

    static Process Open(ProcessContext subject,bool forStop)
    {
        if(forStop)Containment.CheckTarget(subject);
        var p=Process.GetProcessById(subject.Pid);
        try
        {
            // Pin this instance before reading time/path. Never terminate by name
            // or use recursive Kill, which cannot validate each generation.
            var handle=p.SafeHandle;
            var at=new DateTimeOffset(p.StartTime).ToUnixTimeMilliseconds();
            if(p.HasExited || subject.CreatedMs<=0 || at!=subject.CreatedMs ||
               !string.Equals(p.MainModule?.FileName,subject.Path,StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The selected process exited or its identity changed.");
            if(forStop && (!IsProcessCritical(handle,out bool critical) || critical))
                throw new InvalidOperationException("Cannot stop a critical or unverified process.");
            return p;
        }
        catch{p.Dispose();throw;}
    }

    public void Verify(ProcessContext subject){using var p=Open(subject,true);}
    public void End(ProcessContext subject)
    {
        using var p=Open(subject,true);
        p.Kill();
        if(!p.WaitForExit(5000))throw new IOException("Windows has not confirmed process exit.");
    }
    static ModuleInfo Module(string name,string path)
    {
        if(Containment.LocalFile(path))
        {
            try
            {
                using var input=File.OpenRead(path);
                return new(name,path,Convert.ToHexString(SHA256.HashData(input)),SignatureVerifier.Check(path));
            }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception){}
        }
        return new(name,path,null,new("Unknown","unavailable"));
    }
    public LiveEvidence Inspect(ProcessContext subject,bool commands)
    {
        using var p=Open(subject,false);
        List<string> notes=[];
        var options=new DetectorSettings{CaptureCommandLine=commands};
        var reader=new ProcessContextEnricher(()=>options);
        var root=reader.Snapshot(new("",p.Id),Database.Now);
        if(!Containment.Same(root,subject))throw new IOException("No matching live process.");
        options.CaptureCommandLine=false;
        List<ProcessContext> parents=[],descendants=[];
        for(var child=root;child.ParentPid>4 && parents.Count<32;)
        {
            var parent=reader.Snapshot(new("",child.ParentPid),Database.Now);
            if(parent.CreatedMs<=0 || parent.CreatedMs>=child.CreatedMs)break;
            parents.Add(parent);child=parent;
        }
        try
        {
            var children=Children();
            Queue<ProcessContext> pending=new([root]);
            while(pending.TryDequeue(out var parent))
            {
                if(!children.TryGetValue(parent.Pid,out var ids))continue;
                foreach(int id in ids)
                {
                    var child=reader.Snapshot(new("",id),Database.Now);
                    if(child.ParentPid!=parent.Pid || child.CreatedMs<=parent.CreatedMs || child.Path.Length==0)
                    {notes.Add($"Skipped unverified child PID {id}.");continue;}
                    var linked=ProcessContextEnricher.Link(child,parent);
                    descendants.Add(linked);
                    pending.Enqueue(linked);
                }
            }
        }
        catch(Exception e){notes.Add("Process tree incomplete · "+e.GetType().Name);}
        var tcp=SocketOwners.CurrentTcp(p.Id);
        List<ModuleInfo> modules=[];
        try
        {
            foreach(ProcessModule m in p.Modules)
                using(m)modules.Add(Module(m.ModuleName,m.FileName));
        }
        catch(Exception e){notes.Add("Module list incomplete · "+e.GetType().Name);}
        return new(root,descendants.ToArray(),parents.ToArray(),modules.ToArray(),tcp,notes.ToArray());
    }
}
