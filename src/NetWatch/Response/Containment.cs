using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using ICSharpCode.SharpZipLib.Zip;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Enrich;

namespace NetWatch.Response;

internal record ContainOptions(bool Archive=false,bool Block=false,bool Stop=false,bool Children=false,
    bool Commands=false,int Minutes=15);
internal record SnapshotResult(string Path,string Hash,string? Block,int Stopped);

internal sealed class Containment(Database db,IProcesses processes,TimedBlocks blocks)
{
    static readonly HashSet<string> Protected=new(StringComparer.OrdinalIgnoreCase)
    {
        "system","csrss","wininit","services","lsass","smss","winlogon","registry","secure system",
        "memory compression","netwatch","msmpeng","nissrv","securityhealthservice","sense"
    };
    internal static bool LocalFile(string path)=>Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\") &&
        path.Length>3 && path[1]==':' && !path[2..].Contains(':') && new DriveInfo(path[..3]).DriveType==DriveType.Fixed;
    internal static void CheckTarget(ProcessContext p)
    {
        if(p.Pid<=4 || p.Pid==Environment.ProcessId || p.CreatedMs<=0 ||
           Protected.Contains(Path.GetFileNameWithoutExtension(p.Name)) || !LocalFile(p.Path))
            throw new InvalidOperationException("Protected process or unverified local identity. Termination refused.");
    }
    internal static bool Same(ProcessContext a,ProcessContext b)=>a.Pid==b.Pid && a.CreatedMs==b.CreatedMs &&
        a.CreatedMs>0 && a.Path.Equals(b.Path,StringComparison.OrdinalIgnoreCase);

    internal LiveEvidence Preview(AlertRecord alert,bool commands)
    {
        if(alert.Id<=0 || alert.Process.Pid<=4 || alert.Process.CreatedMs<=0 || !LocalFile(alert.Process.Path))
            throw new InvalidOperationException("A verified, live local executable with a creation time is required.");
        return processes.Inspect(alert.Process,commands);
    }

    internal static ProcessContext[] Targets(LiveEvidence data,ContainOptions options)
    {
        if(!options.Stop)return [];
        List<ProcessContext> tree=[data.Root];
        CheckTarget(data.Root);
        if(options.Children)
        {
            foreach(var p in data.Descendants)
            {
                CheckTarget(p);
                if(tree.Any(a=>a.Pid==p.Pid) || !tree.Any(a=>a.Pid==p.ParentPid &&
                    a.CreatedMs==p.ParentCreatedMs && a.CreatedMs<p.CreatedMs))
                    throw new InvalidDataException("A child identity could not be verified.");
                tree.Add(p);
            }
        }
        tree.Reverse();
        return tree.ToArray();
    }
    internal static bool ServiceHost(ProcessContext p)=>p.Name.Equals("svchost.exe",StringComparison.OrdinalIgnoreCase);
    internal SnapshotResult Execute(AlertRecord alert,LiveEvidence data,ContainOptions options,bool confirmed,bool serviceConfirmed)
    {
        if(!confirmed || !Same(alert.Process,data.Root) || alert.Id<=0 || !LocalFile(data.Root.Path) ||
           options.Minutes is <1 or >120 || options.Children && !options.Stop)
            throw new InvalidOperationException("Review the current process and requested actions.");
        var targets=Targets(data,options);
        if(!serviceConfirmed && (targets.Any(ServiceHost) || options.Block && ServiceHost(data.Root)))
            throw new InvalidOperationException("A shared Windows service host requires additional confirmation.");
        var request=new{alert.Id,data.Root.Pid,data.Root.CreatedMs,options,targets=targets.Select(p=>p.Pid).ToArray()};
        db.Audit("containment confirmed",null,request);
        string? rule=null;
        int stopped=0;
        try
        {
            foreach(var p in targets)processes.Verify(p);
            using var file=File.Open(data.Root.Path,FileMode.Open,FileAccess.Read,FileShare.Read);
            string hash=Convert.ToHexString(SHA256.HashData(file));
            if(!string.IsNullOrEmpty(alert.Process.Sha256) && !hash.Equals(alert.Process.Sha256,StringComparison.OrdinalIgnoreCase))
                throw new IOException("The executable has changed since this alert.");
            string path=Write(alert,data,options,file,hash);
            if(options.Block)
            {
                rule=blocks.Create("app",data.Root.Path,[],options.Minutes*60000L,false,"Containment",alert.Id,Database.Now,TimedBlocks.Boot);
            }
            foreach(var target in targets)
            {
                db.Audit("process stop requested",null,new{alert.Id,target.Pid,target.CreatedMs,target.Path});
                processes.End(target);
                stopped++;
                db.Audit("process stopped",null,new{alert.Id,target.Pid,target.CreatedMs});
            }
            db.Audit("containment complete",request,new{rule,path,stopped});
            return new(path,hash,rule,stopped);
        }
        catch(Exception ex)
        {
            db.Audit("containment incomplete",request,new{rule,stopped,error=ex.GetType().Name});
            throw;
        }
    }

    static void Archive(Stream file,string path)
    {
        file.Position=0;
        using var output=new ZipOutputStream(new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None));
        output.Password="infected";
        output.PutNextEntry(new ZipEntry("sample.bin"){AESKeySize=256,Size=file.Length});
        file.CopyTo(output);
        output.CloseEntry();
        output.Finish();
    }
    static string Folder(string path)
    {
        var info=Directory.CreateDirectory(path);
        if(info.Attributes.HasFlag(FileAttributes.ReparsePoint))throw new IOException("Evidence folders cannot be links.");
        return info.FullName;
    }
    string Write(AlertRecord alert,LiveEvidence live,ContainOptions options,Stream source,string hash)
    {
        string parent=Folder(Path.Combine(Folder(db.EvidenceDirectory),"alert-"+alert.Id));
        string id=Guid.NewGuid().ToString("N");
        string path=Folder(Path.Combine(parent,id+".partial"));
        void Json(string name,object value)
        {
            using var file=new FileStream(Path.Combine(path,name+".json"),FileMode.CreateNew,FileAccess.Write,FileShare.None);
            JsonSerializer.Serialize(file,value,new JsonSerializerOptions{WriteIndented=true});
        }
        var root=live.Root;
        var cmd=options.Commands?ProcessContextEnricher.Sanitize(root.CommandLine??alert.Process.CommandLine):null;
        long at=Database.Now;
        Json("process",new{alert.Id,alert.Title,at,sha256=hash,live.Notes,
            process=alert.Process with{CommandLine=cmd,Sha256=hash},current=root with{CommandLine=cmd}});
        Json("tree",new{live.Parents,root.Pid,live.Descendants});
        Json("modules",live.Modules);
        using var c=db.Open();
        List<object> flows=[];
        using(var sql=c.Query("""
            SELECT ts_start_ms,ts_last_ms,proto,local_ip,local_port,remote_ip,remote_port,domain,closed
            FROM flow_events f JOIN process_instances p ON f.process_instance_id=p.id
            WHERE p.pid=$p0 AND p.create_time_ms=$p1 ORDER BY closed,ts_last_ms DESC LIMIT 10000
            """,root.Pid,root.CreatedMs))
        using(var rows=sql.ExecuteReader())while(rows.Read())
            flows.Add(new{first=rows[0],last=rows[1],protocol=rows[2],local=rows[3] as string,
                localPort=rows[4] as long?,remote=rows[5],port=rows[6],domain=rows[7] as string,closed=rows.GetBoolean(8)});
        Json("connections",new{currentTcp=live.Tcp,flows});
        if(options.Archive)Archive(source,Path.Combine(path,"sample.zip"));
        string final=Path.Combine(parent,id);
        Directory.Move(path,final);
        using var tx=c.BeginTransaction();
        c.Exec("INSERT OR REPLACE INTO response_snapshots VALUES($p0,$p1,$p2,$p3,$p4)",alert.Id,at,final,hash,options.Archive);
        Database.Audit(c,"snapshot saved",null,new{alert.Id,final,hash,options.Archive});
        tx.Commit();
        return final;
    }

    internal static string? Latest(Database db,long alert)
    {
        using var c=db.Open();
        using var q=c.Query("SELECT path FROM response_snapshots WHERE alert_id=$p0",alert);
        if(q.ExecuteScalar() is not string path || !Guid.TryParseExact(Path.GetFileName(path),"N",out _))return null;
        var parent=Path.Combine(db.EvidenceDirectory,"alert-"+alert);
        if(Path.GetDirectoryName(path)!=parent || !Directory.Exists(path))return null;
        foreach(var folder in new[]{db.EvidenceDirectory,parent,path})
            if(File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint))return null;
        return path;
    }
}
