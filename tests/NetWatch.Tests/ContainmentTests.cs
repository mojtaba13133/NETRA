using System.IO;
using System.Security.Cryptography;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Response;
using Xunit;

namespace NetWatch.Tests;

public sealed partial class EngineTests
{
    sealed class Preview(LiveEvidence evidence):IProcesses
    {
        public readonly List<int> Ended=[];
        public int? FailPid;
        public Action? BeforeStop;
        public LiveEvidence Inspect(ProcessContext subject,bool commands)=>evidence;
        public void Verify(ProcessContext subject)
        {
            if(subject.Pid==FailPid)throw new IOException("Synthetic identity mismatch");
        }
        public void End(ProcessContext subject)
        {
            Verify(subject);
            BeforeStop?.Invoke();
            Ended.Add(subject.Pid);
        }
    }

    (Containment manager,AlertRecord alert,LiveEvidence evidence,Preview processes,Rules rules) Subject()
    {
        string path=Path.Combine(folder,"fixture.exe");
        File.WriteAllText(path,"ordinary test data");
        ProcessContext main=new(path,876543,now-30000,Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))),
            CommandLine:"fixture --token=dummyvalue");
        options.LearningMode=false;
        var alert=engine.Submit(S("one",90) with{Process=main})!;
        ProcessContext child=new(Path.Combine(folder,"helper.exe"),876544,now-20000,ParentPid:main.Pid,ParentCreatedMs:main.CreatedMs);
        LiveEvidence live=new(main,[child],[],[new(main.Name,path,main.Sha256,new("Unsigned","fixture"))],
            [new("192.0.2.2",10001,"192.0.2.8",443,"TCP")],[]);
        var processes=new Preview(live);
        var fw=new Rules();
        return(new(db,processes,new(db,fw)),alert,live,processes,fw);
    }
    [Fact] public void ContainmentSnapshotOnlyIncludesMatchingInstanceAndNoBinary()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        db.StoreEvents([new(now-1000,evidence.Root,"192.0.2.7",443),
            new(now-1001,evidence.Root with{CreatedMs=now-60000},"192.0.2.99",443)],[]);
        var result=manager.Execute(alert,evidence,new(Commands:true),true,false);
        Assert.Equal(alert.Process.Sha256,result.Hash);
        Assert.Equal(4,Directory.GetFiles(result.Path).Length);
        Assert.Contains("redacted",File.ReadAllText(Path.Combine(result.Path,"process.json")));
        Assert.DoesNotContain("dummyvalue",File.ReadAllText(Path.Combine(result.Path,"process.json")));
        var net=File.ReadAllText(Path.Combine(result.Path,"connections.json"));
        Assert.Contains("192.0.2.7",net);Assert.Contains("192.0.2.8",net);Assert.DoesNotContain("192.0.2.99",net);
        Assert.Empty(processes.Ended);Assert.Empty(fw.Names);
        Assert.Equal(result.Path,Containment.Latest(db,alert.Id));
        Assert.Equal(result.Path,engine.Find(alert.Id)!.SnapshotPath);
        Assert.DoesNotContain(folder,engine.Find(alert.Id)!.Json().Replace(@"\\",@"\").Split("\"snapshot\"")[1].Split("\"tier\"")[0]);
        Assert.DoesNotContain("dummyvalue",File.ReadAllText(Path.Combine(result.Path,"tree.json")));
        var again=manager.Execute(alert,evidence,new(),true,false);
        Assert.NotEqual(result.Path,again.Path);Assert.True(Directory.Exists(result.Path));
        Assert.DoesNotContain("redacted",File.ReadAllText(Path.Combine(again.Path,"process.json")));
    }
    [Fact] public void ContainmentEncryptedArchiveThenBlockThenChildrenFirst()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        processes.BeforeStop=()=>{
            Assert.Equal(2,fw.Names.Count);
            Assert.NotNull(Containment.Latest(db,alert.Id));
        };
        var result=manager.Execute(alert,evidence,new(Archive:true,Block:true,Stop:true,Children:true),true,false);
        Assert.Equal([876544,876543],processes.Ended);
        using var zip=new ICSharpCode.SharpZipLib.Zip.ZipFile(Path.Combine(result.Path,"sample.zip"));
        Assert.True(zip[0].IsCrypted);
        Assert.Equal(256,zip[0].AESKeySize);
        zip.Password="infected";
        using var input=zip.GetInputStream(0);
        Assert.Equal(result.Hash,Convert.ToHexString(SHA256.HashData(input)));
        using var c=db.Open();
        Assert.Equal(2,c.Number("SELECT COUNT(*) FROM config_audit WHERE action='process stopped'"));
        Assert.Equal(alert.Id,c.Number("SELECT alert_id FROM timed_blocks"));
    }
    [Theory]
    [InlineData("System")]
    [InlineData("LSASS.exe")]
    [InlineData("winlogon.exe")]
    [InlineData("smss.exe")]
    [InlineData("services.exe")]
    [InlineData("csrss.exe")]
    [InlineData("wininit.exe")]
    public void ContainmentProtectedParentsAndChildren(string image)
    {
        var (_,_,evidence,_,_)=Subject();
        var protectedProcess=evidence.Descendants.Single() with{Path=Path.Combine(folder,image)};
        Assert.Throws<InvalidOperationException>(()=>Containment.CheckTarget(protectedProcess));
        Assert.Throws<InvalidOperationException>(()=>Containment.Targets(evidence with{Descendants=[protectedProcess]},new(Stop:true,Children:true)));
    }
    [Fact] public void ContainmentRejectsServiceHostWithoutExtraWarningAndUnverifiedTree()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        var opt=new ContainOptions(Block:true,Stop:true,Children:true);
        var child=evidence.Descendants[0];
        Assert.Throws<InvalidOperationException>(()=>manager.Execute(alert,evidence with{Descendants=[
            child with{Path=Path.Combine(folder,"svchost.exe")}]},opt,true,false));
        Assert.Throws<InvalidDataException>(()=>manager.Execute(alert,evidence with{Descendants=[
            child with{ParentCreatedMs=now-90000}]},opt,true,true));
        Assert.Empty(processes.Ended);Assert.Empty(fw.Names);
    }

    [Fact] public void ContainmentNoActionOnPidReuseMissingConfirmationOrHashChange()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        var opt=new ContainOptions(Block:true,Stop:true,Children:true);
        Assert.Throws<InvalidOperationException>(()=>manager.Execute(alert,evidence,opt,false,false));
        Assert.Throws<InvalidOperationException>(()=>manager.Execute(alert,evidence with{Root=evidence.Root with{CreatedMs=now}},opt,true,false));
        processes.FailPid=evidence.Descendants[0].Pid;
        Assert.Throws<IOException>(()=>manager.Execute(alert,evidence,opt,true,false));
        processes.FailPid=null;
        File.AppendAllText(alert.Process.Path,"changed");
        Assert.Throws<IOException>(()=>manager.Execute(alert,evidence,opt,true,false));
        Assert.Empty(processes.Ended);Assert.Empty(fw.Names);Assert.Null(Containment.Latest(db,alert.Id));
    }
    [Fact] public void ContainmentSnapshotFailurePreventingChanges()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        File.WriteAllText(db.EvidenceDirectory,"cannot create folder");
        Assert.ThrowsAny<IOException>(()=>manager.Execute(alert,evidence,new(Block:true,Stop:true),true,false));
        Assert.Empty(processes.Ended);Assert.Empty(fw.Names);
    }
    [Fact] public void ContainmentBlockFailurePreventsStopAndRetainsEvidence()
    {
        var (manager,alert,evidence,processes,fw)=Subject();
        fw.Fail=true;
        Assert.Throws<IOException>(()=>manager.Execute(alert,evidence,new(Block:true,Stop:true),true,false));
        Assert.Empty(processes.Ended);Assert.Empty(fw.Names);Assert.NotNull(Containment.Latest(db,alert.Id));
    }
}
