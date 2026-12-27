using System.Windows;
using System.Windows.Controls;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Response;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class ContainWindow:ReviewSurface
{
    internal ContainWindow(Window owner,SettingsStore store,Database db,AlertRecord alert):
        base(owner,"Contain process",$"Alert #{alert.Id}    /    {alert.Severity}    /    Local evidence",800,750)
    {
        var p=alert.Process;
        var panel=Card(Body);
        panel.Children.Add(Row(Text(p.Name,19,"Ink",true),Text("PID  "+p.Pid,15,"Sky",true)));
        panel.Children.Add(Text(p.Path,13,"Secondary"));
        panel.Children.Add(Text(p.CreatedMs>0?"Started    "+DateTimeOffset.FromUnixTimeMilliseconds(p.CreatedMs).LocalDateTime.ToString("g"):
            "Missing creation time. A live identity is required.",13,p.CreatedMs>0?"Muted":"Amber"));
        var evidence=Card(Body,"01    Save evidence first");
        evidence.Children.Add(Text("Save process context, tree, network connections, module hashes and signature status, and the executable SHA-256 locally.",13,"Secondary"));
        var commands=Toggle("Include the sanitised command line",store.Current.Detectors.CaptureCommandLine);
        commands.IsEnabled=store.Current.Detectors.CaptureCommandLine;
        var archive=Toggle("Include an encrypted copy of the executable",false);
        evidence.Children.Add(commands);evidence.Children.Add(archive);
        evidence.Children.Add(Text("Sensitive files stay in the local evidence folder. The optional ZIP uses the known password infected. Handle the sample as unsafe.",12,"Amber"));
        var response=Card(Body,"02    Choose optional actions");
        var block=Toggle("Block this application in both directions",false);
        block.IsEnabled=store.Current.Detectors.TimedBlocks;
        var minutes=Input("15",64);minutes.IsEnabled=false;
        block.Click+=(_,_)=>minutes.IsEnabled=block.IsChecked==true;
        response.Children.Add(Row(block,minutes,Text("min")));
        var end=Toggle("Terminate the verified process after the snapshot",false);
        var children=Toggle("Also terminate verified descendants listed at review",false);
        children.IsEnabled=false;
        end.Click+=(_,_)=>{children.IsEnabled=end.IsChecked==true;if(!children.IsEnabled)children.IsChecked=false;};
        response.Children.Add(end);response.Children.Add(children);
        response.Children.Add(Text("Stopping a process is irreversible. Unsaved work may be lost. Critical system processes are protected.",13,"Amber"));
        var service=new Containment(db,new WindowsProcesses(),new(db,new WindowsRules()));
        bool busy=false;
        Closing+=(_,e)=>e.Cancel=busy;
        async void Review()
        {
            if(busy)return;
            try
            {
                if(!store.Current.Response.Containment)throw new InvalidOperationException("Containment is disabled in Response settings.");
                var options=new ContainOptions(archive.IsChecked==true,block.IsChecked==true,end.IsChecked==true,
                    children.IsChecked==true,commands.IsChecked==true,block.IsChecked==true?int.Parse(minutes.Text):15);
                if(options.Minutes is <1 or >120)throw new InvalidOperationException("Use 1–120 minutes.");
                busy=true;Body.IsEnabled=Footer.IsEnabled=false;
                Status.Text=Loc.T("Checking the live process and collecting module information…");
                var data=await Task.Run(()=>service.Preview(alert,options.Commands));
                var targets=Containment.Targets(data,options);
                var confirm=new FormWindow("Confirm containment",this,options.Stop?"Save evidence and terminate":"Apply reviewed actions"){Width=660};
                confirm.Label(data.Root.Path+"   ·   PID "+p.Pid,"Title");
                confirm.Label(Loc.Pick($"Save local evidence with {data.Modules.Length} modules and {data.Tcp.Length} current TCP entries.",
                    $"ذخیرهٔ محلی شواهد با {data.Modules.Length} ماژول و {data.Tcp.Length} ردیف TCP.",
                    $"حفظ الأدلة محليًا مع {data.Modules.Length} وحدة و{data.Tcp.Length} سجل TCP."));
                if(options.Archive)confirm.Label(Loc.T("Include an encrypted copy of the executable"));
                if(options.Block)confirm.Label(BlockReview.ScopeImpact("app")+"\n"+Loc.Pick($"Block all instances using this path for {options.Minutes} minutes.",$"مسدودسازی همهٔ اجراهای این مسیر برای {options.Minutes} دقیقه.",$"حظر كل العمليات في هذا المسار لمدة {options.Minutes} دقيقة."));
                foreach(string note in data.Notes)confirm.Label(note);
                if(options.Stop)
                {
                    confirm.Label(Loc.Pick($"Irreversible termination · {targets.Length} processes",$"توقف برگشت‌ناپذیر {targets.Length} پردازش",$"إنهاء {targets.Length} عملية بلا رجعة"),"Title");
                    foreach(var target in targets)confirm.Label(target.Path+"   ·   PID "+target.Pid);
                }
                bool warn=targets.Any(Containment.ServiceHost) || options.Block && Containment.ServiceHost(data.Root);
                if(warn)confirm.Label("WARNING   ·   svchost can host several Windows services. This can interrupt essential services.","Title");
                var check=Toggle("I confirm these actions on this computer.",false);
                confirm.Fields.Children.Add(check);
                confirm.Validate=()=>check.IsChecked==true?null:"Confirm the listed actions first.";
                if(confirm.ShowDialog()!=true){Status.Text=Loc.T("Cancelled. No changes applied.");return;}
                Status.Text=Loc.T("Saving evidence…");
                var result=await Task.Run(()=>service.Execute(alert,data,options,true,warn));
                MessageBox.Show(this,$"Saved evidence at\n{result.Path}\n\nProcesses stopped    {result.Stopped}"+
                    (result.Block!=null?"\nTemporary firewall block active.":""),"NETRA");
                busy=false;Close();
            }
            catch(Exception e){Status.Text=e.Message+" Check the alert and Firewall rules for completed steps.";}
            finally{busy=false;Body.IsEnabled=Footer.IsEnabled=true;}
        }
        Footer.Children.Add(Action("Review actions…",Review,true));Footer.Children.Add(Action("Cancel",Close));
    }
}
