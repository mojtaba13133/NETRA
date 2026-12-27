using System.Windows;
using System.Windows.Controls;
using NetWatch.Data;
using NetWatch.Response;
using MessageBox=System.Windows.MessageBox;
using TextBox=System.Windows.Controls.TextBox;

namespace NetWatch.Controls;

internal sealed class ResponseWindow:ReviewSurface
{
    readonly SettingsStore store;
    readonly Database db;
    readonly Isolation? policy;
    readonly Func<ResponseOptions> read;
    readonly TextBlock state;
    readonly StackPanel active,actions;
    bool running;
    internal ResponseWindow(Window owner,SettingsStore store,Database db,Isolation? preview=null):
        base(owner,"Response","Contain suspicious activity on this PC   /   Actions require review and are logged locally.",930,862)
    {
        this.db=db;this.store=store;policy=preview??db.Response?.Policy;
        var o=store.Current.Response;
        var top=Card(Body);
        state=Text("",18,"Accent",true);
        top.Children.Add(state);
        active=new();actions=new();
        top.Children.Add(active);top.Children.Add(actions);
        active.Children.Add(Row(Text("Previous profile defaults are saved locally.",13,"Secondary"),
            Action("Extend 15 min",()=>Change(true)),Action("Exit isolation",()=>Change(false),true)));
        actions.Children.Add(Row(Text("Lock Down changes outbound defaults. Quarantine changes both directions.",13,"Secondary"),
            Action("Lock Down…",()=>Start(false),true),Action("Quarantine…",()=>Start(true))));
        top.Children.Add(Text("Remote sessions may disconnect. Existing explicit allow rules can still pass traffic. Keep local console access.",13,"Amber"));
        var timing=Card(Body,"Safeguards");
        var contain=Toggle("Process containment",o.Containment);
        var lockdown=Toggle("Lock Down",o.LockDown);
        var quarantine=Toggle("Host quarantine",o.Quarantine);
        var domains=Toggle("Domain refresh",o.DomainRefresh);
        timing.Children.Add(new WrapPanel{Children={contain,lockdown,quarantine,domains}});
        var duration=Input(o.Minutes.ToString(),68);
        var dnsTime=Input(o.RefreshMinutes.ToString(),68);
        timing.Children.Add(Row(Text("Revert automatically after",14,"Secondary"),duration,Text("min       Refresh blocked domains every"),dnsTime,Text("min")));
        timing.Children.Add(Text("Domain refresh uses system DNS and unexpired answers. Turning it off keeps current addresses. Timers apply to new sessions.",12,"Muted"));
        TextBox Lines(StackPanel parent,string value)
        {
            var box=Input(value);
            box.AcceptsReturn=true;box.Height=61;box.VerticalContentAlignment=VerticalAlignment.Top;
            box.VerticalScrollBarVisibility=ScrollBarVisibility.Auto;parent.Children.Add(box);return box;
        }
        var admin=Card(Body,"Management access    /    Both modes");
        admin.Children.Add(Text("One IP or subnet, port and protocol per line. Example   192.0.2.0/24 3389 TCP",13,"Secondary"));
        var management=Lines(admin,o.Management);
        admin.Children.Add(Text("Management rules allow the local port inbound and the remote port outbound. Quarantine adds only these exceptions.",12,"Muted"));
        var allow=Card(Body,"Additional Lock Down exceptions");
        var system=Toggle("System DNS resolvers",o.SystemDns);
        var exports=Toggle("Configured NETRA export endpoints",o.AllowExport);
        allow.Children.Add(new WrapPanel{Children={system,exports}});
        var left=new StackPanel();var right=new StackPanel();
        left.Children.Add(Text("Extra DNS servers  ·  one IP per line",13,"Sky"));
        right.Children.Add(Text("Update servers  ·  IP, port and protocol",13,"Sky"));
        var resolvers=Lines(left,o.Resolvers);var updates=Lines(right,o.Updates);
        allow.Children.Add(new System.Windows.Controls.Primitives.UniformGrid{Columns=2,Children={left,right}});
        read=()=>new(){
            Minutes=int.Parse(duration.Text),RefreshMinutes=int.Parse(dnsTime.Text),
            Containment=contain.IsChecked==true,LockDown=lockdown.IsChecked==true,Quarantine=quarantine.IsChecked==true,
            DomainRefresh=domains.IsChecked==true,SystemDns=system.IsChecked==true,AllowExport=exports.IsChecked==true,
            Management=management.Text.Trim(),Resolvers=resolvers.Text.Trim(),Updates=updates.Text.Trim()
        };
        Footer.Children.Add(Action("Save settings",Save,true));
        Footer.Children.Add(Action("Close",Close));
        var timer=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
        timer.Tick+=(_,_)=>Refresh();
        Closed+=(_,_)=>timer.Stop();
        Closing+=(_,e)=>e.Cancel=running;
        timer.Start();Refresh();
    }
    void Refresh()
    {
        var item=policy?.Current;
        active.Visibility=item==null?Visibility.Collapsed:Visibility.Visible;
        actions.Visibility=item!=null?Visibility.Collapsed:Visibility.Visible;
        actions.IsEnabled=policy!=null;
        state.Foreground=Paint(item==null?"Accent":"Amber");
        state.Text=policy==null?Loc.T("Isolation unavailable   ·   Check the running instance or health log"):
            item==null?Loc.T("No isolation session"):Loc.T(item.Title)+"    /    "+item.State+"    /    "+
            TimeSpan.FromMilliseconds(policy.Remaining(Database.Now)).ToString(@"hh\:mm\:ss")+" remaining";
    }
    void Save()
    {
        try
        {
            var o=read();o.Validate();
            var s=store.Current.Copy();s.Response=o;store.Save(s);
            Status.Text=Loc.T("Preferences saved. Active exceptions remain unchanged.");
        }
        catch(Exception e){Status.Text=e.Message;}
    }
    void Busy(bool value)
    {
        running=value;Body.IsEnabled=Footer.IsEnabled=!value;Refresh();
    }
    async void Start(bool quarantine)
    {
        if(running || policy==null)return;
        try
        {
            var o=read();
            if(quarantine?!o.Quarantine:!o.LockDown)throw new InvalidOperationException("Enable this response mode first.");
            string name=quarantine?"Host quarantine":"Lock Down";
            Busy(true);Status.Text=Loc.T("Preparing exceptions…");
            var rules=await Task.Run(()=>Exceptions.Build(o,quarantine,store.Current.Detectors.Export,
                Exceptions.SystemResolvers,Exceptions.Resolve,default));
            var confirm=new FormWindow(Loc.Pick("Confirm ","تأیید ","تأكيد ")+Loc.T(name),this,Loc.Pick($"Apply for {o.Minutes} minutes",$"اجرا برای {o.Minutes} دقیقه",$"تطبيق لمدة {o.Minutes} دقيقة")){Width=660};
            confirm.Label("This may disconnect remote sessions. Make sure you can restore access locally.","Title");
            confirm.Label(Loc.Pick((quarantine?"Block inbound and outbound by default.":"Block outbound by default.")+" All three Windows Firewall profiles will change. Existing explicit firewall rules remain in effect. Defaults will be restored on exit, timeout or restart after a crash.",
                (quarantine?"هر دو جهت":"ارتباط خروجی")+" به‌طور پیش‌فرض مسدود می‌شود. هر سه پروفایل فایروال تغییر می‌کنند. قواعد صریح فعال می‌مانند. بازگشت در زمان خروج، پایان مهلت یا اجرای دوباره پس از خرابی انجام می‌شود.",
                (quarantine?"يُحظر الاتجاهان":"يُحظر الصادر")+" افتراضيًا. تتغيّر ملفات الجدار الناري الثلاثة وتبقى القواعد الصريحة سارية. تُستعاد الإعدادات عند الخروج أو انتهاء المهلة أو إعادة التشغيل بعد التعطل."));
            confirm.Label(rules.Length==0?"No additional allow rules.":"Additional allow rules   ·   "+rules.Length,"Title");
            foreach(var r in rules)confirm.Label(r.Summary);
            var understood=Toggle("I have local access and understand the risk of losing connectivity.",false);
            confirm.Fields.Children.Add(understood);
            confirm.Validate=()=>understood.IsChecked==true?null:"Review the risk before applying.";
            if(confirm.ShowDialog()!=true){Status.Text=Loc.T("Cancelled. No changes applied.");return;}
            await Task.Run(()=>policy.Start(quarantine,rules,o.Minutes,Database.Now,true));
            Status.Text=Loc.T(name)+Loc.Pick(" active. The timer continues when this window is closed."," فعال است. پس از بستن پنجره شمارش ادامه دارد."," نشط. يستمر المؤقت بعد إغلاق النافذة.");
        }
        catch(Exception e){Status.Text=e.Message;}
        finally{Busy(false);}
    }
    async void Change(bool extend)
    {
        if(policy==null || running || policy.Current==null)return;
        if(MessageBox.Show(this,Loc.T(extend?"Extend isolation by 15 minutes?":"Restore previous defaults and remove NETRA exceptions now?"),
            Loc.T("Confirm response"),MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try
        {
            Busy(true);
            await Task.Run(()=>{if(extend)policy.Extend(15,Database.Now,true);else policy.Exit("manual exit");});
            Status.Text=extend?"Timer extended.":"Previous firewall settings restored.";
        }
        catch(Exception e){Status.Text=e.Message;}
        finally{Busy(false);}
    }
}
