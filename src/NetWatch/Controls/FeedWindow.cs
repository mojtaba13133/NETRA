using System.Windows;
using System.Windows.Controls;
using NetWatch.Data;
using NetWatch.Enrich;
using System.IO;
using Button=System.Windows.Controls.Button;
using TextBox=System.Windows.Controls.TextBox;
using CheckBox=System.Windows.Controls.CheckBox;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class FeedWindow:ReviewSurface
{
    internal bool Ready {get;private set;}
    private readonly SettingsStore store;
    private readonly Database db;
    private readonly CheckBox age;
    private readonly TextBox interval,manual;
    private readonly PasswordBox secret=new(){Width=245,MaxLength=256,VerticalContentAlignment=VerticalAlignment.Center,Margin=new(0,0,9,0)};
    private readonly Dictionary<string,(CheckBox Toggle,TextBlock Summary,Button Update)> controls=[];
    private readonly Dictionary<string,TextBox> endpoints=[];
    private readonly CancellationTokenSource stop=new();

    internal FeedWindow(Window owner,SettingsStore store,Database db):base(owner,"Threat feeds",
        "Match locally on this PC. Downloads retrieve whole lists and never send observed IPs or domains.",940,890)
    {
        this.store=store;this.db=db;
        Closed+=(_,_)=>stop.Cancel();
        var s=store.Current;
        var o=s.Feeds;
        var account=Card(Body);
        secret.Password=s.FeedKey;
        account.Children.Add(Row(Text("abuse.ch   /   Auth-Key",16,"Ink",true),secret,
            Action("Get key ↗",()=>Browse("https://auth.abuse.ch/")),Action("Terms ↗",()=>Browse("https://abuse.ch/terms-of-use/"))));
        account.Children.Add(Text("Personal, non-commercial use under fair-use limits. The key is protected by Windows DPAPI. Clear the field and save to remove it.",12,"Secondary"));
        interval=Input(o.Hours.ToString(),55);
        var sources=Card(Body);
        sources.Children.Add(Row(Text("Indicator sources",17,"Ink",true),Text("Refresh every",13,"Secondary"),interval,Text("hours",13,"Secondary")));
        foreach(string name in IocFeedService.Remote.Select(x=>x.Name).Append("Local"))
        {
            var toggle=Toggle(name,o.Active(name,s.FeedKey));toggle.Width=164;
            var summary=Text("",12,"Secondary");
            var update=name=="Local"?Action("Import file",Import):Action("Update now",()=>Update(name));
            update.Width=110;
            controls[name]=(toggle,summary,update);
            var row=Row(summary,update,Action("Clear",()=>Clear(name)));
            DockPanel.SetDock(toggle,Dock.Left);row.Children.Insert(0,toggle);
            sources.Children.Add(new Border{BorderBrush=Paint("Rule"),BorderThickness=new(0,1,0,0),Padding=new(0,6,0,6),Child=row});
            toggle.Checked+=(_,_)=>Buttons();
            toggle.Unchecked+=(_,_)=>Buttons();
        }
        manual=Input("");
        manual.ToolTip="IP, CIDR, IP:port, domain, URL or a CSV row";
        sources.Children.Add(Row(manual,Action("Add indicator",()=>Add(manual.Text))));
        sources.Children.Add(Text("Local   /   Paste an IP, IP:port, CIDR, domain or URL. CSV columns are type, value, port, tag, listed date and expiry. Import and clear take effect immediately.",12,"Muted"));
        secret.PasswordChanged+=(_,_)=>Buttons();
        var privacy=Card(Body);
        age=Toggle("Check domain age with RDAP",o.DomainAge);
        privacy.Children.Add(Row(age,Text(s.EnableOnlineLookups?"Online lookups enabled":"Requires online lookups in General",12,s.EnableOnlineLookups?"Accent":"Amber",true)));
        privacy.Children.Add(Text("Domain names are sent to RDAP servers. NETRA checks rare or flagged destinations, skips popular domains when Tranco is enabled and caches results for 30 days.",13,"Secondary"));
        var advanced=Card(Body);
        var fields=new StackPanel();
        var show=Toggle("Edit download endpoints",false);
        show.Checked+=(_,_)=>fields.Visibility=Visibility.Visible;
        show.Unchecked+=(_,_)=>fields.Visibility=Visibility.Collapsed;
        fields.Visibility=Visibility.Collapsed;
        advanced.Children.Add(show);advanced.Children.Add(fields);
        fields.Children.Add(Text("HTTPS only. Keep the {key} placeholder on official export URLs. Never type a key here.",12,"Amber"));
        foreach(var f in IocFeedService.Remote)
        {
            var url=Input(o.Endpoint(f.Name));endpoints[f.Name]=url;
            fields.Children.Add(Text(f.Name));fields.Children.Add(url);
        }
        fields.Children.Add(Action("Restore default URLs",()=>{
            foreach(var pair in endpoints)pair.Value.Text=new FeedOptions().Endpoint(pair.Key);
        }));
        Footer.Children.Add(Action("Save feeds",()=>{if(Apply())Status.Text=Loc.T("Saved. Enabled sources are checked within a minute.");},true));
        Footer.Children.Add(Action("Refresh status",Refresh));
        Footer.Children.Add(Action("Close",Close));
        Footer.Children.Add(Text("Update now saves these settings first.",12,"Muted"));
        Buttons();
        Loaded+=(_,_)=>Refresh();
    }
    private void Buttons()
    {
        foreach(var f in IocFeedService.Remote)
        {
            var (toggle,_,button)=controls[f.Name];
            toggle.IsEnabled=!f.Keyed || FeedOptions.ValidKey(secret.Password);
            if(!toggle.IsEnabled)toggle.IsChecked=false;
            button.IsEnabled=toggle.IsChecked==true;
        }
    }
    private async void Refresh()
    {
        Buttons();
        FeedStatus[] results;
        var names=controls.Keys.ToArray();
        try { results=await Task.Run(()=>names.Select(name=>db.Feeds.Status(name,Database.Now)).ToArray()); }
        catch(Exception){Status.Text=Loc.T("Could not read the indicator cache.");return;}
        Ready=true;
        foreach(var s in results)
        {
            var control=controls[s.Source];
            static string Time(long ms)=>DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime.ToString("MMM d, HH:mm");
            var text=control.Summary;
            text.Text=$"{s.Count:N0} entries   ·   "+(s.Updated==0?"No update yet":Time(s.Updated))+
                (!control.Toggle.IsEnabled?"   ·   Key required":"")+
                (s.Error==null?"":"\n"+s.Error+"   ·   Retry "+Time(s.Next));
            text.Foreground=Paint(s.Error!=null?"Amber":s.Count>0?"Accent":"Secondary");
        }
    }
    private bool Apply()
    {
        var next=store.Current.Copy();
        string key=secret.Password.Trim();
        if(key!="" && !FeedOptions.ValidKey(key)){Status.Text=Loc.T("Check the Auth-Key format.");return false;}
        if(!int.TryParse(interval.Text,out int hours) || hours is <1 or >24){Status.Text=Loc.T("Choose 1 to 24 hours.");return false;}
        foreach(var f in IocFeedService.Remote)
        {
            string template=endpoints[f.Name].Text.Trim();
            if(!f.Valid(template) || new[]{key,next.FeedKey}.Any(k=>k.Length>0 && template.Contains(k)))
            {Status.Text="Check the HTTPS endpoint for "+f.Name+". Use the {key} placeholder.";return false;}
        }
        bool On(string name)=>controls[name].Toggle.IsChecked==true;
        next.FeedKey=key;
        next.Feeds=new(){
            Hours=hours,Feodo=On("Feodo Tracker"),ThreatFox=On("ThreatFox") && key!="",
            Urlhaus=On("URLhaus") && key!="",Tor=On("Tor"),Local=On("Local"),DomainAge=age.IsChecked==true,
            FeodoUrl=endpoints["Feodo Tracker"].Text.Trim(),ThreatFoxUrl=endpoints["ThreatFox"].Text.Trim(),
            UrlhausUrl=endpoints["URLhaus"].Text.Trim(),TorUrl=endpoints["Tor"].Text.Trim()};
        store.Save(next);
        return true;
    }
    private async void Run(string status,Func<Task> action)
    {
        Body.IsEnabled=Footer.IsEnabled=false;Status.Text=status;
        try{await action();Refresh();Status.Text=status.StartsWith("Validating") && !store.Current.Feeds.Local
            ?"Stored locally. Turn on Local and save feeds to start matching.":"Finished. See status for each source.";}
        catch(Exception){Status.Text=Loc.T("Could not complete the action. Check the file format and settings.");}
        finally{Body.IsEnabled=Footer.IsEnabled=true;}
    }
    private void Update(string name)
    {
        if(Apply())Run("Checking "+name+"…",()=>Task.Run(()=>db.Feeds.RefreshAsync(stop.Token,name)));
    }
    private void Clear(string name)
    {
        if(MessageBox.Show(this,"Clear cached indicators for "+name+"? Enabled sources can download again.",
            "NETRA",MessageBoxButton.YesNo)==MessageBoxResult.Yes)
            Run("Clearing…",()=>Task.Run(()=>db.Feeds.ClearAsync(name)));
    }
    private void Import()
    {
        var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Local indicators|*.txt;*.csv"};
        if(dialog.ShowDialog(this)!=true)return;
        Run("Validating local file…",async ()=>{
            if(new FileInfo(dialog.FileName).Length>8*1024*1024)throw new InvalidDataException();
            await db.Feeds.ImportAsync(await File.ReadAllTextAsync(dialog.FileName),Database.Now);
        });
    }
    private void Add(string value)=>Run("Validating…",async ()=>{
        await db.Feeds.ImportAsync(value,Database.Now);
        manual.Clear();
    });
}
