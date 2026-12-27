using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Detect;
using NetWatch.Data;
using NetWatch.Alerts;
using Button=System.Windows.Controls.Button;
using CheckBox=System.Windows.Controls.CheckBox;
using ComboBox=System.Windows.Controls.ComboBox;
using MessageBox=System.Windows.MessageBox;
using TextBox=System.Windows.Controls.TextBox;

namespace NetWatch.Controls;

public partial class ReviewWindow : Window
{
    readonly AlertEngine engine;
    readonly SettingsStore store;
    readonly Action<FlowEvent>? block;
    readonly string[] labels=["Summary","Vendor services","Periodic activity","Needs review","What if","Finish"];
    ReviewSession session=null!;
    int step,expiry,sensitivity,revision;
    internal bool Ready=>session!=null && ContinueButton.IsEnabled;
    internal ReviewWindow(Window owner,AlertEngine engine,SettingsStore store,Action<FlowEvent>? block)
    {
        InitializeComponent();
        Owner=owner;
        this.engine=engine;this.store=store;this.block=block;
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        sensitivity=store.Current.Detectors.Sensitivity;
        Loaded+=async (_,_)=>await LoadReview();
    }
    async Task LoadReview()
    {
        try
        {
            ContinueButton.IsEnabled=false;
            session=await Task.Run(()=>engine.Review(Database.Now));
            string Date(long ts)=>DateTimeOffset.FromUnixTimeMilliseconds(ts).LocalDateTime.ToString("dd MMM yyyy");
            Dates.Text=$"{Date(session.Window.Start)}   —   {Date(session.Through)}      ·      {session.Days} day{(session.Days==1?"":"s")} observed      ·      Catalog v{engine.Trust.Active.Version}";
            Step(0);
        }
        catch(Exception ex){Heading.Text="Review unavailable";Body.Children.Add(Text(ex.Message));}
    }
    TextBlock Text(string text,string colour="Secondary",double size=14)
    {
        var b=new TextBlock{Text=text,TextWrapping=TextWrapping.Wrap,FontSize=size,
            Margin=new Thickness(0,4,0,7),FontWeight=size>15?FontWeights.SemiBold:FontWeights.Normal};
        b.SetResourceReference(ForegroundProperty,colour);
        return b;
    }
    Button ActionButton(string label,Action action)
    {
        var b=new Button{Content=label,Margin=new Thickness(0,4,6,5)};
        b.Click+=(_,_)=>{try{action();}catch(Exception ex){MessageBox.Show(this,ex.Message);}};
        return b;
    }
    StackPanel Card()
    {
        var stack=new StackPanel();
        var border=new Border{Child=stack,CornerRadius=new CornerRadius(12),Padding=new Thickness(14,9,14,10),Margin=new Thickness(0,5,2,6)};
        border.SetResourceReference(BackgroundProperty,"Hover");
        Body.Children.Add(border);
        return stack;
    }
    void Note(string message)=>Body.Children.Add(Text(message));
    internal void Step(int index)
    {
        revision++;
        step=index;
        Scroll.ScrollToTop();
        Steps.Children.Clear();Body.Children.Clear();
        for(int i=0;i<labels.Length;i++)
        {
            var title=Text($"{i+1:00}     {labels[i]}",i==index?"Sky":i<index?"Ink":"Secondary");
            title.Margin=new Thickness(10,12,0,12);
            if(i==index)title.FontWeight=FontWeights.Bold;
            var border=new Border{CornerRadius=new CornerRadius(9),Child=title};
            if(i==index)border.SetResourceReference(BackgroundProperty,"Hover");
            Steps.Children.Add(border);
        }
        Heading.Text=labels[index];
        Progress.IsIndeterminate=false;Progress.Value=100d*(index+1)/6;
        Back.IsEnabled=index>0;
        ContinueButton.IsEnabled=true;ContinueButton.Content=index==5?"Save decisions":"Continue  →";
        SkipButton.Content=session.Window.Pending?"Skip review":"Close";
        var pairs=session.Pairs;
        switch(index)
        {
            case 0:
                Note("Review the programs and destinations seen during learning. Only matching signed programs qualify for automatic vendor trust.");
                var grid=new System.Windows.Controls.Primitives.UniformGrid{Columns=3,Margin=new Thickness(0,12,0,10)};
                foreach(var (label,value) in new (string,long)[]{("Programs",pairs.Select(p=>p.Flow.Process.ImageKey).Distinct().Count()),
                    ("Destinations",pairs.Select(p=>p.Host).Distinct().Count()),("Connections",session.Flows),
                    ("Catalog matches",session.Automatic),("Periodic pairs",pairs.Count(p=>p.Interval>0)),("Needs review",session.Risks)})
                {
                    var item=new StackPanel();
                    item.Children.Add(Text(value.ToString("N0"),label=="Needs review"?"Amber":"Sky",27));
                    item.Children.Add(Text(label));
                    var tile=new Border{Child=item,CornerRadius=new CornerRadius(13),Padding=new Thickness(14,10,8,10),Margin=new Thickness(0,0,9,9)};
                    tile.SetResourceReference(BackgroundProperty,"Hover");
                    grid.Children.Add(tile);
                }
                Body.Children.Add(grid);
                Body.Children.Add(Text("How learning protects the baseline","Ink",16));
                Note("High-risk processes, reputation hits and strong periodic patterns stay out of automatic learning. A preliminary finding can flag verifiable evidence quietly so it is available for early review.");
                if(session.Window.Learning)Note("Learning is still active. Saving decisions now leaves the observation window open.");
                if(session.Flows==0)Note("No retained external flows in this window. Check storage and retention settings.");
                break;
            case 1:
                Note("Checked services reduce first-seen and low-confidence reputation noise for verified programs. System-trusted behaviour still counts at reduced weight. Shared services retain full behaviour weight.");
                var groups=pairs.Where(x=>x.Entry!=null).GroupBy(x=>x.Entry!.Category).ToArray();
                if(groups.Length==0)Note("No catalog services with verified DNS ownership in this window.");
                foreach(var group in groups)Vendor(group.Key,group.ToArray());
                break;
            case 2:
                Note("Regular timing can be expected for scheduled updates. Pairs excluded from the baseline require investigation.");
                var periodic=pairs.Where(p=>p.Interval>0).ToArray();
                if(periodic.Length==0)Note("No established periodic patterns were recorded.");
                foreach(var p in periodic)Pair(p,true);
                break;
            case 3:
                Note("Check the recorded file and its destination before trusting an exception. Verified indicators remain visible.");
                var needs=pairs.Where(p=>p.NeedsReview || p.Reasons.Count>0).ToArray();
                if(needs.Length==0)Note("No pairs need additional review.");
                foreach(var p in needs)Pair(p,false);
                break;
            case 4:
                Note("Replay retained connections and recorded reputation evidence locally. Totals estimate the effect of this profile. Target up to five interruptions per day.");
                var slider=new Slider{Minimum=25,Maximum=200,Value=sensitivity,TickFrequency=5,IsSnapToTickEnabled=true,Margin=new Thickness(0,10,0,14)};
                var caption=Text($"Signal sensitivity   ·   {sensitivity}%","Ink",16);
                Body.Children.Add(caption);Body.Children.Add(slider);
                var result=Card();
                var run=ActionButton("Recalculate",()=>Calculate(result,revision));
                slider.ValueChanged+=(_,_)=>{sensitivity=(int)slider.Value;caption.Text=$"Signal sensitivity   ·   {sensitivity}%";revision++;
                    result.Children.Clear();result.Children.Add(Text("Recalculate to see the new estimate."));ContinueButton.IsEnabled=true;};
                Body.Children.Add(run);
                Calculate(result,revision);
                break;
            case 5:
                int selected=pairs.Count(p=>p.Choice=="trusted");
                Body.Children.Add(Text($"{selected} trusted   ·   {pairs.Count(p=>p.Choice=="investigate")} to investigate","Sky",18));
                Note("Choose an expiry for these decisions. You can revoke individual entries at any time. Changes to program identity or an unmatched DNS answer can cause a service to be re-evaluated.");
                var until=new ComboBox{Height=36,Padding=new Thickness(8,5,8,5),ItemsSource=new[]{"30 days","7 days","90 days","No expiry"},SelectedIndex=expiry};
                until.SelectionChanged+=(_,_)=>expiry=until.SelectedIndex;
                Body.Children.Add(until);
                Note($"Sensitivity   ·   {sensitivity}%");
                if(session.Window.Pending)Note($"For the next {store.Current.Detectors.RampHours} hours only evidence tiers 2 and 3 will be shown.");
                break;
        }
    }

    void Vendor(string label,ReviewPair[] items)
    {
        var panel=Card();
        var allowed=items.Where(p=>!p.NeedsReview && (p.Matched || p.Entry?.Tenancy=="dual_use")).ToArray();
        var check=new CheckBox{Content=label,IsChecked=allowed.Length>0 && allowed.All(p=>p.Choice=="trusted"),
            IsEnabled=allowed.Length>0,Style=(Style)FindResource("Toggle")};
        panel.Children.Add(check);
        panel.Children.Add(Text($"{items.Select(p=>p.Host).Distinct().Count()} domains   ·   {items.Select(p=>p.Flow.Process.Name).Distinct().Count()} programs   ·   {items.Sum(p=>p.Bytes)/1024d:N1} KiB"));
        if(items.Any(p=>p.Entry?.Tenancy!="single_vendor"))panel.Children.Add(Text("Can be abused   ·   dual-use exceptions apply only to the selected pair.","Amber"));
        var details=new StackPanel();
        var children=new List<CheckBox>();
        foreach(var p in items)
        {
            var b=new CheckBox{Content=p.Label,IsChecked=p.Choice=="trusted",IsEnabled=allowed.Contains(p),Style=(Style)FindResource("Toggle"),
                ToolTip=p.Flow.Process.Path+"\n"+p.Entry!.Source,Margin=new Thickness(5,6,0,6)};
            b.Click+=(_,_)=>{p.Choice=b.IsChecked==true?"trusted":"investigate";check.IsChecked=children.Where(c=>c.IsEnabled).All(c=>c.IsChecked==true);};
            children.Add(b);details.Children.Add(b);
        }
        check.Click+=(_,_)=>{foreach(var (p,b) in items.Zip(children))if(b.IsEnabled){b.IsChecked=check.IsChecked;p.Choice=check.IsChecked==true?"trusted":"investigate";}};
        var expand=new Expander{Header="Programs and domains",Content=details};expand.SetResourceReference(ForegroundProperty,"Ink");
        panel.Children.Add(expand);
    }
    void Pair(ReviewPair p,bool periodic)
    {
        var panel=Card();
        panel.Children.Add(Text(p.Label,"Ink",16));
        panel.Children.Add(Text(p.Caption));
        if(periodic)panel.Children.Add(Text($"Median interval {p.Interval:N1} s   ·   regularity {p.PeriodScore}/100","Sky"));
        if(p.Reasons.Count>0)panel.Children.Add(Text(string.Join("   ·   ",p.Reasons),"Amber"));
        if(!periodic)panel.Children.Add(new TextBox{Text=AlertEngine.Verification(p.Flow.Process),IsReadOnly=true,
            TextWrapping=TextWrapping.Wrap,Height=106,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
        var actions=new WrapPanel();
        var state=Text(p.Choice??"Undecided","Sky");
        if(periodic?!p.NeedsReview:p.CanTrustHash)
            actions.Children.Add(ActionButton(periodic?"This is normal":"Trust exact hash + destination",()=>{p.Choice="trusted";p.RequireHash=!periodic;state.Text="Trusted";}));
        actions.Children.Add(ActionButton("Investigate",()=>{p.Choice="investigate";state.Text="Investigate";}));
        if(!periodic && block!=null)actions.Children.Add(ActionButton("Block…",()=>
        {
            p.Choice=null;state.Text="Review separately in Firewall rules";
            block(p.Flow);
        }));
        panel.Children.Add(actions);panel.Children.Add(state);
    }
    long? Expiry()=>expiry==3?null:Database.Now+new[]{30L,7L,90L}[expiry]*86400000L;
    async void Calculate(StackPanel result,int token)
    {
        if(!ContinueButton.IsEnabled)return;
        ContinueButton.IsEnabled=false;
        result.Children.Clear();result.Children.Add(Text("Replaying observations…"));
        try
        {
            var preview=await Task.Run(()=>engine.Preview(session,sensitivity,Expiry()));
            if(token!=revision)return;
            result.Children.Clear();
            result.Children.Add(Text($"{preview.Alerts} alerts   ·   {preview.Notifications} notifications   ·   {session.Days} day{(session.Days==1?"":"s")}","Sky",18));
            result.Children.Add(Text(string.Join("       ",preview.Tiers.Select((n,t)=>$"T{t}   {n}")),"Ink",16));
            foreach(var (key,count) in preview.ByDetector.OrderByDescending(x=>x.Value))result.Children.Add(Text($"{key}    ·    {count}"));
        }
        catch(Exception ex){result.Children.Add(Text(ex.Message,"Amber"));}
        finally{if(token==revision)ContinueButton.IsEnabled=true;}
    }
    void Previous(object s,RoutedEventArgs e)=>Step(step-1);
    void Next(object s,RoutedEventArgs e)
    {
        if(step<5){Step(step+1);return;}
        try
        {
            var expiryTime=Expiry();
            engine.Finish(Database.Now,session.Pairs.Select(p=>p.Decision(expiryTime)).OfType<TrustDecision>());
            if(store.Current.Detectors.Sensitivity!=sensitivity)
            {
                store.Current.Detectors.Sensitivity=sensitivity;
                store.Save(store.Current);
            }
            Close();
        }
        catch(Exception ex){MessageBox.Show(this,ex.Message);}
    }
    void Skip(object s,RoutedEventArgs e)
    {
        if(session?.Window.Pending==true)engine.Finish(Database.Now,[],true);
        Close();
    }
    async void Manage(object s,RoutedEventArgs e)
    {
        var form=new FormWindow("Trust decisions",this,"Done"){Width=780,Height=620};
        form.Label("Importing or revoking changes the active profile immediately. Imported decisions never operate the firewall.");
        form.ActionButton("Export profile…",()=>
        {
            var save=new Microsoft.Win32.SaveFileDialog{FileName="netwatch-trust.json",Filter="JSON|*.json"};
            if(save.ShowDialog(form)==true)File.WriteAllText(save.FileName,JsonSerializer.Serialize(engine.Trust.Profile(Database.Now),TrustService.Format));
        });
        form.ActionButton("Import profile…",()=>
        {
            var file=new Microsoft.Win32.OpenFileDialog{Filter="JSON|*.json"};
            if(file.ShowDialog(form)!=true)return;
            var choices=JsonSerializer.Deserialize<TrustDecision[]>(File.ReadAllText(file.FileName),TrustService.Format)??[];
            if(MessageBox.Show(form,$"Apply {choices.Length} decisions from this file? Only use a profile you trust.","NETRA",MessageBoxButton.YesNo)==MessageBoxResult.Yes)
            {engine.Trust.SaveAll(choices,"import",Database.Now);form.Close();}
        });
        form.ActionButton("Import signed catalog from release…",()=>
        {
            var file=new Microsoft.Win32.OpenFileDialog{Filter="Signed catalog|catalog.json"};
            if(file.ShowDialog(form)==true){engine.Trust.ImportCatalog(System.IO.Path.GetDirectoryName(file.FileName)!);form.Close();}
        });
        foreach(var decision in engine.Trust.Profile(Database.Now).Reverse())
        {
            form.Label(decision.Summary);
            form.ActionButton("Revoke #"+decision.Id,()=>{engine.Trust.Revoke(decision.Id,Database.Now);form.Close();});
        }
        try{form.ShowDialog();await LoadReview();}
        catch(Exception ex){MessageBox.Show(this,ex.Message);}
    }
}
