using System.Windows;
using System.Windows.Controls;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Detect;
using System.Windows.Media;
using System.IO;
using System.Text;
using System.Diagnostics;
using Button=System.Windows.Controls.Button;
using TextBox=System.Windows.Controls.TextBox;
using CheckBox=System.Windows.Controls.CheckBox;
using Brush=System.Windows.Media.Brush;
using Orientation=System.Windows.Controls.Orientation;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal abstract class ReviewSurface:Window
{
    protected readonly StackPanel Body=new();
    protected readonly WrapPanel Footer=new(){Margin=new(0,12,0,0)};
    protected readonly TextBlock Status;
    protected ReviewSurface(Window owner,string title,string hint,double width=910,double height=770)
    {
        Owner=owner;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        Style=Resource("Shell");
        Title="NETRA   ·   "+title;
        Width=Math.Min(width,SystemParameters.WorkArea.Width);
        Height=Math.Min(height,SystemParameters.WorkArea.Height);
        MinWidth=720;MinHeight=420;
        var root=new DockPanel{Margin=new(23,18,18,18)};
        Content=new Border{Child=root,Background=Paint("Wash")};
        var header=new StackPanel{Margin=new(0,0,0,12)};
        header.Children.Add(Text(title,26,"Ink",true));
        header.Children.Add(Text(hint,13,"Secondary"));
        DockPanel.SetDock(header,Dock.Top);root.Children.Add(header);
        DockPanel.SetDock(Footer,Dock.Bottom);root.Children.Add(Footer);
        Status=Text("",13,"Sky");DockPanel.SetDock(Status,Dock.Bottom);root.Children.Add(Status);
        root.Children.Add(new ScrollViewer{Content=Body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Padding=new(0,0,6,0)});
    }
    protected Style Resource(string name)=>(Style)FindResource(name);
    protected Brush Paint(string name)=>(Brush)FindResource(name);
    protected TextBlock Text(string text,double size=13,string color="Ink",bool bold=false)=>new(){
        Text=text,FontSize=size,Foreground=Paint(color),TextWrapping=TextWrapping.Wrap,Margin=new(0,2,6,3),
        VerticalAlignment=VerticalAlignment.Center,FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal};
    protected TextBox Input(string initial,double width=double.NaN)=>new(){Text=initial,Width=width,MinHeight=32,VerticalContentAlignment=VerticalAlignment.Center,Margin=new(0,3,7,3)};
    protected CheckBox Toggle(string label,bool value)=>new(){Content=label,Style=Resource("Toggle"),IsChecked=value,
        VerticalAlignment=VerticalAlignment.Center,Margin=new(0,6,8,6)};
    protected Button Action(string label,Action callback,bool primary=false)
    {
        var b=new Button{Content=label,Margin=new(0,2,6,2),VerticalAlignment=VerticalAlignment.Center};
        if(primary)b.Style=Resource("Primary");
        b.Click+=(_,_)=>{try{callback();}catch(Exception){Status.Text=Loc.T("Could not complete the action. Check the local files and try again.");}};
        return b;
    }
    protected StackPanel Card(System.Windows.Controls.Panel parent,string? title=null)
    {
        var p=new StackPanel();
        parent.Children.Add(new Border{Style=Resource("Glass"),Child=p,Margin=new(0,0,6,11)});
        if(title!=null)p.Children.Add(Text(title,16,"Ink",true));
        return p;
    }
    protected static DockPanel Row(UIElement left,params UIElement[] right)
    {
        var row=new DockPanel();
        foreach(var element in right.Reverse()){DockPanel.SetDock(element,Dock.Right);row.Children.Add(element);}
        row.Children.Add(left);
        return row;
    }
    protected Border Meter(double fraction,string color="Accent")
    {
        var grid=new Grid();
        double v=Math.Clamp(fraction,0,1);
        grid.ColumnDefinitions.Add(new(){Width=new(v,GridUnitType.Star)});
        grid.ColumnDefinitions.Add(new(){Width=new(1-v,GridUnitType.Star)});
        grid.Children.Add(new Border{Background=Paint(color),CornerRadius=new(5)});
        return new(){Child=grid,Background=Paint("Input"),Height=6,CornerRadius=new(5),Margin=new(0,4,0,8)};
    }
    protected static void Browse(string url)=>Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
}

internal sealed class ScoreWindow:ReviewSurface
{
    internal ScoreWindow(Window owner,AlertRecord a):base(owner,"Explain score",$"{a.App}   →   {a.Target??"Process activity"}   ·   {a.Time}",800,660)
    {
        var summary=Card(Body);
        var weights=a.Evidence.Select(k=>k.Value?["weight"]?.GetValue<int>()??0).ToArray();
        summary.Children.Add(Row(Text(Loc.T(a.Grade)+"    /    "+Loc.T(a.Severity),17,"Ink",true),Text($"{a.Score} / 100",26,"Accent",true)));
        summary.Children.Add(Meter(a.Score/100d));
        summary.Children.Add(Text("100 × (1 − "+string.Join(" × ",weights.Select(w=>$"(1 − {w}/100)"))+$")  ≈  {AlertEngine.Score(weights)}",16,"Sky",true));
        summary.Children.Add(Text(Loc.T("Each rule contributes its strongest recent weight. Independent evidence families determine the tier.")+" "+Loc.T(a.Verdict),13,"Secondary"));
        foreach(var (id,e) in a.Evidence)
        {
            if(e==null)continue;
            int w=e["weight"]?.GetValue<int>()??0;
            var p=Card(Body);
            p.Children.Add(Row(Text(id+"    ·    "+e["family"],15,"Ink",true),Text(w.ToString(),20,"Sky",true)));
            p.Children.Add(Meter(w/100d,"Sky"));
            p.Children.Add(Text(FactGuide.Describe(id,e),15,"Ink",true));
            p.Children.Add(Text(FactGuide.Explain(id),14,"Secondary"));
            p.Children.Add(Text($"Original {e["original_weight"]}    /    Rule {e["calibrated_weight"]??e["original_weight"]}    /    Sensitivity {e["sensitivity_pct"]?.ToString()??"—"}%    /    Trust × {e["trust_factor"]?.ToString()??"—"}",13,"Secondary"));
            if(e["verified"]?.GetValue<bool>()==true)p.Children.Add(Text("Verified evidence   ·   protected from suppression",13,"Accent"));
            if(e["source"]!=null)p.Children.Add(Text($"{e["source"]}   {e["tag"]}   {e["date"]}   {e["indicator"]}"));
            if(e["entry_link"]?.ToString() is {} link && IsEntry(link))p.Children.Add(Action("Open source record ↗",()=>Browse(link)));
        }
        Card(Body,"Why this was flagged").Children.Add(Text(a.Why,13,"Secondary"));
        Footer.Children.Add(Action("Close",Close,true));
    }
    internal static bool IsEntry(string url)=>System.Text.RegularExpressions.Regex.IsMatch(url,
        @"\Ahttps://(threatfox\.abuse\.ch/ioc|urlhaus\.abuse\.ch/url)/[0-9]{1,19}/\z");
}

internal sealed class SuppressionWindow:ReviewSurface
{
    private readonly AlertEngine engine;
    internal SuppressionWindow(Window owner,AlertEngine engine):base(owner,"Suppressions",
        "Expire a rule immediately or delete it. Verified evidence stays visible. Changes are recorded locally.")
    {
        this.engine=engine;Draw();
        Footer.Children.Add(Action("Close",Close,true));
    }
    private void Draw()
    {
        Body.Children.Clear();
        var rows=engine.Exceptions(Database.Now);
        Body.Children.Add(Text($"ACTIVE EXCEPTIONS    /    {rows.Count}",12,"Sky",true));
        foreach(var r in rows)
        {
            var p=Card(Body);
            void End(bool delete)
            {
                if(delete && MessageBox.Show(this,Loc.T("Remove this exception?"),"NETRA",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
                engine.EndException(r,delete,Database.Now);Draw();
            }
            p.Children.Add(Row(Text(r.Scope,14,"Ink",true),Action("Expire now",()=>End(false)),Action("Delete",()=>End(true))));
            p.Children.Add(Text((r.Until is long t?"Until "+DateTimeOffset.FromUnixTimeMilliseconds(t).LocalDateTime.ToString("g"):"No expiry")+"    ·    "+r.Reason,13,"Secondary"));
        }
        var audit=Card(Body,"Recent changes");
        foreach(var line in engine.SuppressionAudit())audit.Children.Add(Text(line,12,"Secondary"));
    }
}

internal sealed class TuningWindow:ReviewSurface
{
    private readonly SettingsStore store;
    private readonly AlertEngine engine;
    private TuningReport report=null!;
    internal bool Ready {get;private set;}
    internal TuningWindow(Window owner,SettingsStore store,AlertEngine engine):base(owner,"Weekly tuning",
        "Last 7 days   /   Unique alerts per rule and process, excluding learning. FP counts alerts marked as normal.",970,780)
    {
        this.store=store;this.engine=engine;
        Footer.Children.Add(Action("Export HTML",()=>Export(true),true));
        Footer.Children.Add(Action("Export CSV",()=>Export(false)));
        Footer.Children.Add(Action("Manage suppressions",()=>{new SuppressionWindow(this,engine).ShowDialog();LoadReport();}));
        Loaded+=(_,_)=>LoadReport();
    }
    private async void LoadReport()
    {
        Footer.IsEnabled=false;Ready=false;Body.Children.Clear();Status.Text=Loc.T("Reading weekly totals…");
        try
        {
            report=await Task.Run(()=>engine.Tuning(Database.Now));
            var grid=new Grid();
            grid.ColumnDefinitions.Add(new());grid.ColumnDefinitions.Add(new());
            Body.Children.Add(grid);
            void Ranking(int column,string name,Noise[] rows,string color)
            {
                var p=Card(grid,name);
                Grid.SetColumn(grid.Children[column],column);
                if(rows.Length==0)p.Children.Add(Text("No alerts in this window.",13,"Secondary"));
                foreach(var item in rows.Take(7))
                {
                    var title=Text(column==0?item.Name:System.IO.Path.GetFileName(item.Name),14);
                    title.ToolTip=item.Name;
                    p.Children.Add(Row(title,Text($"{item.Count:N0}    /    {item.FalsePositives} FP",13,color,true)));
                    p.Children.Add(Meter(item.Count/(double)rows[0].Count,color));
                    if(item.Hint)p.Children.Add(Text("High false-positive rate. Review the threshold.",12,"Amber"));
                }
            }
            Ranking(0,"Top detectors",report.Detectors,"Sky");
            Ranking(1,"Top processes",report.Processes,"Accent");
            Body.Children.Add(Text("Repeated pairs",18,"Ink",true));
            Body.Children.Add(Text("Check the full image and target first. Each action mutes only this rule for this pair. Confirmed and tier 3 cases are excluded.",13,"Secondary"));
            if(report.Suggestions.Length==0)Card(Body).Children.Add(Text("No repeated pairs eligible for suppression."));
            foreach(var s in report.Suggestions)
            {
                var p=Card(Body);
                p.Children.Add(Row(Text($"{s.Detector}   →   {s.Destination}     ·     {s.Count} alerts",15,"Ink",true),
                    Action($"Suppress {store.Current.Detectors.SuggestionDays} days",()=>{engine.Suppress(s,Database.Now);LoadReport();})));
                p.Children.Add(Text(s.Image.TrimEnd('#'),12,"Secondary"));
            }
            Status.Text="";Ready=true;Footer.IsEnabled=true;
        }
        catch(Exception){Status.Text=Loc.T("Could not load weekly totals.");}
    }
    private void Export(bool html)
    {
        var save=new Microsoft.Win32.SaveFileDialog{FileName="NETRA-weekly",Filter=html?"HTML report|*.html":"CSV report|*.csv"};
        if(save.ShowDialog(this)!=true)return;
        File.WriteAllText(save.FileName,report.Export(html),new UTF8Encoding(true));
        Status.Text=Loc.T("Report saved.");
    }
}
