using System.Windows;
using System.Windows.Controls;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using TextBox=System.Windows.Controls.TextBox;
using CheckBox=System.Windows.Controls.CheckBox;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class CalibrationWindow:ReviewSurface
{
    private readonly SettingsStore store;
    private readonly Database db;
    private readonly AlertEngine engine;
    private readonly Dictionary<string,(CheckBox Enabled,TextBox Weight)> rules=[];
    private readonly DockPanel learning=new();
    private readonly StackPanel list=new();
    internal CalibrationWindow(Window owner,SettingsStore store,Database db,AlertEngine engine):base(owner,
        "Detectors","Set an optional fixed weight from 0 to 100. Blank restores the adaptive rule. Verified indicators keep their evidence weight.",950,825)
    {
        this.store=store;this.db=db;this.engine=engine;
        Card(Body).Children.Add(learning);
        var tools=new WrapPanel{Margin=new(0,0,0,10)};
        tools.Children.Add(Action("Weekly tuning",()=>new TuningWindow(this,store,engine).ShowDialog(),true));
        tools.Children.Add(Action("Suppressions",()=>new SuppressionWindow(this,engine).ShowDialog()));
        tools.Children.Add(Action("Behaviour thresholds",()=>{new BehaviourSettingsWindow(this,store,db).ShowDialog();Draw();}));
        tools.Children.Add(Action("Engine thresholds",()=>{FormWindow.Detectors(this,store,db,engine);Draw();}));
        tools.Children.Add(Action("Threat feeds",()=>new FeedWindow(this,store,db).ShowDialog()));
        Body.Children.Add(tools);
        Body.Children.Add(list);
        Draw();
        Footer.Children.Add(Action("Apply rules",Save,true));
        Footer.Children.Add(Action("Reset all rules",()=>{foreach(var r in rules.Values){r.Enabled.IsChecked=true;r.Weight.Clear();}}));
        Footer.Children.Add(Action("Close",Close));
        Footer.Children.Add(Text("Threshold editors save separately. Changes apply to new observations.",12,"Muted"));
    }
    private void Learning()
    {
        long now=Database.Now;
        var state=engine.State(now);
        learning.Children.Clear();
        if(state.Learning)
        {
            var skip=Action("Skip learning",()=>{
                if(MessageBox.Show(this,Loc.T("Finish learning now and move to review?"),"NETRA",MessageBoxButton.YesNo)==MessageBoxResult.Yes)
                {engine.ChangeLearning(Database.Now,0);Learning();}
            });
            DockPanel.SetDock(skip,Dock.Right);learning.Children.Add(skip);
        }
        learning.Children.Add(Text(state.Caption(now)+(state.Learning?$"   /   {state.Remaining(now)} days left":"")+
            $"     ·     Sensitivity {store.Current.Detectors.Sensitivity}%",16,"Accent",true));
    }
    private void Draw()
    {
        var o=store.Current.Detectors;
        var b=o.Behaviour;
        Learning();
        var previous=rules.ToDictionary(p=>p.Key,p=>(On:p.Value.Enabled.IsChecked==true,Weight:p.Value.Weight.Text));
        rules.Clear();list.Children.Clear();
        void Section(string title,params (string Id,string Value)[] definitions)
        {
            var panel=Card(list);
            TextBlock Header(string name,int width)
            {
                var cell=Text(name,12,"Muted",true);
                cell.Width=width;
                return cell;
            }
            panel.Children.Add(Row(Text(title,16,"Ink",true),Header("Base weights",112),Header("Override",81),
                Header("Effective",120),Header("",55)));
            foreach(var (id,value) in definitions)
            {
                string label=id switch{
                    "ioc"=>"Exact indicator match","url_host"=>"Listed URL host","url_process"=>"Process on a listed host",
                    "shared_ioc"=>"Shared hosting","tor_exit"=>"Tor exit relay","domain_age"=>"Young domain",
                    "DROP"=>"Spamhaus DROP","vt_destination"=>"VirusTotal destination","vt_hash"=>"VirusTotal file hash",
                    "abused_service"=>"Shared service misuse",_=>id.Replace('_',' ')};
                var on=Toggle(char.ToUpperInvariant(label[0])+label[1..],!o.DisabledRules.Contains(id));
                on.ToolTip=id;
                var input=Input(o.Calibration.TryGetValue(id,out var weight)?weight.ToString():"",80);
                if(previous.TryGetValue(id,out var prior)){on.IsChecked=prior.On;input.Text=prior.Weight;}
                input.MaxLength=3;
                input.IsEnabled=id is not ("ioc" or "DROP" or "health_session_stopped");
                var math=Text("",13,"Accent",true);math.Width=120;
                var baseWeight=Text(value,13,"Sky");baseWeight.Width=112;
                void Show()
                {
                    bool ok=int.TryParse(input.Text,out int n) && n is >=0 and <=100;
                    int Scale(int raw)=>Math.Clamp((int)Math.Round(raw*o.Sensitivity/100d),0,100);
                    var auto=string.Join(" / ",value.Split(" / ").Select(x=>int.TryParse(x,out int band)?Scale(band).ToString():x));
                    math.Text=on.IsChecked!=true?"Off":!input.IsEnabled?value:input.Text==""?auto:ok?Scale(n).ToString():"Invalid";
                    math.ToolTip="After sensitivity, before trust. Adaptive rules use the displayed base weights.";
                }
                input.TextChanged+=(_,_)=>Show();on.Checked+=(_,_)=>Show();on.Unchecked+=(_,_)=>Show();Show();
                rules[id]=(on,input);
                panel.Children.Add(Row(on,baseWeight,input,math,Action("Reset",()=>{on.IsChecked=true;input.Clear();})));
            }
        }
        string Bands(params int[] n)=>string.Join(" / ",n);
        Section("Reputation & age",("ioc","100"),("url_host",Bands(o.WeakHostWeight)),("url_process",Bands(o.UrlContextWeight)),
            ("shared_ioc",Bands(o.WeakHostWeight)),("tor_exit",Bands(o.TorWeight,o.TorWeight+o.TorNonBrowserBonus)),
            ("domain_age",Bands(o.AgeWeights)),("DROP","100"),("vt_destination",Bands(o.VtWeights)),
            ("vt_hash",Bands(o.Weight("hash_unknown"),o.Weight("hash_positive"))),("abused_service",Bands(o.AbusedServiceWeight)));
        Section("Behaviour",("beacon",Bands(b.Beacon.LowWeight,b.Beacon.MediumWeight,b.Beacon.HighWeight)),
            ("dns_beacon",Bands(b.Beacon.LowWeight,b.Beacon.MediumWeight,b.Beacon.HighWeight)),
            ("upload_burst",Bands(b.Upload.QuietWeight)),("upload_pair",Bands(b.Upload.PairWeight)),
            ("upload_process",Bands(b.Upload.ProcessWeight)),("upload_single",Bands(b.Upload.SingleWeight)),
            ("upload_ratio",Bands(b.Upload.RatioWeight)),("long_flow",Bands(b.Duration.BaseWeight,b.Duration.ExtendedWeight)),
            ("port_scan",Bands(b.Sweep.PortWeight)),("host_sweep",Bands(b.Sweep.InternalWeight,b.Sweep.ExternalWeight)),
            ("spray",Bands(b.Sweep.SprayWeight)),("lateral",Bands(b.Lateral.NewWeight,b.Lateral.UnexpectedWeight,b.Lateral.RiskWeight)));
        Section("DNS",("dns_tunnel",Bands(b.Tunnel.OneWeight,b.Tunnel.TwoWeight,b.Tunnel.ThreeWeight,b.Tunnel.FourWeight)),
            ("dns_nxdomain",Bands(b.Dga.FailedWeight)),("dns_random",Bands(b.Dga.RandomWeight)),("dns_words",Bands(b.Dga.CompoundWeight)),
            ("dns_flux",Bands(b.Flux.BaseWeight)),("dns_rogue",Bands(b.Resolver.RogueWeight)),("dns_dot",Bands(b.Resolver.DotWeight)),
            ("dns_doh",Bands(b.Resolver.DohWeight,b.Resolver.BrowserWeight)));
        Section("Packet analysis",Capture.PacketDetector.Weights.Select(x=>(x.Key,x.Value.ToString())).ToArray());
        Section("Baseline & collector",("first_seen",o.Weight("first_seen")+" + factors"),
            ("unsigned_first",Bands(o.Weight("unsigned_first"))),("binary_changed",Bands(o.Weight("changed"),o.Weight("lost_signature"))),
            ("health_lost",Bands(o.Weight("lost"))),("health_silence",Bands(o.Weight("silence"))),
            ("health_session_stopped",Bands(o.Weight("session_stopped"))));
        try
        {
            Section("Process context",new ProcessRules(()=>o).DefaultWeights.Select(line=>{
                var parts=line.Split(' ');
                return (parts[0],o.Weights.GetValueOrDefault(parts[0],int.Parse(parts[1])).ToString());
            }).ToArray());
        }
        catch(Exception){Status.Text=Loc.T("Process rules unavailable. Check your rules folder.");}
    }
    private void Save()
    {
        var next=store.Current.Copy();
        var o=next.Detectors=next.Detectors.Copy();
        var disabled=o.DisabledRules.ToHashSet();
        foreach(var (id,r) in rules)
        {
            if(r.Enabled.IsChecked==true)disabled.Remove(id);else disabled.Add(id);
            if(r.Weight.Text=="" || !r.Weight.IsEnabled)o.Calibration.Remove(id);
            else if(int.TryParse(r.Weight.Text,out int weight) && weight is >=0 and <=100)o.Calibration[id]=weight;
            else {Status.Text="Choose a weight between 0 and 100 for "+id;return;}
        }
        o.DisabledRules=disabled.ToArray();
        store.Save(next);
        Status.Text=Loc.T("Rules saved.");
    }
}
