using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Detect;
using NetWatch.Data;
using TextBox=System.Windows.Controls.TextBox;
using CheckBox=System.Windows.Controls.CheckBox;

namespace NetWatch.Controls;

public partial class BehaviourSettingsWindow : Window
{
    readonly SettingsStore store;
    readonly BehaviourOptions draft;
    readonly Database db;
    readonly List<Action> read=[];
    readonly string[] labels=["General","Periodic connections","Outbound transfers","Long sessions","Ports & hosts","Internal access",
        "DNS tunneling","Generated domains","Fast flux","DNS resolvers"];
    readonly string[] help=[
        "Turn all nine checks on or off. Edit rules/allowlist.json for image keys, domains, ports and publisher ASNs. Configure Tranco in Settings → About. Restart after editing local rule files.",
        "Score timing, size, activity and distribution. The timing gate applies before modifiers. Fractions use values between 0 and 1.",
        "Compare upload bytes per process and per destination. Working hours use this computer’s local time. File sizes use MiB and KiB.",
        "Low-rate conversations may be expected for VPNs and messaging. Only observed transfers establish interaction.",
        "Count distinct destinations and ports in moving windows. Failed attempts require a short connection ending without data.",
        "Learn which internal administration hosts each program contacts. Internal monitoring must also be enabled in Detector settings.",
        "Evaluate names, length, entropy and volume by clock hour. Record types can only support other evidence.",
        "Review failed lookups, label randomness and combinations of words. The local language model uses previously successful names.",
        "Require both address turnover and network diversity. A missing TTL gives no bonus. Known CDN networks reduce the weight.",
        "The configured address list supplements Windows DNS settings. HTTPS to a provider is a hint and does not prove DNS use."
    ];
    internal BehaviourSettingsWindow(Window owner,SettingsStore store,Database db)
    {
        InitializeComponent();
        this.store=store;this.db=db;Owner=owner;
        draft=store.Current.Detectors.Copy().Behaviour;
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        Sections.ItemsSource=labels;
        Sections.SelectedIndex=0;
    }
    internal bool LayoutFits=>Fields.ActualWidth>300 && Fields.TranslatePoint(new System.Windows.Point(),this).X>Sections.ActualWidth;
    internal void Select(int index)=>Sections.SelectedIndex=index;
    static object Section(BehaviourOptions b,int i)=>i switch
    {
        1=>b.Beacon,2=>b.Upload,3=>b.Duration,4=>b.Sweep,5=>b.Lateral,6=>b.Tunnel,7=>b.Dga,
        8=>b.Flux,9=>b.Resolver,_=>b
    };
    int index=-1;
    bool restoring;
    bool Commit()
    {
        try{foreach(var save in read)save();Status.Text="";return true;}
        catch(Exception){Status.Text="Check the displayed numbers and comma-separated lists.";return false;}
    }
    void Switch(object sender,SelectionChangedEventArgs args)
    {
        if(restoring || Sections.SelectedIndex<0)return;
        if(!Commit()){restoring=true;Sections.SelectedIndex=index;restoring=false;return;}
        index=Sections.SelectedIndex;
        ShowSection(false);
    }
    void Reset(object sender,RoutedEventArgs args)=>ShowSection(true);
    internal static string Label(string name)=>Regex.Replace(Regex.Replace(name,"([a-z])([A-Z])","$1 $2"),"([a-z])([0-9])","$1 $2")
        .Replace("Mad ","MAD ").Replace("ZScore","Z-score").Replace("Ttl ","TTL ").Replace("Dns","DNS").Replace("Dga","DGA").Replace("Doh","DoH").Replace("Dot ","DoT ").Replace("Asns","ASNs");
    void ShowSection(bool reset)
    {
        read.Clear();Fields.Children.Clear();Scroller.ScrollToTop();Status.Text="";
        SectionTitle.Text=labels[index];Description.Text=help[index];
        object target=Section(draft,index),defaults=Section(new(),index);
        foreach(var p in target.GetType().GetProperties().Where(p=>!typeof(BehaviourRule).IsAssignableFrom(p.PropertyType))
                    .OrderBy(p=>p.Name=="Enabled"?0:1))
        {
            object initial=p.GetValue(reset?defaults:target)!;
            var row=new DockPanel{Margin=new Thickness(0,0,0,6)};
            FrameworkElement input;
            if(initial is bool state)
            {
                var check=new CheckBox{IsChecked=state,Style=(Style)FindResource("Toggle"),Content=p.Name=="Enabled"?"Enabled":"On",VerticalAlignment=VerticalAlignment.Center};
                read.Add(()=>p.SetValue(target,check.IsChecked==true));input=check;
            }
            else
            {
                string Value(object v)=>v is Array a?string.Join(", ",a.Cast<object>()):JsonSerializer.Serialize(v);
                var field=new TextBox{Text=Value(initial),ToolTip="Default  ·  "+Value(p.GetValue(defaults)!),TextWrapping=TextWrapping.Wrap,
                    MinHeight=33,MaxHeight=100,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
                read.Add(()=>
                {
                    var values=field.Text.Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
                    object parsed=p.PropertyType==typeof(string[])?values:p.PropertyType==typeof(int[])?values.Select(int.Parse).ToArray():
                        JsonSerializer.Deserialize(field.Text,p.PropertyType)??throw new ArgumentException();
                    p.SetValue(target,parsed);
                });
                input=field;
            }
            input.Width=initial is Array?280:146;
            DockPanel.SetDock(input,Dock.Right);
            row.Children.Add(input);
            var text=new TextBlock{Text=p.Name=="Enabled"?"Run detection":Label(p.Name),VerticalAlignment=VerticalAlignment.Center,
                Margin=new Thickness(0,0,8,0),TextWrapping=TextWrapping.Wrap};
            row.Children.Add(text);
            Fields.Children.Add(new Border{Child=row,BorderThickness=new Thickness(0,0,0,1),
                BorderBrush=(System.Windows.Media.Brush)FindResource("Rule"),Padding=new Thickness(0,7,0,1)});
        }
    }
    void Save(object sender,RoutedEventArgs args)
    {
        if(!Commit())return;
        if(draft.Validate() is string error){Status.Text=error;return;}
        var old=store.Current.Detectors.Behaviour;
        var settings=store.Current.Detectors.Copy();settings.Behaviour=draft;
        var before=store.Current.Detectors;
        try{store.Current.Detectors=settings;store.Save(store.Current);}
        catch(Exception ex){store.Current.Detectors=before;Status.Text=ex.Message;return;}
        db.Audit("behaviour settings",old,draft);
        DialogResult=true;
    }
}
