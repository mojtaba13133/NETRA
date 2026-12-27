using System.Globalization;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Data;
using NetWatch.Data;
using NetWatch.Alerts;
using DataGrid=System.Windows.Controls.DataGrid;
using Brush=System.Windows.Media.Brush;
using Point=System.Windows.Point;
using Pen=System.Windows.Media.Pen;
using Binding=System.Windows.Data.Binding;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

public partial class BehaviourWindow : Window
{
    readonly Database db;
    readonly AlertRecord alert;
    readonly string[] ids;
    string Id=>ids[Detector.SelectedIndex];
    JsonObject Facts=>alert.Evidence[Id]!.AsObject();
    long Start=>Facts["window_start"]?.GetValue<long>()??alert.TimeMs-3600000;
    long End=>Facts["window_end"]?.GetValue<long>()??alert.TimeMs;
    internal BehaviourWindow(Window owner,Database db,AlertRecord a)
    {
        InitializeComponent();
        this.db=db;alert=a;Owner=owner;
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        ids=a.Evidence.Where(x=>x.Value?["behavioural"]?.GetValue<bool>()==true).Select(x=>x.Key).ToArray();
        Subject.Text=$"{a.App}     ·     {a.Target??"All destinations"}     ·     {a.Grade}";
        Source.Text=string.Join("    ·    ",a.AttackIds)+"    ·    Local time";
        Source.ToolTip=a.Mapping;
        Detector.ItemsSource=ids.Select(i=>CultureInfo.InvariantCulture.TextInfo.ToTitleCase(i.Replace('_',' ')).Replace("Dns ","DNS ")).ToArray();
        Detector.SelectedIndex=0;
    }
    static string Stamp(long ms)=>DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime.ToString("MMM dd  HH:mm:ss");
    Brush Tone(string name)=>(Brush)FindResource(name);
    TextBlock Text(string text,string color="Secondary",double size=13)=>new()
    {
        Text=text,Foreground=Tone(color),FontSize=size,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,2,0,4),
        FontWeight=size>=15?FontWeights.SemiBold:FontWeights.Normal
    };
    Border Box(UIElement element,int card=-1)=>new(){Child=element,Style=(Style)FindResource("Glass"),
        Background=Tone(card<0?"GlassBrush":"Card"+card),Margin=new Thickness(0,0,8,11),Padding=new Thickness(17,12,17,12)};
    void MetricRow(params (string Label,string Value)[] items)
    {
        var grid=new System.Windows.Controls.Primitives.UniformGrid{Columns=items.Length};
        int i=0;
        foreach(var (label,value) in items)
        {
            var tile=new StackPanel();
            tile.Children.Add(Text(label));tile.Children.Add(Text(value,"Ink",22));grid.Children.Add(Box(tile,i++%4));
        }
        Body.Children.Add(grid);
    }
    void Switch(object sender,SelectionChangedEventArgs args)
    {
        if(Detector.SelectedIndex<0)return;
        Body.Children.Clear();Scroll.ScrollToTop();
        var e=Facts;
        double N(string key)=>double.TryParse(e[key]?.ToString(),NumberStyles.Float,CultureInfo.InvariantCulture,out double n)?n:0;
        string S(string key)=>e[key]?.ToString()??"—";
        double[] Values(string key)=>e[key] is JsonArray a?a.Select(x=>double.Parse(x!.ToString(),CultureInfo.InvariantCulture)).ToArray():[];
        Body.Children.Add(Text($"{Stamp(Start)}   →   {Stamp(End)}     ·     Weight {S("weight")} / 100","Sky",14));
        if(e["ts_score"]!=null)
        {
            MetricRow(("Regularity score",S("score")+" / 100"),("Observations",N("count").ToString("N0")),
                ("Median interval",N("median_interval_s").ToString("N1")+" s"),("Relative MAD",N("relative_mad").ToString("P1")));
            var ticks=Values("ticks");
            Plot("Activity   ·   "+(Id=="dns_beacon"?"DNS queries":"Connection starts"),ticks,
                ticks.Length<N("count")?$"First {ticks.Length:N0} ticks retained in alert. Open timeline for retained history.":"Each mark is one observation.",0);
            var pair=new System.Windows.Controls.Primitives.UniformGrid{Columns=2};
            pair.Children.Add(Chart("Intervals in seconds",Values("interval_bins"),$"0 – {N("max_interval_s"):N1} s   ·   count per interval range",1));
            pair.Children.Add(Chart("Activity over time",Values("buckets"),$"{N("active_hours")} active clock hours",1));
            Body.Children.Add(pair);
            var bars=new StackPanel();
            bars.Children.Add(Text("Score components", "Ink",16));
            foreach(var (key,title) in new[]{("ts_score","Timing"),("size_score","Transfer size"),("dur_score","Duration"),("hist_score","Distribution")})
            {
                var row=new DockPanel{Margin=new Thickness(0,4,0,3)};
                var label=Text(title);label.Width=120;row.Children.Add(label);
                var number=Text(e[key]==null?"N/A":N(key).ToString("P0"),"Accent");
                number.Width=63;number.TextAlignment=TextAlignment.Right;DockPanel.SetDock(number,Dock.Right);row.Children.Add(number);
                row.Children.Add(new MiniPlot([N(key)],3));
                bars.Children.Add(row);
            }
            bars.Children.Add(Text($"Modifiers   {N("modifiers"):+0;-0;0} points    ·    Repetition alone does not establish intent.","Muted"));
            Body.Children.Add(Box(bars));
        }
        else if(e["hourly_bytes"]!=null)
        {
            string Size(string key)=>$"{N(key)/1048576:N2} MiB";
            MetricRow(("Sent",Size("bytes_sent")),("Received",Size("bytes_recv")),("Baseline p95",Size("baseline_p95")),
                ("Robust z",e["z_score"]==null?"N/A":N("z_score").ToString("N1")));
            Plot("Sent bytes   ·   last 24 hours",Values("hourly_bytes"),"The final bar highlights the evaluated hour.",4);
            Body.Children.Add(Text($"Staging process   {S("staging_process")}       ·       Off hours   {S("off_hours")}       ·       New country   {S("new_country")}"));
        }
        else if(e["duration_hours"]!=null)
        {
            MetricRow(("Duration",$"{N("duration_hours"):N2} h"),("Average rate",$"{N("bytes_per_second"):N1} B/s"),
                ("Direction changes",S("turns")),("Transferred",$"{N("bytes_sent")+N("bytes_recv"):N0} B"));
            Plot("Session duration",[N("duration_hours")/Math.Max(1,N("extended_hours"))],$"Extended-session threshold   {S("extended_hours")} h",3);
        }
        else if(e["entropy"]!=null)
        {
            MetricRow(("Queries",S("count")),("Unique",S("unique")),("Entropy",$"{N("entropy"):N2} bits"),("Mean label",$"{N("mean_length"):N1} chars"));
            Body.Children.Add(Text(string.Join("    ·    ",e["indicators"]!.AsArray().Select(x=>x!.ToString())),"Accent",15));
        }
        else if(e["failure_rates"]!=null)
        {
            MetricRow(("NXDOMAIN",S("nxdomain")),("Failure rate",N("failure_fraction").ToString("P1")),
                ("Low likelihood",S("random_count")),("Compounds",S("compound_count")));
            Plot("NXDOMAIN rate",Values("failure_rates"),"Failed queries / total queries by minute",2);
        }
        else if(e["addresses"]!=null)
        {
            MetricRow(("Recent IPs",S("count")),("Hourly IPs",S("hourly_addresses")),("ASNs",S("asns")),("Countries",S("countries")));
            Plot("Address changes",e["addresses"]!.AsArray().Select(a=>(double)a!["first"]!.GetValue<long>()).ToArray(),
                $"First observation per IP     ·     Minimum TTL   {S("minimum_ttl")}",0);
        }
        else if(e["attempts"]!=null)
        {
            MetricRow(("Distinct targets",S("count")),("Attempts",S("attempts")),("Short failures",S("failures")),("Failure rate",N("failure_ratio").ToString("P1")));
            Body.Children.Add(Text("Ports   ·   "+string.Join(", ",e["ports"]!.AsArray().Select(n=>n!.ToString()))));
        }
        else if(e["resolver"]!=null)MetricRow(("Resolver",S("resolver")),("Transport",S("protocol")),("Port",S("port")),("Connections",S("count")));
        if(e["per_minute"]!=null)Plot(e["entropy"]!=null?"Queries per minute":"Attempts per minute",Values("per_minute"),"One column per minute",1);
        foreach(var key in new[]{"targets","domains","samples","addresses"})
        {
            if(e[key] is not JsonArray a || a.Count==0)continue;
            Body.Children.Add(Text(key=="samples"?"Query samples":key=="addresses"?"IP history":key=="domains"?"Domain observations":"Observed targets","Ink",16));
            Body.Children.Add(Table(a));
        }
        Body.Children.Add(Text(alert.Why));
    }
    DataGrid Table(JsonArray items)
    {
        var grid=new DataGrid{Height=Math.Clamp(items.Count*35+49,100,310),IsReadOnly=true,AutoGenerateColumns=false,Margin=new Thickness(0,6,8,10)};
        var rows=items.OfType<JsonObject>().Select(x=>x.ToDictionary(p=>p.Key,p=>
            p.Key is "time" or "first" or "last"?Stamp(p.Value!.GetValue<long>()):
            p.Key is "entropy" or "trigram_bits" or "bigram_log2" && p.Value!=null?p.Value.GetValue<double>().ToString("N2"):p.Value?.ToString()??"—")).ToArray();
        foreach(var key in rows[0].Keys)
            grid.Columns.Add(new DataGridTextColumn{Header=key.Replace('_',' '),Binding=new Binding("["+key+"]"),
                MinWidth=key is "query" or "domain" or "host"?225:100,Width=DataGridLength.Auto});
        grid.ItemsSource=rows;return grid;
    }
    Border Chart(string title,double[] values,string note,int mode)
    {
        var stack=new StackPanel();
        stack.Children.Add(Text(title,"Ink",16));
        stack.Children.Add(new MiniPlot(values,mode,Start,End){Height=mode==0?43:mode==3?15:100,Margin=new Thickness(0,8,0,8)});
        stack.Children.Add(Text(note,"Muted",12));
        return Box(stack);
    }
    void Plot(string title,double[] values,string note,int mode)=>Body.Children.Add(Chart(title,values,note,mode));
    void Copy(object s,RoutedEventArgs e)
    {
        try{System.Windows.Clipboard.SetText(alert.Json());}catch(Exception ex){MessageBox.Show(this,ex.Message);}
    }
    internal async Task<JsonArray> Events()
    {
        long left=Start,right=End;
        var id=Id;
        return await Task.Run(()=>
        {
            if(id is "dns_beacon" or "dns_random" or "dns_words" or "dns_nxdomain" or "dns_flux" or "dns_tunnel")
                return System.Text.Json.JsonSerializer.SerializeToNode(db.Dns(left,right,true)
                    .Where(x=>(id=="dns_flux" || x.Process?.ImageKey==alert.Process.ImageKey) &&
                        (alert.Destination==null || x.RegisteredDomain==alert.Destination))
                    .Select(x=>new{time=x.TimeMs,query=x.QName,type=x.QType,rcode=x.Rcode,answers=string.Join(", ",x.Answers)}))!.AsArray();
            return System.Text.Json.JsonSerializer.SerializeToNode(db.Flows(left,right,alert.Process.ImageKey,null,true)
                .Where(x=>alert.Destination==null || x.Destination==alert.Destination || x.RemoteIp==alert.Destination)
                .Select(x=>new{time=x.TimeMs,ip=x.RemoteIp,host=x.Domain,port=x.Port,protocol=x.Protocol,sent=x.Sent,received=x.Received}))!.AsArray();
        });
    }
    private async void Timeline(object sender,RoutedEventArgs args)
    {
        try
        {
            if(Owner is MainWindow main && main.InspectAlert(this,alert,Id))return;
            var rows=await Events();
            if(!IsVisible)return;
            var form=new FormWindow("Retained timeline",this,"Close"){Width=920,Height=580};
            form.Label($"{rows.Count:N0} observations for this subject in the selected window. Times are local.");
            if(rows.Count>0)form.Fields.Children.Add(Table(rows));
            form.ShowDialog();
        }
        catch(Exception ex){MessageBox.Show(this,ex.Message);}
    }
}

internal sealed class MiniPlot : FrameworkElement
{
    readonly double[] values;
    readonly int mode;
    readonly long start,end;
    internal MiniPlot(double[] values,int mode,long start=0,long end=0)
    {
        this.values=values;this.mode=mode;this.start=start;this.end=end;
        MinHeight=9;VerticalAlignment=VerticalAlignment.Center;
        MouseMove+=(_,e)=>
        {
            if(values.Length==0)return;
            double pos=e.GetPosition(this).X/Math.Max(1,ActualWidth);
            if(mode==0)
            {
                var nearest=values.MinBy(x=>Math.Abs(x-start-pos*(end-start)));
                ToolTip=DateTimeOffset.FromUnixTimeMilliseconds((long)nearest).LocalDateTime.ToString("G");
            }
            else
            {
                int i=Math.Clamp((int)(pos*values.Length),0,values.Length-1);
                ToolTip=mode is 2 or 3?values[i].ToString("P1"):$"Bucket {i+1}   ·   {values[i]:N0}";
            }
        };
    }
    protected override void OnRender(DrawingContext dc)
    {
        double w=ActualWidth,h=ActualHeight;
        if(w<=0 || h<=0 || values.Length==0)return;
        Brush B(string name)=>(Brush)FindResource(name);
        dc.DrawRoundedRectangle(B("Hover"),null,new Rect(0,0,w,h),5,5);
        if(mode==3)
        {
            dc.DrawRoundedRectangle(B("Brand"),null,new Rect(0,0,w*Math.Clamp(values[0],0,1),h),5,5);
            return;
        }
        var pen=new Pen(B("Accent"),mode==0?1.4:2.5);
        if(mode==0)
        {
            foreach(var time in values)
            {
                double x=w*Math.Clamp((time-start)/Math.Max(1d,end-start),0,1);
                dc.DrawLine(pen,new Point(x,4),new Point(x,h-4));
            }
            return;
        }
        for(int i=1;i<4;i++)dc.DrawLine(new Pen(B("Rule"),1),new Point(0,h*i/4),new Point(w,h*i/4));
        double max=mode==2?1:Math.Max(1,values.Max());
        double size=w/values.Length;
        Point? previous=null;
        for(int i=0;i<values.Length;i++)
        {
            double height=(h-5)*values[i]/max;
            if(mode==2)
            {
                var point=new Point((i+.5)*size,h-height-2);
                if(previous.HasValue)dc.DrawLine(pen,previous.Value,point);
                dc.DrawEllipse(B("Accent"),null,point,3.5,3.5);previous=point;
            }
            else if(height>0)
                dc.DrawRoundedRectangle(B(mode==4 && i==values.Length-1?"Orange":mode==4?"Violet":"Brand"),null,
                    new Rect(size*(i+.1),h-height,Math.Max(1,size*.8),height),3,3);
        }
    }
}
