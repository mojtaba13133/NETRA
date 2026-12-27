using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using System.Windows.Controls;
using Cursors=System.Windows.Input.Cursors;
using System.Windows.Media;
using NetWatch.Data;
using Point=System.Windows.Point;
using Pen=System.Windows.Media.Pen;
using Brush=System.Windows.Media.Brush;
using Brushes=System.Windows.Media.Brushes;
using Color=System.Windows.Media.Color;

namespace NetWatch.Controls;

public abstract class ExplorePlot : FrameworkElement
{
    protected ExplorePlot()=>FlowDirection=System.Windows.FlowDirection.LeftToRight;
    protected Brush B(string key)=>(Brush)FindResource(key);
    protected Brush Risk(int level)=>B(level switch{4=>"Rose",3=>"Orange",2=>"Amber",1=>"Accent",_=>"Sky"});
    protected void Label(DrawingContext dc,string label,double x,double y,string tone="Secondary",double size=12,
        double width=400,TextAlignment alignment=TextAlignment.Left)
    {
        if(width<8)return;
        var text=new FormattedText(Loc.T(label),CultureInfo.CurrentUICulture,System.Windows.FlowDirection.LeftToRight,
            new Typeface(Loc.Font,FontStyles.Normal,FontWeights.Normal,FontStretches.Normal),size,B(tone),VisualTreeHelper.GetDpi(this).PixelsPerDip)
            {MaxTextWidth=width,MaxLineCount=1,Trimming=TextTrimming.CharacterEllipsis,TextAlignment=alignment};
        dc.DrawText(text,new Point(x,y));
    }
    protected void Frame(DrawingContext dc,Rect box)
    {
        dc.DrawRoundedRectangle(B("Input"),new Pen(B("Rule"),1),box,11,11);
    }
}

public sealed class TimelinePlot : ExplorePlot
{
    ExploreRow[] items=[];
    TimelineSeries? data;
    long first,last;
    bool dns;
    double? drag;
    double marker=-1;
    double Left=>10;
    double WidthOfPlot=>Math.Max(1,ActualWidth-231);
    internal event Action<long,long>? Zoom;
    internal void Update(IEnumerable<ExploreRow> rows,long start,long end,bool queries)
    {
        items=rows.OrderBy(r=>r.Time).ToArray();
        first=start;last=Math.Max(start+1,end);dns=queries;
        data=TimelineSeries.From(items,first,last);
        marker=-1;drag=null;InvalidateVisual();
    }
    double X(long t)=>Left+WidthOfPlot*(t-first)/(last-first);
    long At(double x)=>first+(long)(Math.Clamp((x-Left)/WidthOfPlot,0,1)*(last-first));
    public TimelinePlot()
    {
        ClipToBounds=true;
        Focusable=true;
        ToolTipService.SetInitialShowDelay(this,80);
        MouseLeftButtonDown+=(_,e)=>{
            double x=e.GetPosition(this).X;
            if(x<Left || x>Left+WidthOfPlot)return;
            drag=x;CaptureMouse();Focus();
        };
        MouseLeftButtonUp+=(_,e)=>{
            double x=e.GetPosition(this).X;
            var anchor=drag;drag=null;ReleaseMouseCapture();InvalidateVisual();
            if(anchor is double a && Math.Abs(x-a)>5 && Math.Abs(At(a)-At(x))>1)
                Zoom?.Invoke(At(Math.Min(a,x)),At(Math.Max(a,x)));
        };
        LostMouseCapture+=(_,_)=>{drag=null;InvalidateVisual();};
        MouseLeave+=(_,_)=>{if(drag==null){marker=-1;InvalidateVisual();}};
        MouseMove+=(_,e)=>{
            var x=e.GetPosition(this).X;
            marker=x;InvalidateVisual();
            if(drag!=null || items.Length==0 || data==null)return;
            if(x<=Left+WidthOfPlot)
            {
                Cursor=Cursors.Cross;
                long stamp=At(x);
                int lo=0,hi=items.Length-1;
                while(lo<hi){int mid=(lo+hi)/2;if(items[mid].Time<stamp)lo=mid+1;else hi=mid;}
                if(lo>0 && stamp-items[lo-1].Time<items[lo].Time-stamp)lo--;
                var r=items[lo];
                ToolTip=r.Summary+(dns?"":$"\nSent {r.Sent:N0} B   ·   Received {r.Received:N0} B");
            }
            else
            {
                Cursor=Cursors.Arrow;
                int k=Math.Clamp((int)((x-ActualWidth+181)/8),0,19);
                ToolTip=$"{data.MaxSeconds*k/20:N2}–{data.MaxSeconds*(k+1)/20:N2} s   ·   {data.Intervals[k]:N0} intervals";
            }
        };
    }

    protected override void OnRender(DrawingContext dc)
    {
        if(data==null || ActualWidth<260)return;
        double w=WidthOfPlot,side=ActualWidth-196;
        Frame(dc,new Rect(0,0,w+20,195));
        Frame(dc,new Rect(side,0,196,195));
        Label(dc,dns?"DNS queries":"Starts     ·     External",12,7,"Accent");
        if(!dns)Label(dc,"Internal",149,7,"Violet");
        Label(dc,dns?"Queries per bin":"↑  Sent",w-182,7,"Sky");
        if(!dns)Label(dc,"↓  Received",w-98,7,"Amber");
        for(int i=0;i<5;i++)
        {
            double x=Left+w*i/4;
            dc.DrawLine(new Pen(B("Rule"),1),new(x,28),new(x,166));
            string time=DateTimeOffset.FromUnixTimeMilliseconds(At(x)).LocalDateTime.ToString(last-first>86400000?"MMM dd HH:mm":"HH:mm:ss");
            Label(dc,time,x-((i==4)?118:i==0?0:59),172,"Muted",11,118,
                i==4?TextAlignment.Right:i==0?TextAlignment.Left:TextAlignment.Center);
        }
        var pens=new[]{new Pen(B("Accent"),1.25),new Pen(B("Violet"),1.35)};
        int[] lastPixel=[-1,-1];
        foreach(var item in items)
        {
            int lane=item.Internal?1:0,x=(int)X(item.Time);
            if(lastPixel[lane]==x)continue;
            lastPixel[lane]=x;
            dc.DrawLine(pens[lane],new(x,31),new(x,56));
        }
        dc.DrawLine(new Pen(B("Edge"),1),new(Left,63),new(Left+w,63));
        double baseline=dns?164:114;
        dc.DrawLine(new Pen(B("Edge"),1),new(Left,baseline),new(Left+w,baseline));
        double step=w/data.Bins.Length;
        double max=Math.Max(1,data.Bins.Max(b=>dns?b.Count:Math.Max(b.Sent,b.Received)));
        for(int i=0;i<data.Bins.Length;i++)
        {
            var b=data.Bins[i];
            double x=Left+i*step;
            double up=(dns?b.Count*92:b.Sent*46d)/max,down=b.Received*46d/max;
            if(up>0)dc.DrawRoundedRectangle(B("Brand"),null,new Rect(x,baseline-Math.Max(1,up),step*.78,Math.Max(1,up)),1,1);
            if(!dns && down>0)dc.DrawRoundedRectangle(B("Amber"),null,new Rect(x,baseline+1,step*.78,Math.Max(1,down)),1,1);
        }
        if(marker>=Left && marker<=Left+w)dc.DrawLine(new Pen(B("Ink"),1),new(marker,29),new(marker,166));
        if(drag is double a)dc.DrawRectangle(B("Active"),new Pen(B("Accent"),1),new Rect(new Point(a,30),new Point(Math.Clamp(marker,Left,Left+w),165)));
        Label(dc,"Intervals",side+14,11,"Ink",15);
        Label(dc,$"{data.Intervals.Sum():N0} gaps   ·   seconds",side+14,35,"Muted");
        double top=Math.Max(1,data.Intervals.Max());
        for(int i=0;i<20;i++)
        {
            double h=data.Intervals[i]*92/top;
            if(h>0)dc.DrawRoundedRectangle(B("Brand"),null,new Rect(side+15+i*8,158-h,6,h),2,2);
        }
        dc.DrawLine(new Pen(B("Edge"),1),new(side+13,159),new(side+181,159));
        Label(dc,"0",side+14,168,"Muted");
        Label(dc,$"{data.MaxSeconds:N1} s",side+59,168,"Muted",12,119,TextAlignment.Right);
    }
}

public sealed class NetworkPlot : ExplorePlot
{
    sealed record Target(Point P,double R,string Hint,string Token);
    readonly List<Target> targets=[];
    List<LinkStat> items=[];
    bool map;
    int maximum;
    string? focus,expanded;
    internal event Action<string>? Pivot;
    internal int Drawn=>targets.Count;
    static readonly Lazy<StreamGeometry> Land=new(ReadLand);
    static StreamGeometry ReadLand()
    {
        var path=new Uri("/NETRA;component/Resources/land.geojson",UriKind.Relative);
        using var source=System.Windows.Application.GetResourceStream(path).Stream;
        using var doc=JsonDocument.Parse(source);
        var result=new StreamGeometry();
        using(var pathData=result.Open())
        foreach(var polygon in doc.RootElement.GetProperty("features").EnumerateArray())
        foreach(var ring in polygon.GetProperty("geometry").GetProperty("coordinates").EnumerateArray())
        {
            bool first=true;
            foreach(var pair in ring.EnumerateArray())
            {
                Point point=new(pair[0].GetDouble()+180,90-pair[1].GetDouble());
                if(first)pathData.BeginFigure(point,true,true);
                else pathData.LineTo(point,true,false);
                first=false;
            }
        }
        result.Freeze();
        return result;
    }

    public NetworkPlot()
    {
        ClipToBounds=true;
        ToolTipService.SetInitialShowDelay(this,90);
        Target? Hit(Point point)=>targets.LastOrDefault(t=>(t.P-point).Length<=t.R+4);
        MouseMove+=(_,e)=>{
            var hit=Hit(e.GetPosition(this));
            ToolTip=hit?.Hint;Cursor=hit==null?Cursors.Arrow:Cursors.Hand;
        };
        MouseLeftButtonDown+=(_,e)=>{
            var hit=Hit(e.GetPosition(this));
            if(hit==null){focus=null;InvalidateVisual();return;}
            if(map || Keyboard.Modifiers.HasFlag(ModifierKeys.Control)){Pivot?.Invoke(hit.Token);return;}
            if(e.ClickCount==2)
            {
                expanded=focus=hit.Token;maximum=Math.Min(300,maximum+20);
                InvalidateVisual();
            }
            else {focus=hit.Token;InvalidateVisual();}
        };
    }
    internal void Update(List<LinkStat> rows,bool globe,int cap)
    {
        items=globe?rows.Where(x=>!x.Approximate).Concat(rows.Where(x=>x.Approximate)
            .GroupBy(x=>x.Country).Select(group=>group.First() with{
                Destination=group.Count()+" "+Loc.Pick("destinations","مقصد","وجهات"),Count=group.Sum(x=>x.Count),Bytes=group.Sum(x=>x.Bytes),
                Level=group.Max(x=>x.Level)})).OrderByDescending(x=>x.Bytes).ToList():rows;
        map=globe;maximum=cap;expanded=focus=null;InvalidateVisual();
    }
    protected override void OnRender(DrawingContext dc)
    {
        targets.Clear();
        double w=ActualWidth,h=ActualHeight;
        if(w<200 || h<80)return;
        Frame(dc,new Rect(0,0,w,h));
        if(map)DrawMap(dc,w,h);else DrawGraph(dc,w,h);
        if(targets.Count==0)
            Label(dc,map?"No mapped destinations. Check the time range and optional geolocation in Settings.":"No connections match these filters.",
                0,h*.5-10,"Ink",15,w,TextAlignment.Center);
    }
    void DrawMap(DrawingContext dc,double w,double h)
    {
        double scale=Math.Min((w-18)/360,(h-12)/180);
        double x0=w/2-180*scale,y0=h/2-90*scale;
        dc.PushTransform(new TranslateTransform(x0,y0));
        dc.PushTransform(new ScaleTransform(scale,scale));
        for(int x=0;x<=360;x+=30)dc.DrawLine(new Pen(B("Rule"),.25),new(x,0),new(x,180));
        for(int y=0;y<=180;y+=30)dc.DrawLine(new Pen(B("Rule"),.25),new(0,y),new(360,y));
        dc.DrawGeometry(B("Hover"),new Pen(B("Sky"),.25),Land.Value);
        dc.Pop();dc.Pop();
        double peak=Math.Max(1,items.Where(r=>r.Lat.HasValue && r.Lon.HasValue).Select(r=>r.Bytes).DefaultIfEmpty().Max());
        foreach(var r in items.Where(r=>r.Lat.HasValue && r.Lon.HasValue))
        {
            var center=new Point(w/2+r.Lon!.Value*scale,h/2-r.Lat!.Value*scale);
            double radius=3+9*Math.Sqrt(r.Bytes/peak);
            var brush=Risk(r.Level);
            dc.PushOpacity(.19);
            dc.DrawEllipse(brush,null,center,radius*1.7,radius*1.7);
            dc.Pop();
            dc.DrawEllipse(brush,new Pen(B("Panel"),1.25),center,radius,radius);
            if(r.Approximate)dc.DrawEllipse(null,new Pen(B("Sky"),1.2),center,radius+2,radius+2);
            string hint=r.Approximate?Loc.Pick("Approximate country position · ","موقعیت تقریبی کشور · ","موقع تقريبي للبلد · "):"";
            targets.Add(new(center,radius,$"{hint}{r.Destination}   ·   {r.Country}\n{r.Traffic}   ·   {r.Count} {Loc.Pick("flows","ارتباط","اتصالات")}   ·   {Loc.T(r.Risk)}",
                r.Approximate?"country:"+InvestigationQuery.Quote(r.Country!):r.Destination));
        }
    }

    void DrawGraph(DrawingContext dc,double w,double h)
    {
        var edges=GraphLayout.Top(items,maximum,expanded);
        if(edges.Count==0)return;
        double top=edges.Max(r=>Math.Max(1,r.Bytes));
        var left=edges.GroupBy(e=>e.Image).OrderByDescending(g=>g.Sum(e=>e.Bytes)).ToArray();
        var right=edges.GroupBy(e=>e.Destination).OrderByDescending(g=>g.Sum(e=>e.Bytes)).ToArray();
        // Pull related nodes toward the weighted centre of their neighbours
        // and redistribute them to keep adjacent labels separated.
        for(int pass=0;pass<4;pass++)
        {
            var lhs=left.Select((g,i)=>(g.Key,i)).ToDictionary(x=>x.Key,x=>x.i);
            double K(LinkStat link)=>Math.Sqrt(Math.Max(1,link.Bytes));
            right=right.OrderBy(g=>g.Sum(e=>lhs[e.Image]*K(e))/g.Sum(K)).ToArray();
            var rhs=right.Select((g,i)=>(g.Key,i)).ToDictionary(x=>x.Key,x=>x.i);
            left=left.OrderBy(g=>g.Sum(e=>rhs[e.Destination]*K(e))/g.Sum(K)).ToArray();
        }
        var locations=new Dictionary<string,Point>();
        double split=Math.Min(246,w*.28);
        void Layout(IEnumerable<string> keys,int count,double x)
        {
            int i=0;
            foreach(var id in keys)locations[id]=new(x,41+(h-62)*(i++ + .5)/count);
        }
        Layout(left.Select(g=>g.Key),left.Length,split);
        Layout(right.Select(g=>g.Key),right.Length,w-split);
        Label(dc,$"PROCESSES    /    {left.Length}",16,12,"Muted",11);
        Label(dc,$"PEERS    /    {right.Length}",w-205,12,"Muted",11,186,TextAlignment.Right);
        Label(dc,$"{edges.Count:N0} links    ·    {LinkStat.Size(edges.Sum(x=>x.Bytes))}",w*.3,11,"Secondary",12,w*.4,TextAlignment.Center);
        foreach(var e in edges.AsEnumerable().Reverse())
        {
            var a=locations[e.Image];var b=locations[e.Destination];
            var curve=new StreamGeometry();
            using(var g=curve.Open())
            {
                g.BeginFigure(a,false,false);
                g.BezierTo(new(w*.53,a.Y),new(w*.47,b.Y),b,true,false);
            }
            bool selected=focus==null||focus==e.Image||focus==e.Destination;
            dc.PushOpacity(selected ? .68 : .07);
            dc.DrawGeometry(null,new Pen(Risk(e.Level),1+7*Math.Sqrt(e.Bytes/top)),curve);
            dc.Pop();
        }
        void Nodes(IGrouping<string,LinkStat>[] groups,bool process)
        {
            double last=-100;
            foreach(var g in groups)
            {
                var point=locations[g.Key];
                double radius=Math.Clamp((h-62)/groups.Length*.26,2,9);
                bool highlight=focus==g.Key;
                string label=process?g.First().Application:g.Key;
                string amount=LinkStat.Size(g.Sum(r=>r.Bytes));
                Brush brush=B(process?"Accent":"Violet");
                var outline=new Pen(B("Panel"),1.25);
                if(highlight)dc.DrawEllipse(B("Active"),new Pen(B("Accent"),1),point,radius+5,radius+5);
                if(process)dc.DrawEllipse(brush,outline,point,radius,radius);
                else dc.DrawRoundedRectangle(brush,outline,new Rect(point.X-radius,point.Y-radius,radius*2,radius*2),3,3);
                if(highlight || point.Y-last>=18)
                {
                    bool roomy=(h-62)/groups.Length>=43;
                    double x=process?13:point.X+20;
                    var align=process?TextAlignment.Right:TextAlignment.Left;
                    Label(dc,label,x,point.Y-(roomy?17:9),"Ink",13,split-32,align);
                    if(roomy)Label(dc,amount,x,point.Y+2,"Muted",11,split-32,align);
                    last=point.Y;
                }
                targets.Add(new(point,radius,$"{g.Key}\n{amount}   ·   {g.Sum(x=>x.Count):N0} flows\nDouble-click to expand   ·   Ctrl+click for timeline",g.Key));
            }
        }
        Nodes(left,true);Nodes(right,false);
    }
}
