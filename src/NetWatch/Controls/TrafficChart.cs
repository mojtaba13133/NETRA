using System.Windows;
using System.Windows.Media;
using NetWatch.Models;
using Pen = System.Windows.Media.Pen;
using Point = System.Windows.Point;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;

namespace NetWatch.Controls;

public enum PlotStyle { Area, Line, Bars }

public sealed class TrafficChart : Chart
{
    private IReadOnlyList<TrafficPoint> _points = [];
    private DateTime _start, _end;
    private Point? _mouse;
    private DateTime _firstMinute;
    private (double Left, double Right, double Top, double Bottom, int Count, int Minutes)? _plot;
    public event Action<DateTime, DateTime>? RangeSelected;
    public PlotStyle Mode { get; set; }
    public string? Spark { get; set; }
    public bool Legend { get; set; } = true;
    public bool Hourly { get; private set; }

    public TrafficChart()
    {
        MouseMove += (_, e) => { _mouse = e.GetPosition(this); InvalidateVisual(); };
        MouseLeave += (_, _) => { _mouse = null; InvalidateVisual(); };
        MouseLeftButtonUp += (_, e) =>
        {
            var m = e.GetPosition(this);
            if (_plot is not { } p || m.X < p.Left || m.X > p.Right || m.Y < p.Top || m.Y > p.Bottom) return;
            int i = Index(m.X, p.Left, p.Right, p.Count);
            var start = _start.AddMinutes(i * (double)p.Minutes);
            var end = start.AddMinutes(p.Minutes - 1);
            RangeSelected?.Invoke(start < _firstMinute ? _firstMinute : start, end > _end ? _end : end);
        };
    }

    private int Index(double x, double left, double right, int count) =>
        Math.Clamp((int)Math.Round((x-left)/(right-left)*(Mode == PlotStyle.Bars ? count : count-1)
            - (Mode == PlotStyle.Bars ? .5 : 0)),0,count-1);

    public void SetData(IReadOnlyList<TrafficPoint>? points, DateTime? axisStart = null, DateTime? axisEnd = null,
        bool hourly = false)
    {
        _points = points ?? [];
        Hourly = hourly;
        _start = axisStart ?? _points.FirstOrDefault()?.Time ?? DateTime.Today;
        _firstMinute = _start;
        _end = axisEnd ?? _points.LastOrDefault()?.Time ?? _start;
        if (hourly) _start = _start.Date.AddHours(_start.Hour);
        if (_end < _start) _end = _start;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        _plot = null;
        bool tiny = Spark != null;
        double w = ActualWidth, h = ActualHeight;
        if (w < 10 || h < 10) return;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0,0,w,h));
        double left = tiny ? 2 : 65, top = tiny ? 4 : Legend ? 36 : 13;
        double bottom = h - (tiny ? 3 : 26), right = w - (tiny ? 3 : 12);
        double width = right - left, height = bottom - top;
        if (width < 10 || height < 10) return;
        if (Legend && !tiny)
        {
            dc.DrawEllipse(Paint("Accent"), null, new(7,10), 4,4);
            Label(dc, "Received", 18,10, "Secondary",12);
            dc.DrawEllipse(Paint("Violet"), null, new(91,10), 4,4);
            Label(dc, "Sent", 102,10, "Secondary",12);
        }
        if (_points.Count == 0)
        {
            if (!tiny) Empty(dc);
            return;
        }

        // Sum into equal time bins, including zeroes for missing minutes.
        int step = Hourly ? 60 : 1;
        int span = (int)(_end - _start).TotalMinutes / step + 1;
        int capacity = Math.Max(2, (int)(width / (Mode == PlotStyle.Bars ? 12 : tiny ? 3 : 4)));
        int group = (int)Math.Ceiling(span / (double)capacity);
        if (Legend && !tiny && right > 212)
            Label(dc, Hourly ? $"{group} h" : $"{group} min", right,10,align:1);
        int n = (span + group - 1) / group;
        _plot = (left,right,top,bottom,n,group*step);
        var down = new long[n];
        var up = new long[n];
        foreach (var p in _points)
        {
            int index = (int)(p.Time - _start).TotalMinutes / step / group;
            if (index < 0 || index >= n) continue;
            down[index] += p.BytesReceived;
            up[index] += p.BytesSent;
        }
        long peak = Spark switch { "Accent" => down.Max(), "Violet" => up.Max(), _ => Math.Max(down.Max(),up.Max()) };
        double max = Math.Max(1,peak) * 1.08;
        bool bars = Mode == PlotStyle.Bars;
        double X(int i) => left + width * (bars || n == 1 ? (i + .5) / n : i / (double)(n - 1));
        double Y(long bytes) => bottom - height * (bytes / max);
        DateTime Time(int i) => _start.AddMinutes((double)i * group * step);
        if (!tiny)
        {
            int ticks = height < 130 ? 2 : 4;
            var grid = new Pen(Paint("Edge"), 1) { DashStyle = new DashStyle([3,5], 0) };
            for (int j = 0; j <= ticks; j++)
            {
                double y = bottom - j * height / ticks;
                dc.DrawLine(grid, new(left,y), new(right,y));
                Label(dc, Bytes((long)(max * j / ticks)), left-9, y, align:1);
            }
            int labels = Math.Min(n-1, Math.Max(1,(int)(width / (span*step >= 1440 ? 108 : 76))));
            for (int j = 0; j <= labels; j++)
            {
                int i = labels == 0 ? 0 : (int)Math.Round(j * (n - 1d) / labels);
                string format = span * step >= 1440 ? "MMM d HH:mm" : "HH:mm";
                Label(dc, Time(i).ToString(format), X(i), bottom + 16, align: labels == 0 ? .5 : j == 0 ? 0 : j == labels ? 1 : .5);
            }
        }

        void Draw(long[] values, string tone)
        {
            var brush = Paint(tone);
            if (bars)
            {
                double bw = Math.Min(18,width / n * .36);
                for (int i = 0; i < n; i++)
                {
                    if (values[i] == 0) continue;
                    double y = Math.Min(bottom - 1,Y(values[i]));
                    dc.DrawRoundedRectangle(brush,null,new(X(i)+(tone=="Accent" ? -bw-1 : 1), y,bw,bottom-y),3,3);
                }
                return;
            }
            var trace = new StreamGeometry();
            using (var ctx = trace.Open())
            {
                ctx.BeginFigure(new(X(0),bottom),true,false);
                ctx.LineTo(new(X(0),Y(values[0])),false,false);
                for (int i = 1; i < n; i++)
                {
                    var mid = (X(i-1) + X(i)) / 2;
                    ctx.BezierTo(new(mid,Y(values[i-1])),new(mid,Y(values[i])),new(X(i),Y(values[i])),true,true);
                }
                ctx.LineTo(new(X(n-1),bottom),false,false);
            }
            Color c = brush.Color;
            var fill = new LinearGradientBrush(Color.FromArgb(95,c.R,c.G,c.B),Color.FromArgb(4,c.R,c.G,c.B),90);
            dc.DrawGeometry(Mode == PlotStyle.Area ? fill : null, new Pen(brush,tiny ? 1.6 : 2.3),trace);
            int last = Array.FindLastIndex(values,v=>v>0);
            if (last >= 0)
            {
                var point = new Point(X(last),Y(values[last]));
                dc.DrawEllipse(new SolidColorBrush(Color.FromArgb(50,c.R,c.G,c.B)),null,point,6,6);
                dc.DrawEllipse(brush,null,point,2.7,2.7);
            }
        }
        if (Spark != "Violet") Draw(down, "Accent");
        if (Spark != "Accent") Draw(up, "Violet");
        if (!tiny && _mouse is Point m && m.X >= left && m.X <= right && m.Y <= bottom && width > 190)
        {
            int i = Index(m.X,left,right,n);
            dc.DrawLine(new Pen(Paint("Muted"),1), new(X(i),top), new(X(i),bottom));
            double x = Math.Clamp(X(i)+195 > w ? X(i)-191 : X(i)+9, 0, w-182), y = Math.Max(0,top-5);
            dc.DrawRoundedRectangle(Paint("Panel"),new Pen(Paint("Edge"),1),new(x,y,182,74),10,10);
            var binStart = Time(i) < _firstMinute ? _firstMinute : Time(i);
            var binEnd = Time(i).AddMinutes(group*step-1);
            if (binEnd > _end) binEnd = _end;
            Label(dc, $"{binStart:MMM d HH:mm}  ·  {(int)(binEnd-binStart).TotalMinutes+1} min", x+11,y+15,"Ink",12);
            Label(dc, "Received   " + Bytes(down[i]),x+11,y+37,"Accent",12);
            Label(dc, "Sent          " + Bytes(up[i]),x+11,y+56,"Violet",12);
        }
    }
}
