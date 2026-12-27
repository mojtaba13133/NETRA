using System.Windows;
using System.Windows.Media;
using NetWatch.Models;

namespace NetWatch.Controls;

public sealed class ActivityHeatmap : Chart
{
    private readonly long[,] _totals = new long[7,24];
    private DateTime _first, _end;
    public event Action<DateTime, DateTime>? RangeSelected;
    public ActivityHeatmap()
    {
        Cursor = System.Windows.Input.Cursors.Hand;
        MouseLeftButtonUp += (_, e) =>
        {
            var p = e.GetPosition(this);
            int day = (int)Math.Floor((p.Y-24)*7/(ActualHeight-24));
            int hour = (int)Math.Floor((p.X-76)*24/(ActualWidth-76));
            if (day is < 0 or >= 7 || hour is < 0 or >= 24) return;
            var start = _first.AddDays(day).AddHours(hour);
            if (start <= _end) RangeSelected?.Invoke(start, start.AddMinutes(59) < _end ? start.AddMinutes(59) : _end);
        };
        MouseMove += (_, e) =>
        {
            var p = e.GetPosition(this);
            int day = (int)Math.Floor((p.Y-24)*7/(ActualHeight-24));
            int hour = (int)Math.Floor((p.X-76)*24/(ActualWidth-76));
            if (day is < 0 or >= 7 || hour is < 0 or >= 24) { ToolTip = null; return; }
            var date = _first.AddDays(day).AddHours(hour);
            ToolTip = $"{date:ddd, MMM d · HH:mm}    " + (date > _end ? "Outside range" : Bytes(_totals[day,hour]));
        };
    }

    public void SetData(IReadOnlyList<TrafficPoint> series, DateTime end)
    {
        _end = end;
        _first = end.Date.AddDays(-6);
        Array.Clear(_totals);
        foreach (var p in series)
        {
            var day = (p.Time.Date - _first).Days;
            if (day is >= 0 and < 7 && p.Time <= end) _totals[day,p.Time.Hour] += p.BytesSent + p.BytesReceived;
        }
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        if (ActualWidth < 250 || ActualHeight < 110) return;
        double dx = (ActualWidth-76)/24, dy = (ActualHeight-24)/7;
        double max = Math.Max(1,_totals.Cast<long>().Max());
        for (int h = 0; h < 24; h++)
            if (dx >= 25 || h%2 == 0) Label(dc,$"{h:00}",76+dx*(h+.5),9,align:.5);
        for (int d = 0; d < 7; d++)
        {
            var date = _first.AddDays(d);
            Label(dc,date.ToString("ddd  MM/dd"),0,24+dy*(d+.5),"Secondary");
            for (int h = 0; h < 24; h++)
            {
                double level = Math.Pow(_totals[d,h]/max,.4);
                var color = level > 0 ? Paint("Accent") : Paint("Edge");
                dc.PushOpacity(date.AddHours(h) > _end ? .18 : level > 0 ? .14 + .86*level : .55);
                dc.DrawRoundedRectangle(color,null,new Rect(78+h*dx,26+d*dy,dx-4,dy-4),4,4);
                dc.Pop();
            }
        }
    }
}
