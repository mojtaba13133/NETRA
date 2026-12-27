using System.Windows;
using System.Windows.Media;
using NetWatch.Models;
using Point = System.Windows.Point;
using Pen = System.Windows.Media.Pen;
using Size = System.Windows.Size;

namespace NetWatch.Controls;

public sealed class PieChart : Chart
{
    private static readonly string[] Tones = ["Accent", "Violet", "Sky", "Amber", "Rose", "Muted"];
    private IReadOnlyList<PieSlice> _items = [];
    public bool Ranked { get; set; }
    public void SetData(IReadOnlyList<PieSlice> items)
    {
        _items = items;
        ToolTip = items.Count == 0 ? null : string.Join("\n", items.Select(s => $"{s.Label}    {Bytes(s.Value)}"));
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w < 90 || h < 50) return;
        dc.DrawRectangle(System.Windows.Media.Brushes.Transparent, null, new Rect(0,0,w,h));
        long total = _items.Sum(i => i.Value);
        if (total <= 0) { Empty(dc); return; }
        bool bars = Ranked || w < 290;
        double radius = Math.Min(h * .42, w * .193);
        double cx = radius * 1.18, cy = h / 2, angle = -Math.PI / 2;
        Point At(double a) => new(cx + radius * Math.Cos(a), cy + radius * Math.Sin(a));
        double left = bars ? 0 : cx * 2 + 18;
        double row = Math.Min(h / _items.Count, bars ? 45 : 35);
        if (!bars)
        {
            Label(dc, Bytes(total),cx,cy-8,"Ink",radius < 70 ? 12 : 15,.5,bold:true);
            Label(dc, "Total",cx,cy+12,align:.5);
        }
        for (int i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            double fraction = item.Value / (double)total;
            var brush = Paint(Tones[i % Tones.Length]);
            var sweep = 2 * Math.PI * fraction;
            double y = (h - _items.Count * row)/2 + row*(i+.5);
            if (bars)
            {
                y -= 6;
                dc.DrawRoundedRectangle(Paint("Edge"),null,new Rect(0,y+12,w,6),3,3);
                dc.DrawRoundedRectangle(brush,null,new Rect(0,y+12,Math.Max(2,w*fraction),6),3,3);
            }
            else
            {
                double gap = _items.Count > 1 ? Math.Min(.036,sweep*.16) : .00001;
                var arc = new StreamGeometry();
                using (var ctx = arc.Open())
                {
                    ctx.BeginFigure(At(angle),false,false);
                    ctx.ArcTo(At(angle+sweep-gap),new Size(radius,radius),0,
                        sweep-gap > Math.PI,SweepDirection.Clockwise,true,false);
                }
                dc.DrawGeometry(null,new Pen(brush, radius*.24),arc);
                angle += sweep;
            }
            dc.DrawEllipse(brush,null,new(left+4,y),4,4);
            Label(dc,item.Label,left+16,y,"Secondary",12,width:Math.Max(20,w-left-71));
            Label(dc,fraction is > 0 and < .001 ? "<0.1%" : $"{fraction:0.#%}",w-1,y,"Ink",12,1,bold:true);
        }
    }
}
