using System.Globalization;
using System.Windows;
using System.Windows.Media;
using Brush = System.Windows.Media.Brush;
using Point = System.Windows.Point;
using NetWatch.Converters;

namespace NetWatch.Controls;

public abstract class Chart : FrameworkElement
{
    protected Chart()
    {
        FlowDirection = System.Windows.FlowDirection.LeftToRight;
        ClipToBounds = true;
        System.Windows.Controls.ToolTipService.SetInitialShowDelay(this, 80);
        System.Windows.Controls.ToolTipService.SetShowDuration(this, 45000);
    }

    protected SolidColorBrush Paint(string name) => (SolidColorBrush)FindResource(name);
    protected static string Bytes(long bytes) => (string)new BytesToHumanConverter().Convert(bytes, typeof(string), null, CultureInfo.InvariantCulture);
    protected void Label(DrawingContext dc, string text, double x, double y, string tone = "Muted",
        double size = 11, double align = 0, double width = 0, bool bold = false)
    {
        var type = new Typeface(Loc.Font, FontStyles.Normal,
            bold ? FontWeights.SemiBold : FontWeights.Normal, FontStretches.Normal);
        var label = new FormattedText(Loc.T(text), CultureInfo.InvariantCulture, System.Windows.FlowDirection.LeftToRight,
            type, size, Paint(tone), VisualTreeHelper.GetDpi(this).PixelsPerDip)
        { MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis };
        if (width > 0) label.MaxTextWidth = width;
        dc.DrawText(label, new Point(x - align * label.Width, y - label.Height / 2));
    }

    protected void Empty(DrawingContext dc, string message = "No traffic in this range")
        => Label(dc, message, ActualWidth / 2, ActualHeight / 2, size: 13, align: .5);
}
