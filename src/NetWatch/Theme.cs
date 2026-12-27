using System.Windows;
using System.Windows.Media;
using Color = System.Windows.Media.Color;
using Application = System.Windows.Application;
using Pen = System.Windows.Media.Pen;
using Brush = System.Windows.Media.Brush;

namespace NetWatch;

internal sealed record Palette(string Id, string English, string Persian, string Arabic, string Background,
    string Panel, string Elevated, string Accent, string Sky, string Violet, string Glow, string Halo)
{
    internal string Title => Loc.Pick(English, Persian, Arabic);
    internal bool Light => Id == "day";
}

internal static class Theme
{
    internal static readonly Palette[] All =
    [
        new("atlas", "Atlas", "اطلس", "أطلس", "#05070B", "#0B101B", "#141E30", "#44E4CA", "#70ADFF", "#B3ABFF", "#34357C", "#0B687E"),
        new("night", "Midnight", "نیمه‌شب", "منتصف الليل", "#091329", "#122039", "#26354D", "#58E5D2", "#69BEFF", "#AE9AFF", "#5843BA", "#227891"),
        new("day", "Porcelain", "سپید", "اللؤلؤ", "#E6F1FB", "#F8FCFF", "#E5EFF9", "#007669", "#106AB9", "#6852C5", "#B0ABFA", "#75E6D3"),
        new("crimson", "Black Cherry", "مشکی و قرمز", "أسود وأحمر", "#070709", "#171115", "#2B1C24", "#FF5268", "#FFAF80", "#DB94FF", "#A30030", "#631624"),
        new("terminal", "Terminal", "ترمینال سبز", "الطرفية الخضراء", "#030B09", "#0B1916", "#122921", "#64FA8B", "#46D9CA", "#BEF472", "#006239", "#175631"),
        new("ops", "SOC Carbon", "اتاق عملیات", "غرفة العمليات", "#080D13", "#101820", "#1C2734", "#74C8FF", "#55E2F0", "#ADB6FF", "#233447", "#174669"),
        new("nebula", "Supernova", "ابرنواختر", "المستعر", "#0F0721", "#1D1037", "#352456", "#D396FF", "#54DDFF", "#FF92C7", "#8B22DC", "#1450BC")
    ];

    internal static Palette Resolve(string? id) => All.FirstOrDefault(x => x.Id == id) ?? All[0];
    internal static void Apply(bool dark) => Apply(dark ? "night" : "day");
    // A single frozen vector surface, reused by every dialog. No animation or layout timers.
    internal static DrawingBrush AtlasSurface()
    {
        const double width = 1536, height = 960;
        var drawing = new DrawingGroup();
        using (var dc = drawing.Open())
        {
            var bounds = new Rect(0, 0, width, height);
            dc.DrawRectangle(new SolidColorBrush(Parse("#05070B")), null, bounds);
            void Light(string hex, double x, double y, double rx, double ry)
            {
                var point = new System.Windows.Point(x,y);
                var color = Parse(hex);
                var light = new RadialGradientBrush(color, Color.FromArgb(0, color.R, color.G, color.B))
                    { Center = point, GradientOrigin = point, RadiusX = rx, RadiusY = ry };
                dc.DrawRectangle(light, null, bounds);
            }
            Light("#E0152D66", .51, .01, .46, .54);
            Light("#651E2051", .93, .38, .32, .56);
            Light("#60043042", .05, .50, .33, .50);
            var gridInk = new LinearGradientBrush(Parse("#17A9C6FF"), Parse("#00A9C6FF"), 90)
            {
                MappingMode = BrushMappingMode.Absolute, StartPoint = new(0,0), EndPoint = new(0,height)
            };
            var fine = new Pen(gridInk, 1);
            for (double x = 0.5; x < width; x += 64)
                dc.DrawLine(fine, new(x,0), new(x,height));
            for (double y = 0.5; y < height; y += 64)
            {
                byte alpha = (byte)(18 * (1 - y / height));
                dc.DrawLine(new Pen(new SolidColorBrush(Color.FromArgb(alpha,169,198,255)), 1), new(0,y), new(width,y));
            }
            dc.DrawRectangle(new LinearGradientBrush(Parse("#086785"), Parse("#183A69"), 0), null, new Rect(0,0,width,2));
        }
        var brush = new DrawingBrush(drawing) { Stretch = Stretch.Fill };
        brush.Freeze();
        return brush;
    }

    private static Color Parse(string hex) => (Color)System.Windows.Media.ColorConverter.ConvertFromString(hex);
    internal static void Apply(string? id)
    {
        Controls.GridSizing.Install();
        var p = Resolve(id);
        var resources = Application.Current.Resources;
        bool light = p.Light;
        bool atlas = p.Id == "atlas";
        Color Tone(string hex, byte opacity = 255)
        {
            var c = Parse(hex);
            return Color.FromArgb(opacity, c.R, c.G, c.B);
        }
        void Put(string name, Brush brush)
        {
            brush.Freeze();
            resources[name] = brush;
        }
        void Solid(string name, string hex, byte alpha = 255) =>
            Put(name, new SolidColorBrush(Tone(hex, alpha)));
        Solid("Ink", light ? "#0F2040" : "#F4F7FD");
        Solid("Secondary", light ? "#394F6B" : "#CBD6E5");
        Solid("Muted", light ? "#50647E" : "#A1B3C9");
        Solid("Accent", p.Accent);
        Solid("Sky", p.Sky);
        Solid("Violet", p.Violet);
        Solid("Rose", light ? "#B11943" : "#FF8999");
        Solid("Orange", light ? "#AB4100" : "#FFA16B");
        Solid("Amber", light ? "#995200" : "#FFCB78");
        Solid("Input", light ? "#FFFFFF" : p.Background, 178);
        Solid("Header", p.Elevated);
        Solid("Edge", light ? "#506C94" : p.Sky, 56);
        Solid("Rule", light ? "#54759D" : p.Sky, 30);
        Solid("Hover", p.Sky, 29);
        Solid("Active", p.Accent, 45);
        Solid("Alternate", p.Sky, 8);
        Solid("NavBrush", light ? "#F8FCFF" : p.Background, 203);
        Solid("Panel", p.Panel);
        Solid("CanvasBrush", p.Background);
        Solid("ButtonInk", atlas ? "#FFFFFF" : "#061C29");
        Put("GlassBrush", new LinearGradientBrush(Tone(p.Panel, 175), Tone(p.Panel, 232), 65));
        string[] tints = [p.Accent, p.Violet, p.Sky, light ? "#FF7EB8" : "#FF668E"];
        for (int i = 0; i < tints.Length; ++i)
            Put("Card" + i, new LinearGradientBrush(Tone(tints[i], light ? (byte)31 : (byte)58), Tone(p.Panel, 212), 65));
        if (atlas)
        {
            Put("Wash", AtlasSurface());
            Put("CanvasBrush", (Brush)resources["Wash"]);
            Solid("Glow", p.Glow, 0);
            Solid("Halo", p.Halo, 0);
            Solid("Edge", "#C6DCFF", 39);
            Solid("Rule", "#A9BDDF", 30);
            Solid("NavBrush", "#060A12", 200);
            Solid("Input", "#12151B", 232);
            Solid("Active", "#3570EA", 48);
            Solid("Hover", "#739FE5", 29);
            Solid("Alternate", "#C4DDFD", 6);
            Put("GlassBrush", new LinearGradientBrush(Tone("#101722", 183), Tone("#080B12", 225), 75));
            Put("Brand", new LinearGradientBrush(Tone("#366DE6"), Tone("#1F55D3"), 90));
            for (int i = 0; i < tints.Length; ++i)
                Put("Card" + i, new LinearGradientBrush(Tone(tints[i], 32), Tone("#090E18", 220), 65));
            return;
        }
        Put("Brand", new LinearGradientBrush(Tone(light ? "#5EE9D8" : p.Accent), Tone(light ? "#6CCFFD" : p.Sky), 25));
        Put("Wash", new LinearGradientBrush
        {
            StartPoint = new(0,0), EndPoint = new(1,1),
            GradientStops = { new(Tone(p.Panel), 0), new(Tone(p.Background), .48), new(Tone(p.Panel), 1) }
        });
        Put("Halo", new RadialGradientBrush(Tone(p.Halo, 134), Tone(p.Halo, 0)));
        Put("Glow", new RadialGradientBrush(Tone(p.Glow, 128), Tone(p.Glow, 0)));
    }
}
