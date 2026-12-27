using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using Brush = System.Windows.Media.Brush;
using Button = System.Windows.Controls.Button;
using Color = System.Windows.Media.Color;
using Border = System.Windows.Controls.Border;
using FlowDirection = System.Windows.FlowDirection;
using Path = System.Windows.Shapes.Path;
using static NetWatch.Loc;

namespace NetWatch.Controls;

/// <summary>Theme changes preview on the live dashboard. Closing without Apply restores the selection.</summary>
internal sealed class ThemeWindow : Window
{
    private readonly MainWindow host;
    private readonly string original;
    private readonly Dictionary<string, Button> buttons = new();
    private string selected;
    private bool committed;
    internal Button ApplyButton { get; }

    internal ThemeWindow(MainWindow owner, string current)
    {
        host = owner;
        Owner = owner;
        selected = original = current;
        Style = (Style)FindResource("Shell");
        Title = Pick("Appearance", "انتخاب تم", "اختيار المظهر");
        Icon = AppIcon.Image;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Width = Math.Min(820, SystemParameters.WorkArea.Width);
        Height = Math.Min(678, SystemParameters.WorkArea.Height);
        MinWidth = 540;
        MinHeight = 370;

        var root = new DockPanel { Margin = new Thickness(22) };
        var surface = new Grid();
        surface.SetResourceReference(System.Windows.Controls.Panel.BackgroundProperty, "Wash");
        surface.Children.Add(root);
        Content = surface;

        var head = new StackPanel { Margin = new Thickness(5, 0, 5, 14) };
        head.Children.Add(new TextBlock { Text = Title, FontSize = 25, FontWeight = FontWeights.SemiBold });
        head.Children.Add(new TextBlock
        {
            Text = Pick("Select a palette to preview it on the dashboard. Apply to remember it.",
                "روی یک تم بزنید تا آن را روی داشبورد ببینید. با «ذخیره» همین تم برای دفعهٔ بعد هم می‌ماند.",
                "اختر مظهرًا لمعاينته على اللوحة. اضغط حفظ لاستخدامه في المرة القادمة."),
            Style = (Style)FindResource("Hint"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0)
        });
        DockPanel.SetDock(head, Dock.Top);
        root.Children.Add(head);
        var actions = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal,
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(6, 14, 6, 0) };
        var cancel = new Button { Content = T("Cancel"), IsCancel = true, MinWidth = 90, Margin = new Thickness(8,0,8,0) };
        cancel.Click += (_, _) => Close();
        ApplyButton = new Button { Content = Pick("Apply", "ذخیره", "حفظ"),
            Style = (Style)FindResource("Primary"), MinWidth = 104, IsDefault = true };
        ApplyButton.Click += (_, _) =>
        {
            host.SelectPalette(selected, true);
            committed = true;
            Close();
        };
        actions.Children.Add(cancel);
        actions.Children.Add(ApplyButton);
        DockPanel.SetDock(actions, Dock.Bottom);
        root.Children.Add(actions);
        var list = new StackPanel();
        var grid = new UniformGrid { Columns = 3 };
        foreach (var palette in Theme.All)
        {
            var tile = new Button
            {
                Padding = new Thickness(5), Margin = new Thickness(5), BorderThickness = new Thickness(2),
                Background = Paint(palette.Panel), Content = Preview(palette),
                HorizontalContentAlignment = System.Windows.HorizontalAlignment.Stretch
            };
            System.Windows.Automation.AutomationProperties.SetName(tile, palette.Title);
            tile.Click += (_, _) => Choose(palette.Id);
            buttons.Add(palette.Id, tile);
            if (palette.Id == "atlas")
            {
                var preview = (StackPanel)tile.Content;
                preview.Orientation = System.Windows.Controls.Orientation.Horizontal;
                preview.HorizontalAlignment = System.Windows.HorizontalAlignment.Center;
                preview.Children[1].SetValue(FrameworkElement.MarginProperty, new Thickness(18, 0, 18, 0));
                preview.Children[1].SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
                preview.Children.Add(new TextBlock
                {
                    Foreground = Paint(palette.Sky), FontSize = 13, MaxWidth = 260, TextWrapping = TextWrapping.Wrap,
                    VerticalAlignment = VerticalAlignment.Center,
                    Text = Pick("Blue glow · grid · destination search", "پس‌زمینهٔ شبکه‌ای، نور آبی و جست‌وجوی مقصد", "شبكة مضيئة بالأزرق وبحث عن الوجهات")
                });
                list.Children.Add(tile);
            }
            else grid.Children.Add(tile);
        }
        list.Children.Add(grid);
        root.Children.Add(new ScrollViewer { Content = list, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Mark();
        Closed += (_, _) => { if (!committed) host.SelectPalette(original, false); };
    }

    internal void Choose(string id)
    {
        selected = Theme.Resolve(id).Id;
        Mark();
        host.SelectPalette(selected, false);
    }

    private void Mark()
    {
        foreach (var (id, tile) in buttons)
        {
            tile.BorderBrush = Paint(id == selected ? Theme.Resolve(id).Accent : "#434A61");
            ((StackPanel)tile.Content).Children[1].Opacity = id == selected ? 1 : .82;
        }
    }

    private static Color Parse(string value) => (Color)System.Windows.Media.ColorConverter.ConvertFromString(value);
    private static Brush Paint(string value) => new SolidColorBrush(Parse(value));

    private static StackPanel Preview(Palette p)
    {
        var stack = new StackPanel();
        var area = new Canvas { Width = 210, Height = 108, FlowDirection = FlowDirection.LeftToRight,
            Background = p.Id == "atlas" ? Theme.AtlasSurface() : new LinearGradientBrush(Parse(p.Background), Parse(p.Panel), 45) };
        void Box(double x, double y, double w, double h, string color)
        {
            var rect = new Border { Width = w, Height = h, Background = Paint(color), CornerRadius = new CornerRadius(3) };
            Canvas.SetLeft(rect, x);
            Canvas.SetTop(rect, y);
            area.Children.Add(rect);
        }
        Box(8, 8, 31, 92, p.Elevated);
        Box(15, 17, 16, 5, p.Accent);
        for (int i = 0; i < 4; i++) Box(15, 34 + i * 13, 16, 2, i == 1 ? p.Sky : p.Panel);
        var colors = new[] { p.Accent, p.Sky, p.Violet };
        for (int i = 0; i < 3; i++)
        {
            Box(47 + 52*i, 8, 48, 25, p.Elevated);
            Box(54 + 52*i, 16, 18 + i*6, 5, colors[i]);
        }
        for (int i = 0; i < 4; i++) Box(48, 49+i*16, 151, 1, p.Elevated);
        const string curve = "M 48,89 L 63,81 75,85 89,56 103,68 116,63 126,72 140,47 153,59 167,48 182,65 198,45";
        area.Children.Add(new Path { Data = Geometry.Parse(curve+" L 198,98 48,98 Z"),
            Fill = new LinearGradientBrush(Parse(p.Accent), Colors.Transparent, 90), Opacity = .32 });
        area.Children.Add(new Path { Data = Geometry.Parse(curve), Stroke = Paint(p.Accent), StrokeThickness = 2.4 });
        area.Children.Add(new Path { Data = Geometry.Parse("M 48,92 L 68,84 84,93 103,76 123,88 140,78 161,85 175,74 198,81"),
            Stroke = Paint(p.Sky), StrokeThickness = 1.8 });
        stack.Children.Add(new Viewbox { Child = area, Stretch = Stretch.Uniform, MaxHeight = 108 });
        stack.Children.Add(new TextBlock { Text = p.Title, FontWeight = FontWeights.SemiBold, FontSize = 15,
            TextAlignment = TextAlignment.Center, Margin = new Thickness(0, 8, 0, 3),
            Foreground = Paint(p.Light ? "#102042" : "#F2F6FF") });
        return stack;
    }
}
