using System.Windows;
using System.Windows.Controls;
using ImageSource = System.Windows.Media.ImageSource;
using Brush = System.Windows.Media.Brush;
using Button = System.Windows.Controls.Button;
using FlowDirection = System.Windows.FlowDirection;
using HorizontalAlignment = System.Windows.HorizontalAlignment;
using Image = System.Windows.Controls.Image;
using static NetWatch.Loc;

namespace NetWatch.Controls;

/// <summary>Show the same destination-first explanation on first launch and the first page of Help.</summary>
internal sealed class PurposeWindow : Window
{
    internal Lesson Introduction { get; private set; } = Welcome();
    internal System.Windows.Controls.ComboBox Languages { get; private set; } = null!;
    private static Lesson Welcome() => Lesson.All.Single(x => x.Key == "welcome" && x.Locale == Code);

    internal PurposeWindow()
    {
        Style = (Style)FindResource("Shell");
        Icon = AppIcon.Image;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Width = Math.Min(984, SystemParameters.WorkArea.Width);
        Height = Math.Min(832, SystemParameters.WorkArea.Height);
        MinWidth = 544;
        MinHeight = 360;
        Render();
    }

    private void Render()
    {
        Introduction = Welcome();
        Title = "NETRA   ·   " + Introduction.Title;
        FontFamily = Loc.Font;
        FlowDirection = Rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;

        var root = new DockPanel { Background = Paint("Wash") };
        Content = root;
        var footer = new DockPanel { Margin = new Thickness(30, 14, 30, 20) };
        var next = new Button
        {
            Style = (Style)FindResource("Primary"),
            Content = Pick("Continue", "ادامه", "متابعة"), MinWidth = 130, Height = 42, IsDefault = true
        };
        next.Click += (_, _) => DialogResult = true;
        DockPanel.SetDock(next, Dock.Right);
        footer.Children.Add(next);
        var note = Line(Pick("Read this again in Help · F1", "این صفحه همیشه در ابتدای راهنما در دسترس است. کلید F1 را بزنید.",
            "يمكنك العودة إلى هذه الصفحة في بداية الدليل عبر F1."), 14, "Muted");
        note.VerticalAlignment = VerticalAlignment.Center;
        footer.Children.Add(note);
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(footer);

        var body = new StackPanel { Margin = new Thickness(32, 24, 32, 0) };
        root.Children.Add(new ScrollViewer
        {
            Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        });
        var masthead = new Grid();
        body.Children.Add(masthead);
        masthead.Children.Add(new Image
        {
            Width = 172, Height = 52, HorizontalAlignment = HorizontalAlignment.Center,
            FlowDirection = FlowDirection.LeftToRight,
            Source = (ImageSource)FindResource("NetraLogo")
        });
        // A new profile can continue in English without a separate language prompt.
        Languages = new System.Windows.Controls.ComboBox
        {
            ItemsSource = Names, SelectedIndex = Loc.Index, FontFamily = Persian,
            Height = 36, Width = 136, Padding = new Thickness(12, 6, 12, 6),
            HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center,
            FlowDirection = FlowDirection.LeftToRight
        };
        System.Windows.Automation.AutomationProperties.SetName(Languages, Pick("Language", "زبان", "اللغة"));
        Languages.SelectionChanged += (_, _) =>
        {
            int choice = Languages.SelectedIndex;
            if (choice < 0 || choice == Loc.Index) return;
            Use(Codes[choice]);
            Render();
            Languages.Focus();
        };
        masthead.Children.Add(Languages);
        var header = Line(Introduction.Title, 32, "Ink", true);
        header.TextAlignment = TextAlignment.Center;
        header.Margin = new Thickness(0, 10, 0, 6);
        body.Children.Add(header);
        var lead = Line(Introduction.Lead, 16, "Secondary");
        lead.MaxWidth = 812;
        lead.TextAlignment = TextAlignment.Center;
        lead.Margin = new Thickness(0, 0, 0, 10);
        body.Children.Add(lead);
        void Section(string title, string copy, string accent)
        {
            var content = new StackPanel();
            content.Children.Add(Line(title, 17, accent, true));
            var text = Line(copy, 15, "Secondary");
            text.Margin = new Thickness(0, 4, 0, 0);
            content.Children.Add(text);
            body.Children.Add(new Border
            {
                Style = (Style)FindResource("Glass"), Padding = new Thickness(19, 12, 19, 14),
                Margin = new Thickness(0, 10, 0, 0), Child = content
            });
        }
        Section(Pick("Why small connections matter", "چرا یک ارتباط کم‌حجم مهم است؟", "لماذا نهتم بالاتصالات الصغيرة؟"),
            Introduction.Example, "Accent");
        Section(Pick("Start with the destination", "بررسی را از مقصد شروع کنید", "ابدأ بالوجهة"), Introduction.Steps, "Sky");
        Section(Pick("What you need to know", "پیش از تصمیم‌گیری", "ما ينبغي أن تعرفه"), Introduction.Caution, "Amber");
    }

    private Brush Paint(string name) => (Brush)FindResource(name);

    private TextBlock Line(string value, double size, string color, bool bold = false) => new()
    {
        Text = value, FontSize = size, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
        Foreground = Paint(color), TextWrapping = TextWrapping.Wrap, LineHeight = Math.Ceiling(size * (Rtl ? 1.68 : 1.48))
    };
}
