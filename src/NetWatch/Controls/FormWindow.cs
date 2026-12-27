using MenuItem = System.Windows.Controls.MenuItem;
using System.Windows;
using System.Windows.Controls;
using System.Text.Json;
using System.IO;
using System.Text;
using NetWatch.Alerts;
using NetWatch.Data;
using NetWatch.Detect;
using Button = System.Windows.Controls.Button;
using TextBox = System.Windows.Controls.TextBox;
using ComboBox = System.Windows.Controls.ComboBox;
using MessageBox = System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class FormWindow : Window
{
    internal readonly StackPanel Fields = new();
    internal Func<string?>? Validate;
    public FormWindow(string title, Window? owner, string accept = "Apply")
    {
        Owner = owner;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Style = (Style)FindResource("Shell");
        Title = title; Width = 520; Height = 550; MinWidth = 400; MinHeight = 320;
        var root = new DockPanel { Margin = new Thickness(20) };
        var ok = new Button { Content = accept, Style = (Style)FindResource("Primary"), Margin = new Thickness(0, 12, 0, 0) };
        ok.Click += (_, _) =>
        {
            try
            {
                if (Validate?.Invoke() is { } message) { MessageBox.Show(this, Loc.T(message)); return; }
                DialogResult = true;
            }
            catch (Exception e) { MessageBox.Show(this, e.Message); }
        };
        DockPanel.SetDock(ok, Dock.Bottom); root.Children.Add(ok);
        root.Children.Add(new ScrollViewer { Content = Fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = new Border { Child = root, Background = (System.Windows.Media.Brush)FindResource("Wash") };
        Label(title, "Title");
    }
    public void Label(string text, string style = "Hint") => Fields.Children.Add(new TextBlock
    {
        Text = text,
        Style = (Style)FindResource(style),
        TextWrapping = TextWrapping.Wrap,
        Margin = new Thickness(0, 10, 0, 5)
    });
    public ComboBox Choose(string title, string[] choices)
    {
        Label(title);
        var c = new ComboBox { ItemsSource = choices, SelectedIndex = 0, Height = 32, Padding = new Thickness(7) };
        Fields.Children.Add(c); return c;
    }
    public TextBox Input(string title, string value)
    {
        Label(title);
        var box = new TextBox { Text = value };
        Fields.Children.Add(box); return box;
    }
    public void ActionButton(string title, Action run)
    {
        var b = new Button { Content = title, Margin = new Thickness(0, 10, 0, 0) };
        b.Click += (_, _) => {try{run();}catch(Exception ex){MessageBox.Show(this,ex.Message);}};
        Fields.Children.Add(b);
    }
    internal static void Detectors(Window owner, SettingsStore store, Database db, AlertEngine engine)
    {
        var form = new FormWindow("Detector settings", owner);
        var options = store.Current.Detectors.Copy();
        var defaults = new DetectorSettings();
        var commit = new List<Action>();
        var reset = new Dictionary<string, List<Action>>();
        static string DetectorGroup(string name) => name switch
        {
            "ProcessContext" or "CaptureCommandLine" or "CheckCachedRevocation" => "process context",
            "ProcessRules" or "NameDistance" or "DisabledRules" or "NewFileHours" => "process rules",
            "Baseline" or "LearningDays" or "RareDays" or "FrequentApps" => "baseline settings",
            "PriorityChecks" or "HashLookup" or "PriorityWeights" or "QuotaPercent" or "VtLevels" or "VtWeights" or
                "HashPositiveMin" or "HashNewDays" or "AllowlistDays" => "VirusTotal",
            "SilenceSeconds" or "HeartbeatSeconds" or "LossPercent" or "HealthMonitoring" => "health",
            "Weights" => "all weight overrides",
            "JanitorSeconds" or "TimedBlocks" => "firewall settings",
            _ => "engine settings"
        };
        string[] ruleWeights;
        try { ruleWeights = new ProcessRules(() => options).DefaultWeights.ToArray(); }
        catch (Exception) { ruleWeights = ["Unavailable. Check rules/*.json and restart."]; }
        form.Label("Weights override the bundled rules by detector ID. Changes apply when you choose Apply.");
        form.Label("Queue capacity changes apply on restart. The five priority bands use four ascending boundaries.");
        foreach (var p in typeof(DetectorSettings).GetProperties())
        {
            if (p.Name is nameof(DetectorSettings.Calibration) or nameof(DetectorSettings.Export) or nameof(DetectorSettings.Storage) or nameof(DetectorSettings.Behaviour)) continue;
            string group = DetectorGroup(p.Name);
            if (!reset.TryGetValue(group, out var restore)) reset[group] = restore = [];
            var name = System.Text.RegularExpressions.Regex.Replace(p.Name, "([a-z])([A-Z])", "$1 $2");
            if (p.PropertyType == typeof(bool))
            {
                var check = new System.Windows.Controls.CheckBox
                {
                    Content = name,
                    IsChecked = (bool)p.GetValue(options)!,
                    Style = (Style)form.FindResource("Toggle"),
                    Margin = new Thickness(0, 11, 0, 0)
                };
                form.Fields.Children.Add(check);
                restore.Add(() => check.IsChecked = (bool)p.GetValue(defaults)!);
                commit.Add(() => p.SetValue(options, check.IsChecked == true));
            }
            else
            {
                var initial = JsonSerializer.Serialize(p.GetValue(defaults));
                var box = form.Input(name + (initial.Length < 60 ? "  ·  default " + initial : ""), JsonSerializer.Serialize(p.GetValue(options)));
                if (initial.Length >= 60) { box.TextWrapping = TextWrapping.Wrap; box.MaxHeight = 160; box.VerticalScrollBarVisibility = ScrollBarVisibility.Auto; }
                restore.Add(() => box.Text = initial);
                commit.Add(() => p.SetValue(options, JsonSerializer.Deserialize(box.Text, p.PropertyType) ?? throw new ArgumentException(name)));
            }
        }
        form.Label("Rule defaults · " + string.Join("   ", ruleWeights));
        foreach (var (group, actions) in reset) form.ActionButton("Reset " + group, () => actions.ForEach(a => a()));
        form.ActionButton("Reset baseline…", () =>
        {
            if (MessageBox.Show(form, "Restart learning now?", "NETRA", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
                engine.Reset(Database.Now);
        });
        form.Validate = () =>
        {
            foreach (var save in commit) save();
            if(options.AgeDays is not {Length:3} || options.AgeDays[0]<1 ||
                !options.AgeDays.SequenceEqual(options.AgeDays.Order().Distinct()) ||
                options.AgeWeights is not {Length:3} || options.AgeWeights.Any(x=>x is <0 or >100) ||
                options.AgePopularityLimit is <0 or >1000000 || options.UrlPopularityLimit is <0 or >1000000 ||
                options.SuggestionDays is <1 or >365 || options.TorWeight is <0 or >100 ||
                options.TorNonBrowserBonus is <0 or >100 || options.WeakHostWeight is <0 or >100 ||
                options.UrlContextWeight is <0 or >100)return "Check domain ages, rank limits, weights and suppression duration.";
            if (options.QuietStart is <0 or >23 || options.QuietEnd is <0 or >23 || options.DigestHour is <0 or >23 ||
                options.DigestMinute is <0 or >59 || options.RampHours is <0 or >720 || options.ToastBudget is <0 or >1000 ||
                options.ReviewBudget is <0 or >1000 || options.DnsProofMinutes is <1 or >60 || options.PeriodMinimum is <3 or >10000 ||
                options.PeriodReviewScore is <1 or >100 || options.Sensitivity is <25 or >200 || options.TrustBehaviourPercent is <1 or >100 ||
                options.AbusedServiceWeight is <0 or >100 || options.FeedbackMinimum<1 || options.FeedbackPercent is <1 or >100 ||
                options.AppLogKiB is <0 or >10240 || options.LogLevel is <0 or >3 || options.LearningDays is < 3 or > 365 || options.CooldownMinutes < 0 || options.WindowHours < 1 ||
                options.CloseDays < 1 || options.BatchSeconds < 1 || options.QueueCapacity is < 64 or > 65536 ||
                options.ToastThreshold is < 0 or > 100 || options.SeverityThresholds is not { Length: 4 } ||
                !options.SeverityThresholds.SequenceEqual(options.SeverityThresholds.Order().Distinct()) ||
                options.NameDistance is < 0 or > 3 || options.RareDays < 1 || options.NewFileHours < 1 ||
                options.HeartbeatSeconds < 1 || options.SilenceSeconds < 1 || options.JanitorSeconds < 1 ||
                options.LossPercent is < 0 or > 100 || options.AllowlistDays < 1 || options.HashNewDays < 1 ||
                options.HashPositiveMin < 1 || options.Weights.Values.Any(v => v is < 0 or > 100) ||
                options.PriorityWeights.Length != 6 || options.PriorityWeights.Any(n => n < 0 || n > 1000) ||
                options.QuotaPercent.Length != 3 || options.QuotaPercent.Any(n => n < 0) || options.QuotaPercent.Sum() != 100 ||
                options.VtLevels.Length != 3 || !options.VtLevels.SequenceEqual(options.VtLevels.Order().Distinct()) ||
                options.VtLevels[0] < 1 || options.VtWeights.Length != 3 || options.VtWeights.Any(x => x is < 0 or > 100) ||
                options.SeverityThresholds.Any(x => x is < 1 or > 100)) return "Check the thresholds and time windows.";
            var old = store.Current.Detectors;
            store.Current.Detectors = options;
            try { store.Save(store.Current); } catch { store.Current.Detectors = old; throw; }
            db.Audit("detectors", old, options);
            return null;
        };
        form.ShowDialog();
    }
}

internal static class GridCsv
{
    public static void Attach(params System.Windows.Controls.DataGrid[] grids)
    {
        foreach (var grid in grids)
        {
            var menu = grid.ContextMenu ??= new System.Windows.Controls.ContextMenu();
            if (menu.Items.OfType<MenuItem>().Any(item => item.Name == "ExportRows")) continue;
            var action = new MenuItem { Header = "Export visible rows to CSV…", Name = "ExportRows" };
            action.Click += (_, _) => Save(grid);
            var copy=new MenuItem{Header="Copy cell"};
            string? cell=null;
            grid.PreviewMouseRightButtonDown+=(_,e)=>{
                cell=null;
                for(var item=e.OriginalSource as DependencyObject;item is System.Windows.Media.Visual;item=System.Windows.Media.VisualTreeHelper.GetParent(item))
                {
                    if(item is System.Windows.Controls.TextBlock b)cell=b.Text;
                    if(item is not System.Windows.Controls.DataGridCell target)continue;
                    object? value=target.DataContext;
                    var col=target.Column;
                    string path=(col as DataGridBoundColumn)?.Binding is System.Windows.Data.Binding binding?binding.Path.Path:col.SortMemberPath;
                    foreach(string part in (path??"").Split('.'))value=value?.GetType().GetProperty(part)?.GetValue(value);
                    cell??=value?.ToString();
                    break;
                }
                copy.IsEnabled=!string.IsNullOrEmpty(cell);
            };
            copy.Click+=(_,_)=>{if(!string.IsNullOrEmpty(cell))TextActions.Copy(cell);};
            menu.Items.Add(copy);
            menu.Items.Add(action);
        }
    }
    public static void Save(System.Windows.Controls.DataGrid grid)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { FileName = "NETRA.csv", Filter = "CSV|*.csv" };
        if (dialog.ShowDialog() != true) return;
        try
        {
            using var writer = new StreamWriter(dialog.FileName, false, new UTF8Encoding(true));
            var columns = grid.Columns.Where(x => x.Visibility == Visibility.Visible).OrderBy(x => x.DisplayIndex).ToArray();
            writer.WriteLine(string.Join(",", columns.Select(x => Models.ConnectionReview.Cell(x.Header ?? ""))));
            foreach (var row in grid.Items)
                writer.WriteLine(string.Join(",", columns.Select(c =>
                {
                    var name = (c as DataGridBoundColumn)?.Binding is System.Windows.Data.Binding b ? b.Path.Path : c.SortMemberPath;
                    if (row is AlertRecord && Loc.Header(c) == "Severity") name = "Severity";
                    object? value = row;
                    foreach (string part in (name ?? "").Split('.')) value = value?.GetType().GetProperty(part)?.GetValue(value);
                    return Models.ConnectionReview.Cell(value ?? "");
                })));
        }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
    }
}
