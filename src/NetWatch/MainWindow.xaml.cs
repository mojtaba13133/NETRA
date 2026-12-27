using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using System.Globalization;
using System.Net;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Firewall;
using NetWatch.Models;
using NetWatch.Monitoring;

namespace NetWatch;

public partial class MainWindow : Window
{
    private readonly Database _db;
    private readonly EtwCollector _collector;
    private readonly SettingsStore _store;
    private readonly VirusTotalService _vt;
    private readonly IpIntelligenceService _ipIntel;
    private readonly FirewallManager _firewall;
    private readonly Action<string, VtResult> _reportMalicious;
    private readonly DispatcherTimer _timer;
    private bool _refreshing;
    private string _palette = Theme.All[0].Id;

    // The destination + VirusTotal link the current banner is about (for its action links).
    private string _alertDest = "";
    private string _alertLink = "";

    // Range state: when _toNow is true the window END follows the current time
    // (default / quick ranges). Any manual edit of a From/To field pins it off.
    private bool _toNow = true;
    private bool _suppress;   // guards programmatic edits of the range controls

    /// <summary>Raised when the user dismisses the threat banner (App clears the persistent flag).</summary>
    public event Action? AlertCleared;

    /// <summary>Raised after the window changes the alert state in the DB (App re-syncs the tray + banner).</summary>
    public event Action? AlertStateChanged;

    // Sentinels for the synthetic "All" rows at the top of each master grid.
    private const string AllAppsPath = "\u0001ALL_APPS";
    private const string AllDestKey = "— All destinations —";
    private const string AllAppsName = "— All applications —";

    public MainWindow(Database db, EtwCollector collector, SettingsStore store, VirusTotalService vt,
                      FirewallManager firewall, Action<string, VtResult> reportMalicious)
    {
        InitializeComponent();
        Controls.GridCsv.Attach(PreviewGrid,ReviewGrid,AppsGrid,AppDestGrid,DestGrid,DestAppGrid);
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);

        _db = db;
        _collector = collector;
        _store = store;
        _vt = vt;
        _ipIntel = new IpIntelligenceService(_store, db);
        _feed = new DropFeed(System.IO.Path.GetDirectoryName(db.DbPath)!);
        _feed.Load();
        AlertsPanel.Initialize(db,collector.Engine,store,ShowDestination);
        SetAnalystVisibility();
        AddPivots(PreviewGrid,ReviewGrid,AppsGrid,AppDestGrid,DestGrid,DestAppGrid);
        PreviewKeyDown+=(_,key)=>{
            if(key.Key==System.Windows.Input.Key.F1){key.Handled=true;HelpCenter(false);return;}
            if(key.Key==System.Windows.Input.Key.K && System.Windows.Input.Keyboard.Modifiers==System.Windows.Input.ModifierKeys.Control &&
                _store.Current.AnalystTools){key.Handled=true;OpenExplorer();}
        };
        AlertsPanel.RequestReviewBlock=f=>OfferBlock(f.Process.Path,f.RemoteIp,f.Domain,review:f);
        AlertsPanel.RequestProcess=a=>ShowProcess(a.Process.Path,a.Process);
        AlertsPanel.RequestBlock=a=>OfferBlock(a.Process.Path,a.Ip,a.ObservedDomain,a.Id);
        collector.Engine.Changed += (_,_) => Dispatcher.BeginInvoke(() =>
        {
            if (IsVisible && IsEnabled && Tabs.SelectedIndex==0) Refresh(true);
            _=UpdateCount();
        });
        _=UpdateCount();
        SelectPalette(Theme.Resolve(db.GetMeta("theme")).Id, false);
        Tabs.SelectionChanged += Tabs_SelectionChanged;
        OverviewChart.RangeSelected += InspectTime;
        ActivityMap.RangeSelected += InspectTime;
        _firewall = firewall;
        _reportMalicious = reportMalicious;

        // Default range: today, from the first minute that had traffic → live "now".
        _suppress = true;
        FromDate.SelectedDate = DateTime.Today;
        ToDate.SelectedDate = DateTime.Today;
        var firstToday = _db.GetFirstBucketToday();   // 'yyyy-MM-dd HH:mm' or null
        FromTime.Text = (firstToday != null && firstToday.Length >= 16) ? firstToday.Substring(11, 5) : "00:00";
        ToTime.Text = DateTime.Now.ToString("HH:mm", CultureInfo.InvariantCulture);
        _toNow = true;
        _suppress = false;

        // Manual edits pin the window (turn off "follow now").
        FromDate.SelectedDateChanged += OnFromDateChanged;
        ToDate.SelectedDateChanged += OnToEditedManually;

        _collector.Status += OnCollectorStatus;
        _store.Changed += OnSettingsChanged;

        var safety=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
        safety.Tick+=(_,_)=>UpdateIsolation();
        IsVisibleChanged+=(_,_)=>{if(IsVisible){UpdateIsolation();safety.Start();}else safety.Stop();};
        Closed+=(_,_)=>safety.Stop();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _timer.Tick += (_, _) => Refresh();

        IsVisibleChanged += (_, ev) =>
        {
            if ((bool)ev.NewValue) { if (ChkAuto.IsChecked == true) _timer.Start(); Refresh(true); }
            else _timer.Stop();
        };


    }

    private async Task UpdateCount()
    {
        try
        {
            var count=await Task.Run(_collector.Engine.Counts);
            CountLabel.Text=count.Open==0?"":count.Open.ToString();
        }
        catch(Exception ex) { StatusText.Text=ex.Message; }
    }

    private IReadOnlyList<string> Excl => _store.Current.ExcludedDomains;

    // Hide to the tray instead of closing so collection/history stay running.
    protected override void OnClosing(CancelEventArgs e)
    {
        e.Cancel = true;
        _timer.Stop();
        Hide();
        base.OnClosing(e);
    }

    private void OnCollectorStatus(string s)
        => Dispatcher.BeginInvoke(() => StatusText.Text = s);

    private void OnSettingsChanged()
        => Dispatcher.BeginInvoke(() => {SetAnalystVisibility();Refresh(force: true);});

    private (string from, string to) GetRange()
    {
        var fd = (FromDate.SelectedDate ?? DateTime.Today).Date;
        var fromDt = fd + ParseTimeOfDay(FromTime?.Text, TimeSpan.Zero);

        DateTime toDt;
        if (_toNow)
        {
            toDt = DateTime.Now;
        }
        else
        {
            var td = (ToDate.SelectedDate ?? DateTime.Today).Date;
            toDt = td + ParseTimeOfDay(ToTime?.Text, new TimeSpan(23, 59, 0));
        }

        return (fromDt.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), toDt.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture));
    }

    private static TimeSpan ParseTimeOfDay(string? text, TimeSpan fallback)
    {
        if (!string.IsNullOrWhiteSpace(text))
        {
            var parts = text.Split(':');
            if (parts.Length == 2 && int.TryParse(parts[0], out var h) && int.TryParse(parts[1], out var m)
                && h is >= 0 and <= 23 && m is >= 0 and <= 59)
                return new TimeSpan(h, m, 0);
        }
        return fallback;
    }

    private async Task RefreshApps(string from, string to)
    {
        var filter = AppSearch.Text.Trim();
        var apps = await Task.Run(() => BuildApps(from, to, filter));
        if (_pending || Tabs.SelectedIndex != 2) return;
        var selApp = AppsGrid.SelectedItem as AppUsage;
        var selected = AppDestGrid.SelectedItem as DestinationRow;
        AppsGrid.ItemsSource = apps;
        var path = selApp?.ProcessPath;
        AppsGrid.SelectedItem = selApp = apps.FirstOrDefault(a => a.ProcessPath == path) ?? apps.FirstOrDefault();

        if (selApp == null)
        {
            AppDestGrid.ItemsSource = null;
            AppChart.SetData(null);
            AppDetailTitle.Text = "Select an application to see its destinations";
            return;
        }

        AppDetailTitle.Text = AppDetailTitleFor(selApp);

        var targets = await Task.Run(() => AppDetailRows(selApp, from, to).Cast<DestinationRow>().ToList());
        if (_pending || Tabs.SelectedIndex != 2) return;
        if (AppsGrid.SelectedItem != selApp) { _pending = true; return; }
        AppDestGrid.ItemsSource = targets;
        if (selected != null && path == selApp.ProcessPath)
            AppDestGrid.SelectedItem = targets.FirstOrDefault(r => r.RemoteIp == selected.RemoteIp &&
                r.Domain == selected.Domain && r.Protocol == selected.Protocol && r.RemotePort == selected.RemotePort);

        UpdateAppChart(from, to);
    }

    private async Task RefreshDestinations(string from, string to)
    {
        var filter = DestSearch.Text.Trim();
        var dests = await Task.Run(() => BuildDests(from, to, filter));
        if (_pending || Tabs.SelectedIndex != 3) return;
        var selDest = DestGrid.SelectedItem as DestinationUsage;
        var selected = DestAppGrid.SelectedItem as AppRow;
        DestGrid.ItemsSource = dests;
        var key = selDest?.Destination;
        DestGrid.SelectedItem = selDest = dests.FirstOrDefault(d => d.Destination == key) ?? dests.FirstOrDefault();

        if (selDest == null)
        {
            DestAppGrid.ItemsSource = null;
            DestChart.SetData(null);
            DestRankBadge.Visibility=Visibility.Collapsed;
            DestDetailTitle.Text = "Select a destination to see the apps that connected to it";
            return;
        }

        DestDetailTitle.Text = DestDetailTitleFor(selDest);

        var apps = await Task.Run(() => DestDetailRows(selDest, from, to).Cast<AppRow>().ToList());
        if (_pending || Tabs.SelectedIndex != 3) return;
        if (DestGrid.SelectedItem != selDest) { _pending = true; return; }
        DestAppGrid.ItemsSource = apps;
        if (selected != null && selDest.Destination == key)
            DestAppGrid.SelectedItem = apps.FirstOrDefault(a => a.ProcessPath == selected.ProcessPath);

        UpdateDestChart(from, to);
    }

    // ---- "All" rows + detail helpers ---------------------------------------

    private List<AppUsage> BuildApps(string from, string to, string filter)
    {
        var apps = _db.GetApps(from, to, Excl);
        if (filter.Length > 0)
        {
            return apps.Where(a =>
                a.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.ProcessPath.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        var (s, r) = _db.GetTotals(from, to, Excl);
        apps.Insert(0, new AppUsage
        {
            ProcessName = AllAppsName,
            ProcessPath = AllAppsPath,
            BytesSent = s,
            BytesReceived = r,
            DestinationCount = apps.Count,
        });
        return apps;
    }

    private List<DestinationUsage> BuildDests(string from, string to, string filter)
    {
        var dests = _db.GetDestinations(from, to, Excl);
        if (filter.Length > 0)
        {
            return dests.Where(d =>
                d.Destination.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                (d.RemoteIp ?? "").Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                (d.Domain ?? "").Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        var (s, r) = _db.GetTotals(from, to, Excl);
        dests.Insert(0, new DestinationUsage
        {
            Destination = AllDestKey,
            RemoteIp = "",
            Domain = "",
            BytesSent = s,
            BytesReceived = r,
            AppCount = dests.Count,
        });
        return dests;
    }

    private System.Collections.IEnumerable AppDetailRows(AppUsage app, string from, string to)
        => app.ProcessPath == AllAppsPath
            ? _db.GetAllDestinations(from, to, Excl)
            : _db.GetDestinationsForApp(app.ProcessPath, from, to, Excl);

    private System.Collections.IEnumerable DestDetailRows(DestinationUsage dest, string from, string to)
        => dest.Destination == AllDestKey
            ? _db.GetAllAppRows(from, to, Excl)
            : _db.GetAppsForDestination(dest.Destination, from, to, Excl);

    private static string AppDetailTitleFor(AppUsage app)
        => app.ProcessPath == AllAppsPath ? Loc.T("All destinations") : Loc.Pick($"Destinations of “{app.ProcessName}”",$"مقصدهای «{app.ProcessName}»",$"وجهات «{app.ProcessName}»");

    private string DestDetailTitleFor(DestinationUsage dest)
    {
        int? rank=dest.Destination==AllDestKey?null:_ipIntel.Rank(dest.Domain);
        var age=dest.Destination==AllDestKey?null:_ipIntel.AgeLabel(dest.Domain);
        DestRankBadge.Visibility=rank.HasValue || age!=null?Visibility.Visible:Visibility.Collapsed;
        var rankText=rank.HasValue?$"Tranco   ·   {(rank<=10000?"Top 10k   ·   ":"")}#{rank:N0}":null;
        DestRank.Text=string.Join("\n",new[]{rankText,age}.Where(x=>x!=null));
        DestRank.ToolTip=DestRank.Text;
        return dest.Destination==AllDestKey?Loc.T("All applications"):Loc.Pick($"Apps connected to “{dest.Destination}”",$"برنامه‌های متصل به «{dest.Destination}»",$"تطبيقات اتصلت بـ «{dest.Destination}»");
    }

    // X axis spans the whole selected window, so multi-day charts show dates.
    private static (DateTime start, DateTime end) AxisFor(string from, string to)
    {
        DateTime.TryParseExact(from, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var s);
        DateTime.TryParseExact(to, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var e);
        if (e < s) e = s;
        return (s, e);
    }

    // A sparse filtered result is unreadable when stretched over several days.
    // Zoom the chart to the actual activity, while retaining a little context.
    private static (DateTime start, DateTime end) AxisFor(IReadOnlyList<TrafficPoint> points, string from, string to)
    {
        var axis = AxisFor(from, to);
        if (points.Count == 0 || axis.end - axis.start <= TimeSpan.FromHours(6)) return axis;

        var first = points.Min(p => p.Time);
        var last = points.Max(p => p.Time);
        var padding = last - first;
        if (padding < TimeSpan.FromMinutes(5)) padding = TimeSpan.FromMinutes(5);
        else padding = TimeSpan.FromTicks(padding.Ticks / 4);
        var start = first - padding;
        var end = last + padding;
        return (start < axis.start ? axis.start : start, end > axis.end ? axis.end : end);
    }

    private void LoadAppDestinations(AppUsage app, string from, string to)
    {
        AppDestGrid.ItemsSource = AppDetailRows(app, from, to);
        UpdateAppChart(from, to);
        AppDetailTitle.Text = AppDetailTitleFor(app);
    }

    private void LoadDestinationApps(DestinationUsage dest, string from, string to)
    {
        DestAppGrid.ItemsSource = DestDetailRows(dest, from, to);
        UpdateDestChart(from, to);
        DestDetailTitle.Text = DestDetailTitleFor(dest);
    }

    // The chart above the right pane follows the right-pane selection when there is one
    // (a single destination / a single app); otherwise the whole selected app / destination;
    // and for the "All" row, the total traffic trend.
    private void UpdateAppChart(string from, string to)
    {
        if (AppsGrid.SelectedItem is not AppUsage app) { AppChart.SetData(null); return; }
        var (s, e) = AxisFor(from, to);

        if (AppDestGrid.SelectedItem is DestinationRow row)
        {
            var key = new Endpoint(app.ProcessPath, row.Domain, row.RemoteIp, row.RemotePort, row.Protocol);
            var series = _db.EndpointSeries(key, from, to, Excl, app.ProcessPath == AllAppsPath);
            var axis = AxisFor(series, from, to);
            AppChart.SetData(series, axis.start, axis.end);
        }
        else if (app.ProcessPath == AllAppsPath)
            AppChart.SetData(_db.GetTotalSeries(from, to, Excl), s, e, Database.Hourly(from, to));
        else
            AppChart.SetData(_db.GetAppSeries(app.ProcessPath, from, to, Excl), s, e, Database.Hourly(from, to));
    }

    private void UpdateDestChart(string from, string to)
    {
        if (DestGrid.SelectedItem is not DestinationUsage dest) { DestChart.SetData(null); return; }
        var (s, e) = AxisFor(from, to);

        if (DestAppGrid.SelectedItem is AppRow row)
        {
            var series = dest.Destination == AllDestKey
                ? _db.GetAppSeries(row.ProcessPath, from, to, Excl)
                : _db.GetDestinationAppSeries(dest.Destination, row.ProcessPath, from, to, Excl);
            var axis = AxisFor(series, from, to);
            DestChart.SetData(series, axis.start, axis.end, dest.Destination == AllDestKey && Database.Hourly(from, to));
        }
        else if (dest.Destination == AllDestKey)
            DestChart.SetData(_db.GetTotalSeries(from, to, Excl), s, e, Database.Hourly(from, to));
        else
        {
            var series = _db.GetDestinationSeries(dest.Destination, from, to, Excl);
            var axis = AxisFor(series, from, to);
            DestChart.SetData(series, axis.start, axis.end);
        }
    }

    // ---- selection handlers ------------------------------------------------

    private void AppsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_db == null || _refreshing) return;
        if (AppsGrid.SelectedItem is AppUsage a)
        {
            var (from, to) = GetRange();
            LoadAppDestinations(a, from, to);
        }
    }

    private void DestGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_db == null || _refreshing) return;
        if (DestGrid.SelectedItem is DestinationUsage d)
        {
            var (from, to) = GetRange();
            LoadDestinationApps(d, from, to);
        }
    }

    // Right-pane selection narrows the chart to that single endpoint / app.
    private void AppDestGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_db == null || _refreshing) return;
        var (from, to) = GetRange();
        UpdateAppChart(from, to);
    }

    private void DestAppGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_db == null || _refreshing) return;
        var (from, to) = GetRange();
        UpdateDestChart(from, to);
    }

    // ---- VirusTotal check --------------------------------------------------

    // "By application" detail rows (have both a domain and an IP).
    private async void CheckAppDest_Click(object sender, RoutedEventArgs e)
    {
        if (AppDestGrid.SelectedItem is DestinationRow row)
            await DoCheckAsync(!string.IsNullOrEmpty(row.Domain) ? row.Domain : row.RemoteIp);
        else StatusText.Text = "Select a destination row first.";
    }

    private async void CheckAppDestDomain_Click(object sender, RoutedEventArgs e)
    {
        if (AppDestGrid.SelectedItem is DestinationRow row && !string.IsNullOrEmpty(row.Domain))
            await DoCheckAsync(row.Domain);
        else StatusText.Text = "That row has no domain — use “Check IP” instead.";
    }

    private async void CheckAppDestIp_Click(object sender, RoutedEventArgs e)
    {
        if (AppDestGrid.SelectedItem is DestinationRow row) await DoCheckAsync(row.RemoteIp);
        else StatusText.Text = "Select a destination row first.";
    }

    private void IpIntelApp_Click(object sender, RoutedEventArgs e)
    {
        if (AppDestGrid.SelectedItem is DestinationRow row) ShowIpIntelligence(row.RemoteIp, row.Domain);
        else StatusText.Text = "Select a destination row first.";
    }

    private void IpIntelDest_Click(object sender, RoutedEventArgs e)
    {
        if (DestGrid.SelectedItem is DestinationUsage row) ShowIpIntelligence(row.RemoteIp, row.Domain);
        else StatusText.Text = "Select a destination row first.";
    }

    private void ShowIpIntelligence(string ip, string domain)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            if (string.IsNullOrEmpty(domain)) { StatusText.Text = "Select a specific destination."; return; }
            OpenConnections(false);
            Query.Text = domain;
            StatusText.Text = "Multiple addresses. Select one connection for IP intelligence.";
            return;
        }
        new IpIntelligenceWindow(ip, _ipIntel, domain) { Owner = this }.ShowDialog();
        Refresh(true);
    }

    // "By destination" rows (Destination is a domain when known, else the IP).
    private async void CheckDest_Click(object sender, RoutedEventArgs e)
    {
        if (DestGrid.SelectedItem is DestinationUsage row && row.Destination != AllDestKey)
            await DoCheckAsync(row.Destination);
        else StatusText.Text = "Pick a specific destination to check.";
    }

    private async void CheckDestIp_Click(object sender, RoutedEventArgs e)
    {
        if (DestGrid.SelectedItem is DestinationUsage row) await DoCheckAsync(row.RemoteIp);
        else StatusText.Text = "Select a destination row first.";
    }

    private async Task DoCheckAsync(string item, Window? owner=null)
    {
        if (string.IsNullOrEmpty(item)) { StatusText.Text = "Nothing to check."; return; }

        BtnCheckAppDest.IsEnabled = false;
        BtnCheckDest.IsEnabled = false;
        StatusText.Text = $"Checking {item} on VirusTotal …";

        VtResult? result = null;
        try { result = await _vt.CheckAsync(item); }
        catch (Exception ex) { StatusText.Text = "VirusTotal check failed: " + ex.Message; }
        finally
        {
            BtnCheckAppDest.IsEnabled = true;
            BtnCheckDest.IsEnabled = true;
        }

        if (result == null) return;
        StatusText.Text = string.IsNullOrEmpty(result.Note)
            ? $"{item}: {result.Verdict} ({result.Malicious}/{result.Total} malicious)"
            : result.Note;

        new LookupResultWindow(result) { Owner = owner??this }.ShowDialog();

        // A manual check that comes back malicious raises the same persistent alarm and
        // adds the destination to the Malicious history (unless the user already cleared it).
        if (result.Malicious >= _store.Current.Detectors.VtLevels[2])
            _reportMalicious?.Invoke(item, result);

        Refresh(force: true); // reflect cached owner / country in the grids + refresh banner
    }

    // ---- Firewall blocking -------------------------------------------------

    internal void HelpCenter(bool tour)=>new Controls.GuideWindow(this,_store,tour).ShowDialog();
    void Guide_Click(object sender,RoutedEventArgs e)=>HelpCenter(false);
    internal void LanguageChanged()
    {
        ExplainPage();
        PageTitle.Text=Loc.T(new[]{"Alerts","Overview","Applications","Destinations","Connections","Reports"}[Math.Max(0,Tabs.SelectedIndex)]);
        DescribePalette();
        ShowStatus();
        Refresh(true);
    }
    internal void OpenResponse()
    {
        new Controls.ResponseWindow(this,_store,_db).ShowDialog();
        UpdateIsolation();
    }
    private void Response_Click(object sender,RoutedEventArgs e)=>OpenResponse();
    private void UpdateIsolation()
    {
        var policy=_db.Response?.Policy;
        if(policy?.Current is not {} item){IsolationBanner.Visibility=Visibility.Collapsed;return;}
        IsolationBanner.Visibility=Visibility.Visible;
        EndIsolation.Content="Exit "+item.Title;
        IsolationLabel.Text=item.Title+"   ·   "+item.State+"   ·   "+
            TimeSpan.FromMilliseconds(policy.Remaining(Database.Now)).ToString(@"hh\:mm\:ss")+" remaining";
    }
    private async void EndIsolation_Click(object sender,RoutedEventArgs e)
    {
        if(_db.Response?.Policy is not {} policy || System.Windows.MessageBox.Show(this,"Restore previous Windows Firewall defaults now?",
            "Exit isolation",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try{await Task.Run(()=>policy.Exit("dashboard exit"));}
        catch(Exception ex){System.Windows.MessageBox.Show(this,ex.Message);}
        UpdateIsolation();
    }

    private void BtnBlocked_Click(object sender, RoutedEventArgs e)
        => new BlockedWindow(_db, _firewall,ShowLinkedAlert) { Owner = this }.ShowDialog();

    private void BtnWhitelist_Click(object sender, RoutedEventArgs e)
        => new WhitelistWindow(_db) { Owner = this }.ShowDialog();

    private void BtnMalicious_Click(object sender, RoutedEventArgs e) => OpenMaliciousList();

    // ---- search + threat banner --------------------------------------------

    private void AppSearch_TextChanged(object sender, TextChangedEventArgs e) => Refresh(force: true);
    private void DestSearch_TextChanged(object sender, TextChangedEventArgs e) => Refresh(force: true);

    /// <summary>Show or hide the persistent threat banner based on the stored alert flag.</summary>
    internal void OpenTrustReview()=>AlertsPanel.OpenReview();

    public void RefreshAlertBanner()
    {
        if (_db == null) return;
        bool active = !_collector.Engine.State(Database.Now).Learning && _db.GetMeta(DailyChecker.AlertActiveKey) == "1";
        if (active)
        {
            var msg = _db.GetMeta(DailyChecker.AlertMsgKey);
            AlertText.Text = string.IsNullOrEmpty(msg) ? "A destination was flagged by VirusTotal." : msg;
            _alertDest = _db.GetMeta(DailyChecker.AlertDestKey) ?? "";
            _alertLink = _db.GetMeta(DailyChecker.AlertLinkKey) ?? "";
            // The per-destination links only make sense when we know which destination it was.
            var hasDest = !string.IsNullOrEmpty(_alertDest);
            LinkShowDest.IsEnabled = hasDest;
            LinkOpenVt.IsEnabled = hasDest;
            AlertBanner.Visibility = Visibility.Visible;
        }
        else
        {
            AlertBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void BtnDismissAlert_Click(object sender, RoutedEventArgs e)
    {
        AlertBanner.Visibility = Visibility.Collapsed;
        AlertCleared?.Invoke();
    }

    // Banner link: jump to the By destination tab filtered to the flagged destination.
    private void AlertShowDest_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(_alertDest)) ShowDestination(_alertDest);
    }

    // Banner link: open the destination's VirusTotal report page in the browser.
    private void AlertOpenVt_Click(object sender, RoutedEventArgs e)
        => OpenUrl(!string.IsNullOrEmpty(_alertLink) ? _alertLink : VtUrlFor(_alertDest));

    private void AlertMalList_Click(object sender, RoutedEventArgs e) => OpenMaliciousList();

    /// <summary>Switch to the By destination tab and filter/select the given destination.</summary>
    public void ShowDestination(string dest)
    {
        if (string.IsNullOrEmpty(dest)) return;
        var (first, last) = _db.GetDestinationRange(dest);
        if (first != null && last != null)
        {
            var (currentFrom, currentTo) = GetRange();
            if (string.CompareOrdinal(first, currentFrom) < 0 || string.CompareOrdinal(last, currentTo) > 0)
            {
                _suppress = true;
                _toNow = false;
                Custom.IsChecked = true;
                Dates.Visibility = Visibility.Visible;
                FromDate.SelectedDate = DateTime.ParseExact(first, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
                FromTime.Text = first.Substring(11, 5);
                ToDate.SelectedDate = DateTime.ParseExact(last, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
                ToTime.Text = last.Substring(11, 5);
                _suppress = false;
            }
        }
        Tabs.SelectedIndex = 3;                 // By destination
        _suppress = true;
        DestSearch.Text = dest;                 // filter the list to this destination
        _suppress = false;
        Refresh(force: true);
        // Select the first matching row so the detail pane + chart populate.
        if (DestGrid.Items.Count > 0) DestGrid.SelectedIndex = 0;
    }

    /// <summary>Open the Malicious history window (list of flagged destinations + verdicts).</summary>
    public void OpenMaliciousList()
    {
        var win = new MaliciousWindow(_db, ShowDestination, () => AlertStateChanged?.Invoke())
        {
            Owner = this,
        };
        win.ShowDialog();
        Refresh(force: true);
    }

    private static string VtUrlFor(string dest)
    {
        if (string.IsNullOrEmpty(dest)) return "https://www.virustotal.com/";
        var kind = IPAddress.TryParse(dest, out _) ? "ip-address" : "domain";
        return $"https://www.virustotal.com/gui/{kind}/{Uri.EscapeDataString(dest)}";
    }

    private void OpenUrl(string url)
    {
        if (!UrlGuard.IsAllowed(url)) { StatusText.Text = "Blocked an unexpected link."; return; }
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex) { StatusText.Text = "Couldn't open link: " + ex.Message; }
    }

    private async void BlockAppFromApps_Click(object sender, RoutedEventArgs e)
    {
        if (AppsGrid.SelectedItem is AppUsage a) await BlockAppAsync(a.ProcessPath, a.ProcessName);
        else StatusText.Text = "Select an application first.";
    }

    private async void BlockAppFromDestApp_Click(object sender, RoutedEventArgs e)
    {
        if (DestAppGrid.SelectedItem is AppRow a) await BlockAppAsync(a.ProcessPath, a.ProcessName);
        else StatusText.Text = "Select an application first.";
    }

    private async void BlockIpFromAppDest_Click(object sender, RoutedEventArgs e)
    {
        if (AppDestGrid.SelectedItem is DestinationRow r) await BlockIpAsync(r.RemoteIp);
        else StatusText.Text = "Select a destination row first.";
    }

    private async void BlockIpFromDest_Click(object sender, RoutedEventArgs e)
    {
        if (DestGrid.SelectedItem is DestinationUsage d) await BlockIpAsync(d.RemoteIp);
        else StatusText.Text = "Select a destination row first.";
    }

    private async Task BlockAppAsync(string path, string label)
    {
        if (string.IsNullOrWhiteSpace(path) || !path.Contains('\\')
            || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            StatusText.Text = "Can't block this process — no executable path available.";
            return;
        }
        if(_store.Current.Detectors.TimedBlocks){OfferBlock(path,null,null);return;}
        if (_db.IsBlocked("app", path)) { StatusText.Text = $"“{label}” is already blocked."; return; }

        if (new Controls.BlockReview(this,"app",path,4).ShowDialog()!=true) return;
        StatusText.Text = $"Blocking “{label}” in Windows Firewall…";
        var res = await Task.Run(() => _firewall.BlockApp(path, label));
        if (res.Ok)
        {
            _db.AddBlock("app", path, label, res.RuleName);
            StatusText.Text = $"Blocked “{label}” (all traffic) in Windows Firewall.";
        }
        else StatusText.Text = "Block failed: " + res.Error;
    }

    private async Task BlockIpAsync(string ip)
    {
        if (!IPAddress.TryParse(ip, out _)) { StatusText.Text = "Not a valid IP to block."; return; }
        if(_store.Current.Detectors.TimedBlocks){OfferBlock(null,ip,null);return;}
        if (_db.IsBlocked("ip", ip)) { StatusText.Text = $"{ip} is already blocked."; return; }

        if (new Controls.BlockReview(this,"ip",ip,4).ShowDialog()!=true) return;
        StatusText.Text = $"Blocking {ip} in Windows Firewall…";
        var res = await Task.Run(() => _firewall.BlockIp(ip));
        if (res.Ok)
        {
            _db.AddBlock("ip", ip, ip, res.RuleName);
            StatusText.Text = $"Blocked {ip} (inbound + outbound) in Windows Firewall.";
        }
        else StatusText.Text = "Block failed: " + res.Error;
    }

    // ---- buttons -----------------------------------------------------------

    private void BtnSettings_Click(object sender, RoutedEventArgs e)
    {
        new SettingsWindow(_store,_db) { Owner = this, Engine=_collector.Engine, OpenTrust=OpenTrustReview }.ShowDialog();
        Refresh(force: true);
    }

    private void BtnRefresh_Click(object sender, RoutedEventArgs e) => Refresh(force: true);

    // Show the last N calendar days (N-1 days ago 00:00 → live now).
    private void SetLastDays(int days, bool useFirstTrafficToday = false)
    {
        _quickDays = days;
        Dates.Visibility = days is 1 or 7 or 30 ? Visibility.Collapsed : Visibility.Visible;
        (days switch { 1 => Today, 7 => Week, 30 => Month, _ => Custom }).IsChecked = true;
        _suppress = true;
        FromDate.SelectedDate = DateTime.Today.AddDays(-(days - 1));
        ToDate.SelectedDate = DateTime.Today;
        if (useFirstTrafficToday)
        {
            var firstToday = _db.GetFirstBucketToday();
            FromTime.Text = (firstToday != null && firstToday.Length >= 16) ? firstToday.Substring(11, 5) : "00:00";
        }
        else FromTime.Text = "00:00";
        ToTime.Text = DateTime.Now.ToString("HH:mm", CultureInfo.InvariantCulture);
        _toNow = true;   // end follows the current time
        _suppress = false;
        Refresh(force: true);
    }

    private void BtnToday_Click(object sender, RoutedEventArgs e) => SetLastDays(1, useFirstTrafficToday: true);

    private void BtnDays_Click(object sender, RoutedEventArgs e)
    {
        var text = DaysCombo.Text.Trim();
        if (int.TryParse(text, out var n) && n >= 1 && n <= 3650)
            SetLastDays(n, useFirstTrafficToday: n == 1);
        else
            StatusText.Text = "Enter a number of days (1–3650).";
    }

    // Enter in the days box applies immediately.
    private void DaysCombo_KeyUp(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter) BtnDays_Click(sender, e);
    }

    // Manual edits pin the window (stop following "now").
    private void OnFromDateChanged(object? sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_suppress) return;
        _suppress = true;
        FromTime.Text = "00:00";
        ToTime.Text = "23:59";
        if (ToDate.SelectedDate is DateTime td && FromDate.SelectedDate is DateTime fd && td < fd)
            ToDate.SelectedDate = fd;
        _toNow = false;
        _suppress = false;
        Refresh(force: true);
    }

    private void OnToEditedManually(object? sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_suppress) return;
        _toNow = false;
        Refresh(force: true);
    }

    private void TimeBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_suppress) return;
        if (ReferenceEquals(sender, ToTime) || ReferenceEquals(sender, FromTime)) _toNow = false;
        Refresh(force: true);
    }

    private void ChkAuto_Changed(object sender, RoutedEventArgs e)
    {
        if (_timer == null) return;
        if (ChkAuto.IsChecked == true) _timer.Start();
        else _timer.Stop();
    }

    private static string Fmt(double bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB", "PB" };
        int u = 0;
        while (bytes >= 1024 && u < units.Length - 1) { bytes /= 1024; u++; }
        return string.Format(System.Globalization.CultureInfo.InvariantCulture,
            u == 0 ? "{0:0} {1}" : "{0:0.##} {1}", bytes, units[u]);
    }
}
