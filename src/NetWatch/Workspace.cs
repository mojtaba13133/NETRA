using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Controls;
using NetWatch.Enrich;
using NetWatch.Models;
using RadioButton = System.Windows.Controls.RadioButton;
using Brush = System.Windows.Media.Brush;

namespace NetWatch;

public partial class MainWindow
{
    private readonly DropFeed _feed;
    private OverviewData? _data;
    private Endpoint? _focus;
    private bool _pending, _binding, _rangeReady;
    internal bool IsBusy => _refreshing || _pending;
    private int _quickDays = 1;

    private void DescribePalette()
    {
        ThemeIcon.Text = "\uE790";
        ThemeText.Text = Loc.Pick("Appearance", "انتخاب تم", "اختيار المظهر");
        BtnTheme.ToolTip = Theme.Resolve(_palette).Title;
    }

    internal void SelectPalette(string id, bool persist)
    {
        var palette = Theme.Resolve(id);
        if (persist) _db.SetMeta("theme", palette.Id);
        _palette = palette.Id;
        Theme.Apply(_palette);
        UpdateAtlasSearch();
        DescribePalette();
        foreach (Chart chart in new Chart[] { PieApp, PieDest, PieOwner, PieCountry, PieReportApp,
                     OverviewChart, SparkReceived, SparkSent, AppChart, DestChart, FlowChart, ActivityMap })
            chart.InvalidateVisual();
        ShowStatus();
    }

    private void BtnTheme_Click(object sender, RoutedEventArgs e)
        => new ThemeWindow(this, _palette).ShowDialog();

    private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var panels = new FrameworkElement[] { AlertsPanel, OverviewPanel, AppsPanel, DestinationsPanel, ConnectionsPanel, ReportsPanel };
        if (Tabs.SelectedIndex < 0) return;
        for (int i = 0; i < panels.Length; i++)
            panels[i].Visibility = i == Tabs.SelectedIndex ? Visibility.Visible : Visibility.Collapsed;
        UpdateAtlasSearch();
        ExplainPage();
        PageTitle.Text = Loc.T(new[] { "Alerts", "Overview", "Applications", "Destinations", "Connections", "Reports" }[Tabs.SelectedIndex]);
        Refresh(true);
    }

    private void UpdateAtlasSearch()
    {
        if (AtlasSearchBar != null)
            AtlasSearchBar.Visibility = _palette == "atlas" && Tabs.SelectedIndex == 1
                ? Visibility.Visible : Visibility.Collapsed;
    }

    private void DestinationKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != System.Windows.Input.Key.Enter) return;
        e.Handled = true;
        FindDestination(sender, e);
    }

    private void FindDestination(object sender, RoutedEventArgs e)
    {
        _suppress = true;
        try { DestSearch.Text = AtlasQuery.Text.Trim(); }
        finally { _suppress = false; }
        Tabs.SelectedIndex = 3;
        DestSearch.Focus();
        DestSearch.SelectAll();
    }

    internal void OpenAlerts() => Tabs.SelectedIndex=0;
    private void ShowStatus()
    {
        var running = _db.ServiceManaged?_db.ServicePulse is {Fresh:true,Active:true}:_collector.IsRunning;
        Led.Fill = (Brush)FindResource(running ? "Accent" : "Amber");
        HealthChip.Foreground=(Brush)FindResource(!running?"Rose":_db.ServicePulse?.Warning!=null || _db.ServicePulse?.Drops>0 ||_collector.Health?.Warning!=null ||
            _collector.Pipeline?.Drops>0 || !_store.Current.Detectors.HealthMonitoring?"Amber":"Accent");
        CaptureStatus.Text = Loc.T(running ? "Capture active" : "Capture inactive");
        DropStatus.Text = Loc.T(_feed.Status);
    }

    private async void Drop_Click(object sender, RoutedEventArgs e)
    {
        if (!_store.Current.EnableOnlineLookups)
        {
            StatusText.Text = "Enable online lookups in Settings to download DROP lists.";
            return;
        }
        DropButton.IsEnabled = false;
        StatusText.Text = "Updating Spamhaus Project DROP lists…";
        try { StatusText.Text = await _feed.UpdateAsync(); Refresh(true); }
        catch (Exception ex) { StatusText.Text = "Could not update DROP · " + ex.Message; }
        finally { DropButton.IsEnabled = true; }
    }

    private void Week_Click(object sender, RoutedEventArgs e) => SetLastDays(7);
    private void Month_Click(object sender, RoutedEventArgs e) => SetLastDays(30);
    private void Custom_Click(object sender, RoutedEventArgs e)
    {
        Dates.Visibility = Visibility.Visible;
        _toNow = false;
        Refresh(true);
    }

    private void Plot_Click(object sender, RoutedEventArgs e)
    {
        OverviewChart.Mode = Enum.Parse<PlotStyle>((string)((RadioButton)sender).Tag);
        OverviewChart.InvalidateVisual();
    }

    private async void Refresh(bool force = false)
    {
        if (_db == null || _suppress || !force && !IsEnabled) return;
        if (_refreshing) { _pending |= force; return; }
        _refreshing = true;
        _rangeReady = false;
        try
        {
            ShowStatus();
            if (_toNow)
            {
                _suppress = true;
                var firstDate = DateTime.Today.AddDays(1 - _quickDays);
                if (FromDate.SelectedDate != firstDate)
                {
                    FromDate.SelectedDate = firstDate;
                    FromTime.Text = "00:00";
                }
                ToDate.SelectedDate = DateTime.Today;
                ToTime.Text = DateTime.Now.ToString("HH:mm", CultureInfo.InvariantCulture);
                _suppress = false;
            }
            if (FromDate.SelectedDate == null || ToDate.SelectedDate == null ||
                ParseTimeOfDay(FromTime.Text, TimeSpan.MinValue) < TimeSpan.Zero ||
                ParseTimeOfDay(ToTime.Text, TimeSpan.MinValue) < TimeSpan.Zero)
            {
                RangeText.Text = "Choose dates and enter times as HH:mm";
                return;
            }

            var (from, to) = GetRange();
            if (string.CompareOrdinal(from, to) > 0) { RangeText.Text = "End precedes start"; return; }
            var page = Tabs.SelectedIndex - 1;
            RefreshAlertBanner();
            if(page == -1) await AlertsPanel.RefreshAsync(from,to);
            else if (page == 1) await RefreshApps(from, to);
            else if (page == 2) await RefreshDestinations(from, to);
            else
            {
                var excluded = Excl.ToArray();
                int days = _store.Current.BabyDomainDays;
                var axis = AxisFor(from, to);
                var result = await Task.Run(() =>
                {
                    var data = _db.Review(from, to, excluded, days, _feed);
                    var heat = page == 4 ? _db.GetTotalSeries(axis.end.Date.AddDays(-6)
                        .ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), to, excluded) : null;
                    return (data, heat);
                });
                if (_pending || page != Tabs.SelectedIndex-1) return;
                _data = result.data;
                if (page == 0) ShowOverview(_data, axis.start, axis.end);
                else if (page == 3) Filter();
                else if (page == 4)
                {
                    PieDest.SetData(_data.Breakdown(x => x.Destination));
                    PieOwner.SetData(_data.Breakdown(x => x.Owner));
                    PieCountry.SetData(_data.Breakdown(x => x.Country));
                    PieReportApp.SetData(_data.Breakdown(x => x.App));
                    ActivityMap.SetData(result.heat!, axis.end);
                }
            }
            Updated.Text = $"·   {Loc.Pick("Updated","آخرین به‌روزرسانی","آخر تحديث")} {DateTime.Now:HH:mm:ss}";
            RangeText.Text = $"{from}   →   {to}";
            _rangeReady = true;
        }
        catch (Exception ex) { StatusText.Text = "Query error · " + ex.Message; }
        finally
        {
            _refreshing = false;
            if (_pending) { _pending = false; Refresh(true); }
        }
    }

    private void ShowOverview(OverviewData data, DateTime from, DateTime to)
    {
        KpiSent.Text = Fmt(data.Rows.Sum(x => x.Sent));
        KpiReceived.Text = Fmt(data.Rows.Sum(x => x.Received));
        KpiApps.Text = $"{data.Rows.Select(x => x.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count():N0} {Loc.Pick("apps","برنامه","تطبيقات")}";
        KpiDestinations.Text = data.Rows.Select(x => x.Destination).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString("N0");
        KpiFlags.Text = data.Flags.ToString("N0");
        foreach (var chart in new[] { OverviewChart, SparkReceived, SparkSent })
            chart.SetData(data.Series, from, to, to - from > TimeSpan.FromHours(26));
        PieApp.SetData(data.Breakdown(x => x.App));
        ReviewHint.Text = Loc.Pick($"{data.Flags:N0} flagged of {data.Rows.Count:N0} connections   ·   Select a row to inspect the evidence",
            $"{data.Flags:N0} مورد علامت‌دار از {data.Rows.Count:N0} ارتباط · برای بررسی شواهد یک ردیف انتخاب کنید",
            $"{data.Flags:N0} معلّم من {data.Rows.Count:N0} اتصال · حدّد صفًا لفحص الأدلة");
        PreviewGrid.ItemsSource = data.Rows.Take(4);
        EmptyPreview.Visibility = data.Rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Flagged_Click(object sender, RoutedEventArgs e) => OpenConnections(true);
    private void All_Click(object sender, RoutedEventArgs e) => OpenConnections(false);
    private void Applications_Click(object sender, RoutedEventArgs e) => Tabs.SelectedIndex = 2;
    private void InspectTime(DateTime start, DateTime end)
    {
        _suppress = true;
        _toNow = false;
        Custom.IsChecked = true;
        Dates.Visibility = Visibility.Visible;
        FromDate.SelectedDate = start.Date;
        FromTime.Text = start.ToString("HH:mm", CultureInfo.InvariantCulture);
        ToDate.SelectedDate = end.Date;
        ToTime.Text = end.ToString("HH:mm", CultureInfo.InvariantCulture);
        _suppress = false;
        OpenConnections(false);
    }
    private void Preview_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PreviewGrid.SelectedItem is ConnectionReview row)
        {
            PreviewGrid.SelectedItem = null;
            OpenConnections(false, row.Key);
        }
    }

    private void OpenConnections(bool flagged, Endpoint? key = null)
    {
        _focus = key;
        Query.Clear();
        (flagged ? Filter1 : Filter0).IsChecked = true;
        ReviewGrid.SelectedItem = null;
        Tabs.SelectedIndex = 4;
    }

    private void TableMode_Click(object sender, RoutedEventArgs e)
    {
        bool expand = ReviewGrid.Columns[6].Visibility != Visibility.Visible;
        foreach (var column in ReviewGrid.Columns.Skip(6))
            column.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
        TableMode.Content = expand ? "Summary" : "More columns";
        ReviewGrid.RowHeight = expand ? 37 : 49;
    }

    private void Filter_Click(object sender, RoutedEventArgs e) => Filter();
    private void Filter_Changed(object sender, TextChangedEventArgs e)
    {
        if (Placeholder != null) Placeholder.Visibility = Query.Text.Length > 0 ? Visibility.Collapsed : Visibility.Visible;
        if (Tabs.SelectedIndex == 4) Filter();
    }

    private void Filter()
    {
        if (_data == null) return;
        var search = Query.Text.Trim();
        bool Match(ConnectionReview r) =>
            Filter1.IsChecked == true ? r.Flagged :
            Filter2.IsChecked == true ? r.IsNew :
            Filter3.IsChecked == true ? r.IsBaby :
            Filter4.IsChecked == true ? r.HeavyUpload :
            Filter5.IsChecked == true ? r.Regular : true;
        var rows = _data.Rows.Where(r => Match(r) &&
            (search.Length == 0 || r.Search.Contains(search, StringComparison.OrdinalIgnoreCase))).ToList();
        var key = _focus ?? (ReviewGrid.SelectedItem as ConnectionReview)?.Key;
        _binding = true;
        try
        {
            var sort = ReviewGrid.Items.SortDescriptions.ToArray();
            ReviewGrid.ItemsSource = rows;
            foreach (var s in sort) ReviewGrid.Items.SortDescriptions.Add(s);
            ReviewGrid.SelectedItem = rows.Find(r => r.Key == key) ?? rows.FirstOrDefault();
            if (_focus != null && ReviewGrid.SelectedItem != null) ReviewGrid.ScrollIntoView(ReviewGrid.SelectedItem);
            _focus = null;
        }
        finally { _binding = false; }
        ResultCount.Text = Loc.Pick($"{rows.Count:N0} of {_data.Rows.Count:N0} connections   ·   CSV uses the current filter",
            $"{rows.Count:N0} از {_data.Rows.Count:N0} ارتباط · CSV با فیلتر فعلی ذخیره می‌شود",
            $"{rows.Count:N0} من {_data.Rows.Count:N0} اتصال · يُحفظ CSV بالمرشح الحالي");
        NoResults.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowDetail();
    }

    private void Review_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_binding) ShowDetail();
    }

    private void ShowDetail()
    {
        var row = ReviewGrid.SelectedItem as ConnectionReview;
        Detail.DataContext = row;
        Detail.Visibility = row == null ? Visibility.Collapsed : Visibility.Visible;
        if (row == null || _data == null) return;
        Network.Text = string.Join("   ·   ", new[] { row.Socket, row.Owner, row.Country }.Where(s => s.Length > 0));
        Transfer.Text = $"↓  {Fmt(row.Received)}     ↑  {Fmt(row.Sent)}     ·   {row.Minutes:N0} {Loc.Pick("min active","دقیقه فعال","دقيقة نشطة")}";
        var points = _db.EndpointSeries(row.Key,_data.From,_data.To,Excl);
        var axis = AxisFor(points,_data.From,_data.To);
        FlowChart.SetData(points,axis.start,axis.end);
    }

    private void ViewApp_Click(object sender, RoutedEventArgs e)
    {
        if (ReviewGrid.SelectedItem is not ConnectionReview r) return;
        _suppress = true;
        AppSearch.Text = r.Path;
        _suppress = false;
        Tabs.SelectedIndex = 2;
    }

    private void ReviewIp_Click(object sender, RoutedEventArgs e)
    {
        if (ReviewGrid.SelectedItem is ConnectionReview r) ShowIpIntelligence(r.Ip, r.Key.Domain);
    }

    private async void ReviewVt_Click(object sender, RoutedEventArgs e)
    {
        if (ReviewGrid.SelectedItem is ConnectionReview r) await DoCheckAsync(r.Destination);
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (ReviewGrid.SelectedItem is not ConnectionReview r) return;
        try
        {
            System.Windows.Clipboard.SetText($"{r.App} · {r.Path}\n{r.Destination} · {r.Ip} · {r.Socket}\n" +
                $"{r.First} – {r.Last}\n{Transfer.Text}\n{r.Evidence}\n{r.Checks}");
            StatusText.Text = "Connection details copied.";
        }
        catch (System.Runtime.InteropServices.ExternalException) { StatusText.Text = "Clipboard busy. Try again."; }
    }

    private void Csv_Click(object sender, RoutedEventArgs e)
    {
        if (_data == null || _refreshing || !_rangeReady) { StatusText.Text = "Wait for a valid date range to finish loading."; return; }
        var data = _data;
        var rows = Tabs.SelectedIndex == 4 ? ReviewGrid.Items.Cast<ConnectionReview>().ToList() : data.Rows;
        if (rows.Count == 0) { StatusText.Text = "No rows to export."; return; }
        var save = new Microsoft.Win32.SaveFileDialog
        {
            Filter = "CSV file (*.csv)|*.csv", FileName = $"NETRA-{DateTime.Now:yyyyMMdd-HHmm}.csv"
        };
        if (save.ShowDialog(this) != true) return;
        try
        {
            using var writer = new StreamWriter(save.FileName, false, new UTF8Encoding(true));
            ConnectionReview.Export(writer, rows, data.From, data.To);
            StatusText.Text = $"Exported {rows.Count:N0} connections to {save.FileName}";
        }
        catch (Exception ex) { StatusText.Text = "Export failed · " + ex.Message; }
    }
}
