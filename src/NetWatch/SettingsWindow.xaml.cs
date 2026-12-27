using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch;

public partial class SettingsWindow : Window
{
    internal Action? OpenTrust;
    internal Alerts.AlertEngine? Engine;
    private void Detectors_Click(object sender,RoutedEventArgs e)
    {
        if(_db!=null)new Controls.CalibrationWindow(this,_store,_db,Engine??new(_db,()=>_store.Current.Detectors)).ShowDialog();
    }
    private void OpenHelp(bool tour)
    {
        new Controls.GuideWindow(this,_store,tour).ShowDialog();
        LanguageChoice.SelectedIndex=Loc.Index;
    }
    private void Guide_Click(object sender,RoutedEventArgs e)=>OpenHelp(false);
    private void Tour_Click(object sender,RoutedEventArgs e)=>OpenHelp(true);
    private void Response_Click(object sender,RoutedEventArgs e)
    {
        if(_db!=null)new Controls.ResponseWindow(this,_store,_db).ShowDialog();
    }
    private void Service_Click(object sender,RoutedEventArgs e)=>new Controls.ServiceWindow(this,_store).ShowDialog();
    private void Packets_Click(object sender,RoutedEventArgs e)
    {
        if(_db!=null)new Controls.PacketWindow(this,_store,_db).ShowDialog();
    }
    private void Feeds_Click(object sender,RoutedEventArgs e)
    {
        if(_db!=null)new Controls.FeedWindow(this,_store,_db).ShowDialog();
    }
    private void Trust_Click(object sender,RoutedEventArgs e)
    {
        if(OpenTrust==null)return;
        var show=OpenTrust;
        Close();
        Dispatcher.BeginInvoke(show);
    }
    private readonly SettingsStore _store;
    private readonly ObservableCollection<string> _cidrs = new();
    private readonly ObservableCollection<string> _domains = new();

    private readonly Database? _db;
    public SettingsWindow(SettingsStore store, Database? db = null)
    {
        InitializeComponent();
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        _store = store;
        _db = db;
        SimpleDisplay.IsChecked=store.Current.SimpleMode;HideIran.IsChecked=store.Current.HideIran;
        LanguageChoice.ItemsSource=Loc.Names;LanguageChoice.SelectedIndex=Loc.Index;
        AnalystOn.IsChecked=store.Current.AnalystTools;
        MapOn.IsChecked=store.Current.LiveMap;
        RanksOn.IsChecked=store.Current.Detectors.Behaviour.UsePopularityList;
        MonthlyRanks.IsChecked=store.Current.RefreshTranco;
        RankLimit.Text=store.Current.TrancoLimit.ToString();
        AboutTab.Checked+=(_,_)=>ShowRankStatus();
        Closed+=(_,_)=>rankStop.Cancel();
        SetStorage(store.Current.Detectors.Storage);
        StorageTab.Checked += RefreshStorage;

        var s = store.Current;
        var o = s.Detectors.Export;
        FileOn.IsChecked = o.File; Rotation.Text = o.RotateMB.ToString(); FlowOn.IsChecked = o.Flows;
        SyslogOn.IsChecked = o.Syslog; CollectorHost.Text = o.Host; CollectorPort.Text = o.Port.ToString();
        Transport.ItemsSource = new[] { "TLS", "TCP", "UDP" }; Transport.SelectedItem = o.Transport; CefOn.IsChecked = o.Cef;
        SplunkOn.IsChecked = o.Splunk; HecUrl.Text = o.Url; Token.Password = s.HecToken; IndexBox.Text = o.Index;
        ChkPrivate.IsChecked = s.ExcludePrivateRanges;
        ChkLoopback.IsChecked = s.IncludeLoopback;
        ChkOnline.IsChecked = s.EnableOnlineLookups;
        VtKeyInput.Password = s.VirusTotalApiKey;
        AbuseKeyInput.Password = s.AbuseIpDbApiKey;
        IpDbKeyInput.Password = s.IpDbApiKey;
        BabyDaysInput.Text = s.BabyDomainDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
        ChkDaily.IsChecked = s.DailyCheckEnabled;
        ChkGeo.IsChecked = s.AutoGeoLookup;
        foreach (var c in s.ExcludedCidrs) _cidrs.Add(c);
        foreach (var d in s.ExcludedDomains) _domains.Add(d);

        CidrList.ItemsSource = _cidrs;
        DomainList.ItemsSource = _domains;
    }

    readonly CancellationTokenSource rankStop=new();
    void ShowRankStatus()
    {
        try
        {
            RankStatus.Text=_db?.Popularity.Metadata() is {} m?
                $"{m.Rows:N0} registered domains   ·   List {m.Id}   ·   Checked {DateTimeOffset.FromUnixTimeMilliseconds(m.Checked).LocalDateTime:g}":
                "No ranking installed   ·   Detection works without a list.";
        }
        catch(Exception){RankStatus.Text="Local ranking unavailable.";}
    }

    int Limit()
    {
        if(int.TryParse(RankLimit.Text,out var limit) && limit is >=1 and <=1000000)return limit;
        AboutTab.IsChecked=true;
        throw new ArgumentException("Enter a rank limit between 1 and 1000000.");
    }

    async void RankAction(object sender,RoutedEventArgs e)
    {
        if(_db==null)return;
        bool clear=sender==ClearRanks;
        DownloadRanks.IsEnabled=ClearRanks.IsEnabled=BtnSave.IsEnabled=RankLimit.IsEnabled=false;
        try
        {
            RankStatus.Text=clear?"Clearing local ranking…":"Downloading and validating the ranking…";
            if(clear)await _db.Popularity.Clear(rankStop.Token);
            else await _db.Popularity.Refresh(Limit(),rankStop.Token);
            RanksOn.IsChecked=!clear;
            if(clear)MonthlyRanks.IsChecked=false;
            ShowRankStatus();
        }
        catch(ArgumentException ex){RankStatus.Text=ex.Message;}
        catch(Exception){RankStatus.Text="Ranking update failed. The previous list is unchanged. Check connectivity and try again.";}
        finally {DownloadRanks.IsEnabled=ClearRanks.IsEnabled=BtnSave.IsEnabled=RankLimit.IsEnabled=true;}
    }

    private void ResetStorage(object sender, RoutedEventArgs e) => SetStorage(new());
    private void SetStorage(StorageSettings s)
    {
        TrackFlows.IsChecked = s.TrackFlows; RecordDns.IsChecked = s.DnsEvents; DebugDns.IsChecked = s.DnsDebug;
        AutoHistory.IsChecked = s.AutoRetention; Vacuum.IsChecked = s.WeeklyVacuum;
        RawDays.Text = s.RawDays.ToString(); RollupDays.Text = s.RollupDays.ToString(); JobHour.Text = s.MaintenanceHour.ToString();
        TcpIdle.Text = s.TcpIdleSeconds.ToString(); UdpIdle.Text = s.UdpIdleSeconds.ToString();
        ShortWindow.Text = s.ShortFailureMs.ToString(); DedupWindow.Text = s.DnsDedupMs.ToString();
    }
    private StorageSettings ReadStorage()
    {
        static int Value(string s) => int.TryParse(s, out var v) ? v : -1;
        var o = new StorageSettings
        {
            TrackFlows = TrackFlows.IsChecked == true,
            DnsEvents = RecordDns.IsChecked == true,
            DnsDebug = DebugDns.IsChecked == true,
            AutoRetention = AutoHistory.IsChecked == true,
            WeeklyVacuum = Vacuum.IsChecked == true,
            RawDays = Value(RawDays.Text),
            RollupDays = Value(RollupDays.Text),
            MaintenanceHour = Value(JobHour.Text),
            TcpIdleSeconds = Value(TcpIdle.Text),
            UdpIdleSeconds = Value(UdpIdle.Text),
            ShortFailureMs = Value(ShortWindow.Text),
            DnsDedupMs = Value(DedupWindow.Text)
        };
        if (o.Validate() is { } why) { StorageTab.IsChecked = true; throw new ArgumentException(why); }
        return o;
    }
    private async void RefreshStorage(object sender, RoutedEventArgs e)
    {
        if (_db == null) return;
        try
        {
            static string Stamp(string? raw) => long.TryParse(raw, out long ms)
                ? DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime.ToString("g") : "Never";
            var data = await Task.Run(_db.StorageStats);
            HistorySize.Text = data.Size >= 1073741824 ? $"{data.Size / 1073741824d:N2} GiB" : $"{data.Size / 1048576d:N1} MiB";
            HistoryFlows.Text = data.Flows.ToString("N0"); HistoryQueries.Text = data.Dns.ToString("N0");
            HistoryState.Text = $"{data.Active:N0} open   ·   {data.Failed:N0} short failures   ·   {data.FlowHours:N0} flow hours   ·   {data.DnsHours:N0} DNS hours   ·   {data.Debug:N0} debug events";
            HistoryRuns.Text = $"Maintenance   {Stamp(data.LastMaintenance)}    ·    Compaction   {Stamp(data.LastVacuum)}" +
                (data.SuffixList ? "" : "    ·    Public suffix data unavailable");
        }
        catch (Exception ex) { HistoryState.Text = "History unavailable · " + ex.Message; }
    }

    private void BtnAddCidr_Click(object sender, RoutedEventArgs e)
    {
        var text = CidrInput.Text?.Trim() ?? "";
        if (text.Length == 0) return;
        if (!IsValidCidr(text))
        {
            System.Windows.MessageBox.Show(this, "Not a valid CIDR. Example: 10.0.0.0/8 or 2001:db8::/32",
                "NETRA", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!_cidrs.Contains(text)) _cidrs.Add(text);
        CidrInput.Clear();
    }

    private void BtnRemoveCidr_Click(object sender, RoutedEventArgs e)
    {
        if (CidrList.SelectedItem is string sel) _cidrs.Remove(sel);
    }

    private void BtnAddDomain_Click(object sender, RoutedEventArgs e)
    {
        var text = (DomainInput.Text?.Trim() ?? "").TrimStart('.').ToLowerInvariant();
        if (text.Length == 0) return;
        if (!_domains.Contains(text)) _domains.Add(text);
        DomainInput.Clear();
    }

    private void BtnRemoveDomain_Click(object sender, RoutedEventArgs e)
    {
        if (DomainList.SelectedItem is string sel) _domains.Remove(sel);
    }

    private Export.ExportSettings Outputs()
    {
        var o = new Export.ExportSettings
        {
            File = FileOn.IsChecked == true,
            Flows = FlowOn.IsChecked == true,
            RotateMB = int.Parse(Rotation.Text),
            Syslog = SyslogOn.IsChecked == true,
            Host = CollectorHost.Text.Trim(),
            Port = int.Parse(CollectorPort.Text),
            Transport = Transport.SelectedItem as string ?? "TLS",
            Cef = CefOn.IsChecked == true,
            Splunk = SplunkOn.IsChecked == true,
            Url = HecUrl.Text.Trim(),
            Index = IndexBox.Text.Trim()
        };
        o.Validate(Token.Password);
        return o;
    }
    private async void TestExport(object sender, RoutedEventArgs e)
    {
        TestOutput.IsEnabled = false;
        try
        {
            var o = Outputs();
            var sinks = new[] { "file", "syslog", "hec" }.Where(o.Enabled).ToArray();
            if (sinks.Length == 0) { System.Windows.MessageBox.Show(this, "Select an output first."); return; }
            var output = new Export.Sender(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(SettingsStore.DefaultPath())!, "export"));
            using var timeout = new CancellationTokenSource(15000);
            foreach (string sink in sinks)
                await output.Send(new(0, sink, "{\"test\":true}", "test", 0), o, Token.Password, timeout.Token);
            System.Windows.MessageBox.Show(this, "Test sent · " + string.Join(", ", sinks));
        }
        catch (Exception ex) { System.Windows.MessageBox.Show(this, "Delivery failed · " + ex.GetType().Name); }
        finally { TestOutput.IsEnabled = true; }
    }
    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(BabyDaysInput.Text, out int babyDays) || babyDays is < 1 or > 3650)
        {
            System.Windows.MessageBox.Show(this, "Enter a registration window between 1 and 3650 days.", "NETRA");
            BabyDaysInput.Focus();
            return;
        }
        if ((_cidrs.Any(x => int.TryParse(x.Split('/').Last(), out int prefix) && prefix < 8) ||
            _domains.Any(x => !x.Trim('.').Contains('.') || x.Contains('*') || x.Contains('%') || x.Contains('_'))) &&
            System.Windows.MessageBox.Show(this, "These broad exclusions can hide most traffic. Save anyway?",
                "Review exclusions", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        var settings = new Settings
        {
            PurposeSeen=_store.Current.PurposeSeen,SetupComplete=_store.Current.SetupComplete,UiLanguage=Loc.Codes[Math.Max(0,LanguageChoice.SelectedIndex)],TourSeen=_store.Current.TourSeen,
            SimpleMode=SimpleDisplay.IsChecked==true,HideIran=HideIran.IsChecked==true,
            AnalystTools=AnalystOn.IsChecked==true,
            LiveMap=MapOn.IsChecked==true,
            SavedSearches=_store.Current.SavedSearches,
            ExcludePrivateRanges = ChkPrivate.IsChecked == true,
            IncludeLoopback = ChkLoopback.IsChecked == true,
            EnableOnlineLookups = ChkOnline.IsChecked == true,
            VirusTotalApiKey = VtKeyInput.Password?.Trim() ?? "",
            AbuseIpDbApiKey = AbuseKeyInput.Password?.Trim() ?? "",
            IpDbApiKey = IpDbKeyInput.Password?.Trim() ?? "",
            BabyDomainDays = babyDays,
            DailyCheckEnabled = ChkDaily.IsChecked == true,
            AutoGeoLookup = ChkGeo.IsChecked == true,
            ExcludedCidrs = _cidrs.ToList(),
            ExcludedDomains = _domains.ToList(),
            Detectors = _store.Current.Detectors.Copy(),
            Response = _store.Current.Response,
            Packets = _store.Current.Packets,
            Feeds = _store.Current.Feeds,
            FeedKey = _store.Current.FeedKey,
            HecToken = Token.Password,
            DailyCheckTime = _store.Current.DailyCheckTime,
        };
        try
        {
            settings.TrancoLimit=Limit();
            settings.Detectors.Behaviour.UsePopularityList=RanksOn.IsChecked==true;
            settings.RefreshTranco=MonthlyRanks.IsChecked==true && settings.Detectors.Behaviour.UsePopularityList;
            var storage = ReadStorage();
            var prior = _store.Current.Detectors.Storage;
            if (storage.AutoRetention && (storage.RawDays < prior.RawDays || storage.RollupDays < prior.RollupDays || !prior.AutoRetention)
                && System.Windows.MessageBox.Show(this, "Old records outside the selected windows will expire during maintenance. Apply this retention policy?",
                "Review retention", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            settings.Detectors.Storage = storage;
            settings.Detectors.Export = Outputs();
            var old = _store.Current.Detectors.Export;
            var next = settings.Detectors.Export;
            if ((next.Syslog && old.Host != "" && (old.Host != next.Host || old.Port != next.Port) ||
                next.Splunk && old.Url != "" && old.Url != next.Url) &&
                System.Windows.MessageBox.Show(this, "Send any queued events to the new destination?", "Review export change",
                    MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            _store.Save(settings);
            if(Loc.Code!=settings.UiLanguage || Loc.Simple!=settings.SimpleMode)Loc.Use(settings.UiLanguage,settings.SimpleMode);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, "Could not save settings. " + ex.Message, "NETRA");
            return;
        }
        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private static bool IsValidCidr(string text)
    {
        var parts = text.Split('/');
        if (parts.Length != 2) return false;
        if (!System.Net.IPAddress.TryParse(parts[0], out var ip)) return false;
        if (!int.TryParse(parts[1], out var prefix)) return false;
        int max = ip.GetAddressBytes().Length * 8;
        return prefix >= 0 && prefix <= max;
    }
}
