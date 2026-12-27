using System.Linq;
using System.Windows;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Firewall;
using NetWatch.Monitoring;
using WinForms = System.Windows.Forms;

namespace NetWatch;

public partial class App : System.Windows.Application
{
    private SettingsStore _store = null!;
    private Monitoring.HistoryMaintenance? _history;
    private Export.Delivery? _delivery;
    private Database _db = null!;
    private EtwCollector _collector = null!;
    private VirusTotalService _vt = null!;
    private FirewallManager _firewall = null!;
    private DailyChecker _daily = null!;
    private GeoEnricher _geo = null!;
    private WinForms.NotifyIcon _tray = null!;
    private WinForms.ToolStripMenuItem _clearAlertItem = null!;
    private MainWindow? _window;
    private long? _reviewOffered;
    private void OfferReview()
    {
        if(!_store.Current.Detectors.Enabled || !_store.Current.Detectors.ReviewWizard ||
           Windows.OfType<Controls.ReviewWindow>().Any())return;
        if(_collector.Engine.State(Database.Now) is not { Pending:true } state || state.Start==_reviewOffered)return;
        _reviewOffered=state.Start;
        ShowDashboard();
        _window?.OpenTrustReview();
    }
    private WinForms.ToolStripMenuItem? _alertCount;
    private readonly CancellationTokenSource _stopUpdates=new();
    private System.Threading.Timer? _summary,_serviceMonitor;
    private (int Open,int High,int Medium) _counts;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Keep the collector alive after the dashboard window is closed.
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        if(e.Args is ["--collector-service"])
        {
            if(Environment.UserInteractive){Shutdown(1);return;}
            using var service=new CollectorService();
            System.ServiceProcess.ServiceBase.Run(service);
            Shutdown(0);
            return;
        }

        if (e.Args.Length>0 && e.Args[0]=="--replay")
        {
            try
            {
                if(e.Args.Length!=2) throw new ArgumentException("Supply a JSONL file.");
                var result=Task.Run(()=>Detect.Replay.Run(e.Args[1])).GetAwaiter().GetResult();
                Console.WriteLine(result);
                Shutdown(0);
            }
            catch(Exception ex) { Console.Error.WriteLine(ex.Message); Shutdown(1); }
            return;
        }

        _store = new SettingsStore();
        Loc.Use(_store.Current.UiLanguage,_store.Current.SimpleMode);

        if (e.Args is ["--finish-install"] or ["--remove-installed-service"])
        {
            try
            {
                if (Distribution.Portable) throw new InvalidOperationException("Run the installed edition of NETRA.");
                if (e.Args[0] == "--remove-installed-service")
                {
                    Distribution.UninstallService();
                    Shutdown(0);
                    return;
                }
                Distribution.OfferUpgrade();
            }
            catch (Exception ex)
            {
                System.Windows.MessageBox.Show(ex.GetBaseException().Message, "NETRA", MessageBoxButton.OK, MessageBoxImage.Warning);
                Shutdown(1);
                return;
            }
        }

        if(e.Args is ["--update-collector"] or ["--update-and-open"])
        {
            try
            {
                bool reopen=e.Args[0]=="--update-and-open";
                string program=CollectorInstall.Upgrade(reopen);
                if(reopen)System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(program){
                    UseShellExecute=true,WorkingDirectory=System.IO.Path.GetDirectoryName(program)!});
                Shutdown(0);
            }
            catch(Exception ex)
            {
                System.Windows.MessageBox.Show(ex.GetBaseException().Message,"NETRA · Collector update");
                Shutdown(1);
            }
            return;
        }

        if(e.Args is ["--install-collector"])
        {
            try
            {
                DesktopUpgrade.RequestExit();
                var full=CollectorInstall.FullLocal(_store.Current,System.IO.File.Exists(Capture.NpcapSource.Driver));
                CollectorInstall.Install(full);
                _store.Save(full);
                Shutdown(0);
            }
            catch(Exception ex)
            {
                System.Windows.MessageBox.Show(ex.ToString(),"NETRA · Collector setup");
                Shutdown(1);
            }
            return;
        }

        if (_store.CredentialError)
            System.Windows.MessageBox.Show(CredentialVault.Error, "NETRA", MessageBoxButton.OK, MessageBoxImage.Warning);

        bool startMinimized = e.Args.Any(a =>
            a.Equals("--minimized", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("--tray", StringComparison.OrdinalIgnoreCase));

        if(!_store.Current.SetupComplete || e.Args.Contains("--setup") ||
            (e.Args is ["--finish-install"] && !CollectorInstall.Registered))
        {
            Theme.Apply("atlas");
            var chooser=new Controls.ChooseLanguageWindow();
            if(chooser.ShowDialog()!=true || chooser.Choice==null){Shutdown();return;}
            Loc.Save(_store,chooser.Choice);
            if(new Controls.PurposeWindow().ShowDialog()!=true){Shutdown();return;}
            var setup=new Controls.StartWindow(_store,CollectorInstall.Registered);
            if(setup.ShowDialog()!=true){Shutdown();return;}
            Loc.Use(_store.Current.UiLanguage,_store.Current.SimpleMode);
        }
        else if (!_store.Current.PurposeSeen && !_store.CredentialError && !startMinimized)
        {
            Theme.Apply("atlas");
            if (new Controls.PurposeWindow().ShowDialog()!=true) { Shutdown(); return; }
            var reviewed = _store.Current.Copy();
            reviewed.PurposeSeen = true;
            _store.Save(reviewed);
        }
        bool managed=CollectorInstall.Registered;
        if(!managed && CollectorInstall.SessionActive())
        {
            System.Windows.MessageBox.Show(Loc.Pick("NETRA is already collecting. Open it from the tray.",
                "پایش فعال است. برنامه را از کنار ساعت باز کنید.","الرصد نشط. افتح التطبيق من شريط النظام."),"NETRA");
            Shutdown();return;
        }
        _db = new Database(CollectorInstall.CurrentDatabase){ServiceManaged=managed};
        _db.Initialize();
        _db.Logging=()=>_store.Current.Detectors;
        try{_db.Response=new Response.ResponseService(_db,_store);}
        catch(Exception ex){_db.Health("warning","Response unavailable · "+ex.GetType().Name);}
        _delivery=new Export.Delivery(_db,()=>_store.Current,new Export.Sender(
            System.IO.Path.Combine(System.IO.Path.GetDirectoryName(_db.DbPath)!,"export")));
        _delivery.Start();
        Theme.Apply(_db.GetMeta("theme"));

        _vt = new VirusTotalService(_db, _store);
        _firewall = new FirewallManager();
        _daily = new DailyChecker(_db, _store, _vt, ManualNotice, ReportMalicious);
        _geo = new GeoEnricher(_db, _store);

        _collector = new EtwCollector(_db, _store);
        _=Task.Run(()=>RegionRanges.Refresh(_store.Current.EnableOnlineLookups,_stopUpdates.Token));
        _db.Ages.Start(_store,_collector.Engine,_stopUpdates.Token);
        _db.Feeds.Configure(_store.Current);
        _db.Feeds.Schedule(_stopUpdates.Token);
        _=Task.Run(()=>_db.Popularity.CheckMonthly(_store.Current,_stopUpdates.Token));
        _vt.Engine=_collector.Engine;
        _collector.Engine.LearningLeft(Database.Now);
        _collector.Engine.Changed += (alert,notify) =>
        {
            if(notify && _db.Visible(alert)) Notify(alert.Tier==3?NotifyLevel.Error:NotifyLevel.Warning,$"NETRA · {alert.Severity} · {alert.Score}",alert.Headline+"\n"+alert.App);
            if(!alert.Learning && alert.Tier>=2)UpdateCounts();
        };
        bool started=false;
        try
        {
            if(managed)
            {
                CollectorInstall.Update(_store.Current);
                _db.ServicePulse=CollectorInstall.Read();
            }
            else
            {
                _collector.Start();
                started=true;
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                "Failed to start traffic collection.\n" +
                "The app must be run as Administrator (ETW kernel tracing requires elevation).\n\n" + ex.Message,
                "NETRA", MessageBoxButton.OK, MessageBoxImage.Error);
        }

        if(!managed)
        {
            _db.Packets=new Capture.PacketService(_db,_store,_collector.Engine);
            _collector.Health=new Monitoring.CollectorHealth(_db,_collector,_store,started);
        }
        else
        {
            long seen=_db.ServicePulse?.Notice??0;
            _serviceMonitor=new System.Threading.Timer(_=>{
                var pulse=CollectorInstall.Read();
                _db.ServicePulse=pulse;
                if(pulse is not {Fresh:true})return;
                var old=Interlocked.Exchange(ref seen,pulse.Notice);
                if(pulse.Notice>old)
                    Dispatcher.BeginInvoke(()=>Notify(NotifyLevel.Warning,"NETRA",Loc.Pick("Review new alerts on the dashboard.","هشدارهای جدید را در داشبورد بررسی کنید.","راجع التنبيهات الجديدة في اللوحة.")));
            },null,TimeSpan.Zero,TimeSpan.FromSeconds(2));
        }
        var previous=Snapshot(_store.Current);
        _store.Changed+=()=>{
            if(managed)CollectorInstall.Update(_store.Current);
            UpdateCounts();
            _db.Feeds.Configure(_store.Current);
            var current=Snapshot(_store.Current);
            _db.Audit("settings",previous,current);
            previous=current;
        };
        SetupTray();
        UpdateCounts();
        _summary = new System.Threading.Timer(_ =>
        {
            UpdateCounts();
            _db.Feeds.Schedule(_stopUpdates.Token);
            if(DateTime.Now.Minute==0)
            {
                _=Task.Run(()=>RegionRanges.Refresh(_store.Current.EnableOnlineLookups,_stopUpdates.Token));
                try{_db.ExpireEvidence(Database.Now,_store.Current.Packets.KeepDays);}
                catch(Exception){_db.Health("warning","Packet evidence retention unavailable");}
            }
            _ = _db.Popularity.CheckMonthly(_store.Current,_stopUpdates.Token);
            try
            {
                if(_collector.Engine.Digest(Database.Now,true) is string digest)
                    Notify(NotifyLevel.Success,"NETRA · daily digest",digest[..Math.Min(245,digest.Length)]);
                Dispatcher.BeginInvoke(OfferReview);
            }
            catch(Exception ex){System.Diagnostics.Trace.WriteLine(ex);}
        },null,TimeSpan.FromMinutes(1),TimeSpan.FromMinutes(1));
        if(!managed)
        {
            _history=new Monitoring.HistoryMaintenance(_db,()=>_store.Current.Detectors.Storage);
            _history.Start();
        }
        _daily.Start();
        _geo.Start();
        RefreshAlertState(); // restore a red tray marker if a threat was pending from before

        if (!startMinimized || _db.Response?.Policy.Current!=null) ShowDashboard();
        Dispatcher.BeginInvoke(OfferReview);
    }

    private void UpdateCounts()
    {
        _=Task.Run(() =>
        {
            try
            {
                var count=_collector.Engine.Counts();
                Dispatcher.BeginInvoke(() => { _counts=count; RefreshAlertState(); });
            }
            catch(Exception ex) { System.Diagnostics.Trace.WriteLine(ex); }
        });
    }

    private void SetupTray()
    {
        _red=AppIcon.LoadAlertTrayIcon();
        _amber=AppIcon.Badge(System.Drawing.Color.Orange);
        _green=AppIcon.LoadTrayIcon();
        _tray = new WinForms.NotifyIcon
        {
            Icon = _green,
            Visible = true,
            Text = "NETRA — Network Monitor",
        };

        var menu = new WinForms.ContextMenuStrip();
        menu.Items.Add("Open dashboard", null, (_, _) => ShowDashboard());
        _alertCount=new WinForms.ToolStripMenuItem("Alerts") ;
        _alertCount.Click+=(_,_)=>{ShowDashboard(); _window?.OpenAlerts();};
        menu.Items.Add(_alertCount);
        var response=menu.Items.Add("Response…",null,(_,_)=>{ShowDashboard();_window?.OpenResponse();});
        menu.Opening+=(_,_)=>response.Text=_db.Response?.Policy.Current is {} active?active.Title+" · Review or exit…":"Response…";
        menu.Items.Add("Settings…", null, (_, _) => OpenSettings());
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Run VirusTotal check now", null, (_, _) => _daily.RunNow());
        menu.Items.Add("VirusTotal whitelist…", null, (_, _) => OpenWhitelist());
        menu.Items.Add("Malicious list…", null, (_, _) => { ShowDashboard(); _window?.OpenMaliciousList(); });
        _clearAlertItem = new WinForms.ToolStripMenuItem("Clear threat alert") { Enabled = false };
        _clearAlertItem.Click += (_, _) => ClearAlert();
        menu.Items.Add(_clearAlertItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());

        var autostart = new WinForms.ToolStripMenuItem("Start with Windows")
        {
            Checked = Autostart.IsEnabled(),
            CheckOnClick = true,
        };
        var revertingAutostart = false;
        autostart.CheckedChanged += (_, _) =>
        {
            if (revertingAutostart) return;
            if (autostart.Checked && !Autostart.IsInProtectedLocation())
            {
                var answer = System.Windows.MessageBox.Show(
                    "NETRA will start with administrator rights at every logon, but this copy " +
                    "is in a folder that normal programs can modify. Malware running as your user " +
                    "could replace NETRA.exe and gain administrator rights.\n\n" +
                    "Safer: move NETRA to C:\\Program Files\\NETRA first.\n\n" +
                    "Enable Start with Windows anyway?",
                    "NETRA — Security warning",
                    System.Windows.MessageBoxButton.YesNo,
                    System.Windows.MessageBoxImage.Warning,
                    System.Windows.MessageBoxResult.No);
                if (answer != System.Windows.MessageBoxResult.Yes)
                {
                    revertingAutostart = true;
                    autostart.Checked = false;
                    revertingAutostart = false;
                    return;
                }
            }
            try { Autostart.Set(autostart.Checked); _db.Audit("autostart",!autostart.Checked,Autostart.IsEnabled()); }
            catch { /* ignore registry write failures */ }
        };
        menu.Items.Add(autostart);

        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitApp());

        var labels=menu.Items.Cast<WinForms.ToolStripItem>().Where(i=>i!=_alertCount && i!=response).ToDictionary(i=>i,i=>i.Text??"");
        menu.Opening+=(_,_)=>{
            foreach(var pair in labels)pair.Key.Text=Loc.T(pair.Value);
            response.Text=Loc.T(response.Text??"");
            menu.RightToLeft=Loc.Rtl?WinForms.RightToLeft.Yes:WinForms.RightToLeft.No;
        };
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowDashboard();
        // Clicking the threat balloon opens the dashboard (where the banner + links live).
        _tray.BalloonTipClicked += (_, _) => ShowDashboard();
    }

    private void ShowDashboard()
    {
        if (_window == null)
        {
            _window = new MainWindow(_db, _collector, _store, _vt, _firewall, ReportMalicious);
            if(!_store.Current.TourSeen)
            {
                var target=_window;
                Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded,()=> {
                    if(target.IsVisible && target.IsEnabled && !_store.Current.TourSeen)target.HelpCenter(true);
                });
            }
            _window.AlertCleared += ClearAlert;
            _window.AlertStateChanged += RefreshAlertStateSafe;
            _window.Closed += (_, _) => _window = null;
        }

        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
            _window.WindowState = WindowState.Normal;
        _window.Activate();
        _window.RefreshAlertBanner();
    }

    private void OpenSettings()
    {
        var win = new SettingsWindow(_store,_db){Engine=_collector.Engine,OpenTrust=()=>{ShowDashboard();_window?.OpenTrustReview();}};
        if (_window != null && _window.IsVisible) win.Owner = _window;
        win.ShowDialog();
    }

    private void OpenWhitelist()
    {
        var win = new WhitelistWindow(_db);
        if (_window != null && _window.IsVisible) win.Owner = _window;
        win.ShowDialog();
    }

    private void ManualNotice(NotifyLevel level,string title,string message)
    {
        if(_collector.Engine.State(Database.Now).Learning)return;
        using var c=_db.Open();
        if(Alerts.EvidencePolicy.Reserve(c,Database.Now,_store.Current.Detectors))Notify(level,title,message);
    }
    private void Notify(NotifyLevel level, string title, string message)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if(_collector.Engine.State(Database.Now).Learning || _store.Current.Detectors.DoNotDisturb)return;
            var icon = level switch
            {
                NotifyLevel.Error => WinForms.ToolTipIcon.Error,
                NotifyLevel.Warning => WinForms.ToolTipIcon.Warning,
                _ => WinForms.ToolTipIcon.Info,
            };
            try { _tray?.ShowBalloonTip(12000, title, message, icon); } catch { /* ignore */ }
        });
    }

    // VT history is preserved. Only the graded engine may reserve interruptions.
    public void ReportMalicious(string dest, VtResult res)
    {
        string apps = "";
        try { apps = _db.GetAppNamesForDest(dest); } catch { /* ignore */ }

        var status = _db.GetMaliciousStatus(dest);
        _db.UpsertMalicious(dest, res.IsIp, res.Malicious, res.Total, apps, res.Link ?? "");

        if (status == "dismissed") return; // user said it's a false positive → never alarm again

        if(_collector.Engine.State(Database.Now).Learning || res.Malicious<_store.Current.Detectors.VtLevels[2] ||
           !_store.Current.Detectors.Enabled)return;
        var detail = $"{dest} ({res.Malicious} malicious of {res.Total} engines)";
        var appPart = string.IsNullOrEmpty(apps) ? "" : $"\nApp(s): {apps}";
        var msg = "⛔ Malicious destination flagged by VirusTotal:\n" + detail + appPart;

        _db.SetMeta(DailyChecker.AlertActiveKey, "1");
        _db.SetMeta(DailyChecker.AlertMsgKey, msg);
        _db.SetMeta(DailyChecker.AlertTimeKey, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture));
        _db.SetMeta(DailyChecker.AlertDestKey, dest);
        _db.SetMeta(DailyChecker.AlertLinkKey, res.Link ?? "");
        _db.SetMeta(DailyChecker.AlertAppsKey, apps);

        RefreshAlertStateSafe();
    }

    // Persistent threat marker: red tray icon + enabled "Clear" item + window banner,
    // driven by the alert flag in the database (survives restarts until cleared).
    private void RefreshAlertState()
    {
        bool learning=_collector.Engine.State(Database.Now).Learning;
        bool active = !learning && _db.GetMeta(DailyChecker.AlertActiveKey) == "1";
        if(learning)_counts=default;
        try
        {
            _tray.Icon = active || _counts.High>0 ? _red : _counts.Medium>0 ? _amber : _green;
            if(_alertCount!=null) _alertCount.Text=Loc.Pick($"Alerts · {_counts.Open} open · {_counts.High} urgent",$"هشدارها · {_counts.Open} باز · {_counts.High} فوری",$"التنبيهات · {_counts.Open} مفتوح · {_counts.High} عاجل");
            _tray.Text = active || _counts.High>0 ? Loc.Pick("NETRA — Indicator to review","NETRA — موردی برای بررسی دارید","NETRA — نشاط للمراجعة") : Loc.T("NETRA · Network monitor");
        }
        catch { /* ignore icon errors */ }
        if (_clearAlertItem != null) _clearAlertItem.Enabled = active;
        _window?.RefreshAlertBanner();
    }

    private void RefreshAlertStateSafe() => Dispatcher.BeginInvoke(new Action(RefreshAlertState));

    private System.Drawing.Icon _red = null!;
    private System.Drawing.Icon _amber = null!;
    private System.Drawing.Icon _green = null!;

    private void ClearAlert()
    {
        _db.SetMeta(DailyChecker.AlertActiveKey, "");
        RefreshAlertState();
    }

    private void ExitApp()
    {
        try { _daily.Stop(); } catch { /* ignore */ }
        try { _geo.Stop(); } catch { /* ignore */ }
        _collector.Health?.Dispose();
        try { _collector.Stop(); } catch { /* ignore */ }
        if (_tray != null)
        {
            _tray.Visible = false;
            _tray.Dispose();
        }
        Shutdown();
    }

    internal static object Snapshot(Settings s)=>new {
        s.ExcludePrivateRanges,s.ExcludedCidrs,s.ExcludedDomains,s.EnableOnlineLookups,s.AutoGeoLookup,
        s.DailyCheckEnabled,s.BabyDomainDays,vtKey=s.VirusTotalApiKey.Length>0,abuseKey=s.AbuseIpDbApiKey.Length>0,
        ipDbKey=s.IpDbApiKey.Length>0,hecToken=s.HecToken.Length>0,feedKey=s.FeedKey.Length>0,s.UiLanguage,s.SimpleMode,s.HideIran,s.TourSeen,s.Feeds,s.Packets,s.Response,s.Detectors
    };

    protected override void OnExit(ExitEventArgs e)
    {
        try { _daily?.Stop(); } catch { /* ignore */ }
        try { _geo?.Stop(); } catch { /* ignore */ }
        _history?.Dispose();
        _stopUpdates.Cancel();
        _db?.Response?.Dispose();
        _db?.Packets?.Dispose();
        _summary?.Dispose();
        _serviceMonitor?.Dispose();
        _collector?.Health?.Dispose();
        try { _collector?.Dispose(); } catch { /* ignore */ }
        _delivery?.Dispose();
        base.OnExit(e);
    }
}
