using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Firewall;
using NetWatch.Models;

namespace NetWatch.Smoke;

// Offline by default. Live checks run only with explicit diagnostic switches.
internal static class Program
{
    private static void Check(bool ok, string description)
    {
        if (!ok) throw new Exception(description);
        Console.WriteLine("OK  " + description);
    }

    [STAThread]
    public static void Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        string folder = Directory.CreateTempSubdirectory("NetWatch-smoke-").FullName;
        try
        {
            if(args is ["--history-display",var archive]){LiveReview.MeasureDisplay(archive);return;}
            if(args is ["--verify-display"])
            {
                LiveReview.CheckService(folder,false);
                return;
            }
            if(args is ["--verify-collector"])
            {
                LiveReview.CheckService(folder);
                return;
            }
            if(args is ["--npcap-read"])
            {
                var store=new SettingsStore(Path.Combine(folder,"local.json"));
                store.Current.Packets=new(){NoticeAccepted=true,Enabled=true,SnapLength=4096,Evidence=false};
                var data=new Database(Path.Combine(folder,"test.db"));
                data.Initialize();
                using var monitor=new NetWatch.Capture.PacketService(data,store,new Alerts.AlertEngine(data,()=>store.Current.Detectors));
                for(int i=1;i<=6;i++)
                {
                    Thread.Sleep(5000);
                    var counter=monitor.Metrics;
                    Console.WriteLine($"{i*5}s · {counter.Summary} · {counter.Parsed} parsed · {counter.Invalid} invalid · {counter.Cpu:N2}% CPU");
                }
                Check(monitor.Metrics.Adapters>0 && monitor.Metrics.Received>0,"Live Npcap receives frames");
                Check(monitor.Metrics.Parsed>0 && monitor.Metrics.RingBytes==0,"Live metadata parsing without packet storage");
                return;
            }
            if(args is ["--live-review",var liveFile]){LiveReview.Run(liveFile,folder);return;}
            if(args is ["--local-review",var pathToCopy]){LocalReview.Measure(pathToCopy,folder);return;}
            if(args is ["--response-read"])
            {
                var policy=new Response.WindowsProfiles();
                Check(new[]{1,2,4}.Select(policy.Read).All(profile=>profile.Inbound is 0 or 1 && profile.Outbound is 0 or 1),
                    "Read Windows Firewall defaults for all profiles");
                Check(!new Response.WindowsRules().Exists("NetWatch_probe_"+Guid.NewGuid().ToString("N")),
                    "Query absent rule without changing the firewall");
                foreach(var permit in new Response.Permit[]{
                    new("Management","192.0.2.0/24",3389,6,true),new("DNS","2001:db8::53",53,17),
                    new("NetWatch export","192.0.2.1",8088,6,false,Environment.ProcessPath)})
                {
                    dynamic rule=Response.WindowsProfiles.Prepare("NetWatch_staged",permit);
                    Check(rule.Enabled && rule.Action==1 && rule.Direction==(permit.Inbound?1:2) && rule.Protocol==permit.Protocol,
                        "Unregistered Windows Firewall rule · "+permit.Purpose);
                }
                using var process=System.Diagnostics.Process.GetCurrentProcess();
                var root=new Detect.ProcessContext(Environment.ProcessPath!,process.Id,
                    new DateTimeOffset(process.StartTime).ToUnixTimeMilliseconds());
                var evidence=new Response.WindowsProcesses().Inspect(root,false);
                Check(Response.Containment.Same(root,evidence.Root) && evidence.Root.CommandLine==null,
                    "Live smoke process identity with command line disabled");
                Check(evidence.Modules.Any(x=>x.Sha256?.Length==64 && x.Signature.Status!="Unknown"),
                    $"Module hashes and signature status · {evidence.Modules.Length} modules");
                Check(evidence.Notes.Length==0,"Windows process tree and TCP table read "+string.Join(" ",evidence.Notes));
                var local=new Database(Path.Combine(folder,"local.db"));
                local.Initialize();
                var engine=new Alerts.AlertEngine(local,()=>new(){LearningMode=false});
                var signal=new Detect.Signal("fixture",95,"Read-only fixture",["test"],new(),Database.Now,root,"demo.example","192.0.2.1",443);
                var alert=engine.Submit(signal)!;
                var manager=new Response.Containment(local,new Response.WindowsProcesses(),new(local,new Response.WindowsRules()));
                var saved=manager.Execute(alert,evidence,new(),true,false);
                Check(File.Exists(Path.Combine(saved.Path,"modules.json")) && saved.Block==null && saved.Stopped==0 &&
                    !File.Exists(Path.Combine(saved.Path,"sample.zip")),"Own process evidence saved in an isolated folder");
                return;
            }
            if(args is ["--handshakes",var references]){HandshakeEvaluation.Run(references);return;}
            if(args is ["--tranco",var ranking]){RankingEvaluation.Run(folder,ranking);return;}
            if(args.Contains("--volume")){VolumeReplay.Run(folder);return;}
            var settings = new SettingsStore(Path.Combine(folder, "settings.json"));
            settings.Current.EnableOnlineLookups = false;
            var sample = "dummy-" + Guid.NewGuid().ToString("N");
            settings.Current.AbuseIpDbApiKey = sample;
            settings.Current.IpDbApiKey = sample;
            settings.Current.VirusTotalApiKey = sample;
            settings.Save(settings.Current);
            var path = Path.Combine(folder,"settings.json");
            var loaded = new SettingsStore(path).Current;
            Check(!File.ReadAllText(path).Contains(sample) && loaded.IpDbApiKey == sample &&
                loaded.AbuseIpDbApiKey == sample && loaded.VirusTotalApiKey == sample && !loaded.EnableOnlineLookups,
                "DPAPI settings round trip with dummy keys");
            settings.Save(new Settings { EnableOnlineLookups = false });
            var db = new Database(Path.Combine(folder, "fixture.db"));
            db.Initialize();
            db.Initialize();
            var feed = new DropFeed(folder);
            TestFeed(feed, folder);
            if (args.Contains("--check-public-feed"))
            {
                Console.WriteLine(feed.UpdateAsync().GetAwaiter().GetResult());
                feed.Load();
                Check(feed.Status.Contains("ranges"), "Fresh public list reload");
                File.Delete(Path.Combine(folder, "spamhaus-drop.json"));
                feed.Load();
            }
            TestReview(db, feed);
            ShowFixture(db, settings, args.FirstOrDefault(x => !x.StartsWith("--")),args.Contains("--profile-long")?6:args.Contains("--profile")?1:0);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(folder, recursive: true);
        }
    }

    private static void TestFeed(DropFeed feed, string folder)
    {
        string List(string range) => JsonSerializer.Serialize(new { cidr = range }) + "\n" +
            JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), records = 1 });
        string file = Path.Combine(folder, "spamhaus-drop.json");
        File.WriteAllText(file, JsonSerializer.Serialize(new[] { List("203.0.113.0/24"), List("2001:db8::/32") }));
        feed.Load();
        Check(feed.Match("203.0.113.42") != null && feed.Match("::ffff:203.0.113.1") != null &&
            feed.Match("2001:db8::1") != null && feed.Match("192.0.2.1") == null, "DROP prefix matching");
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddDays(-4));
        feed.Load();
        Check(feed.Match("203.0.113.1") == null, "Expired feed ignored");
        File.WriteAllText(file, "[]");
        feed.Load();
        Check(feed.Match("203.0.113.1") == null, "Incomplete feed ignored");
        File.Delete(file);
    }

    private static ConnectionDelta Sample(DateTime time, string app, string domain, int ip, long sent, long received, int port = 443)
        => new()
        {
            Day = time.ToString("yyyy-MM-dd"), ProcessName = app, ProcessPath = $@"C:\Apps\{app}",
            Domain = domain, RemoteIp = $"192.0.2.{ip}", RemotePort = port, Protocol = "TCP",
            BytesSent = sent, BytesReceived = received, FirstSeen = time.ToString("yyyy-MM-dd HH:mm:ss"),
            LastSeen = time.ToString("yyyy-MM-dd HH:mm:ss")
        };

    private static void TestReview(Database db, DropFeed feed)
    {
        var day = DateTime.Today.AddDays(-14);
        var from = day.ToString("yyyy-MM-dd HH:mm");
        var to = day.AddHours(1).ToString("yyyy-MM-dd HH:mm");
        var rows = Enumerable.Range(0,6).Select(i => Sample(day.AddMinutes(5*i),"test.exe","log.example",101,100,10)).ToList();
        rows.Add(Sample(day.AddMinutes(-1),"test.exe","log.example",101,50,5));
        rows.Add(Sample(day,"test.exe","log.example",101,12_000_000,20,8443));
        rows.Add(Sample(day,"test.exe","log.example",102,100,1_000));
        db.UpsertSamples(rows);
        var result = db.Review(from,to,[],30,feed);
        var regular = result.Rows.Single(x => x.Regular);
        Check(result.Rows.Count == 3 && result.Flags == 2 && !regular.IsNew && regular.Minutes == 6 &&
            result.Rows.Single(x => x.HeavyUpload).Key.Port == 8443, "App, IP, domain and port separation, periodic and outbound signals");
        Check(db.EndpointSeries(regular.Key,from,to,[]).Sum(x => x.BytesSent) == 600, "Detail totals");
        Check(db.Review(from,to,["log.example"],30,feed).Rows.Count == 0, "Exclusions");
        var local = db.LocalDomains("192.0.2.101",[]).Single();
        Check(local.ActiveDays == 2 && local.LocalLast == day.AddMinutes(25).ToString("yyyy-MM-dd HH:mm") &&
            db.LocalDomains("192.0.2.101",["log.example"]).Count == 0, "Local timeline and exclusions");
        db.UpsertVt("log.example",false,2,0,66,"","",0,"");
        Check(db.Review(from,to,[],30,feed).Rows.All(x => x.Priority == 3), "Recent VirusTotal results");
        db.UpsertMalicious("log.example",false,2,66,"test.exe","");
        db.SetMaliciousStatus("log.example","dismissed");
        Check(db.Review(from,to,[],30,feed).Flags == 2, "Dismissal does not hide independent signals");
        db.Remember("192.0.2.102","AbuseIPDB",80);
        db.Remember("log.example","RDAP",DateTimeOffset.UtcNow.AddDays(-10).ToUnixTimeSeconds());
        result = db.Review(from,to,[],30,feed);
        Check(db.LocalDomains("192.0.2.101",[]).Single().IsBaby, "Offline registration cache");
        Check(result.Rows.All(x => x.IsBaby) && result.Rows.Count(x => x.Priority == 3) == 1 &&
            db.Review(from,to,[],5,feed).Rows.All(x => !x.IsBaby), "Reputation and registration threshold");
        using var output = new StringWriter();
        ConnectionReview.Export(output, [regular with { App = "=test,\"data\"" }], from,to);
        Check(output.ToString().Contains("'=test,\"\"data\"\""), "Spreadsheet formula protection and quoting");
    }

    private static void Seed(Database db)
    {
        var seed = new Random(28);
        string[] apps = ["browser.exe","sync.exe","studio.exe","player.exe","mail.exe"];
        string[] hosts = ["media","storage","build","stream","inbox"];
        string[] countries = ["US","DE","CA","GB","NL"];
        var list = new List<ConnectionDelta>();
        var now = DateTime.Now;
        for (int j = 0; j < apps.Length; j++)
        {
            db.UpsertGeo($"192.0.2.{j+1}", countries[j], countries[j], hosts[j].ToUpperInvariant() + " Networks");
            for (int d = 0; d < 7; d++)
            {
                for (int m = 0; m < 1440; m += d == 0 ? 1 : 6)
                {
                    var t = now.Date.AddDays(-d).AddMinutes(m);
                    if (t > now) break;
                    double wave = Math.Pow(.51 + .49 * Math.Sin(.024*m + j*.32), 2);
                    var down = (long)((40_000+wave*1_400_000+Math.Pow(.5+.5*Math.Sin(.066*m),6)*890_000)
                        * (1+seed.NextDouble()*.8) / (j+1));
                    var up = (long)((10_000+Math.Pow(.5+.5*Math.Cos(.022*m),4)*810_000) * (1+seed.NextDouble())/(j+2));
                    list.Add(Sample(t, apps[j],hosts[j]+".example",j+1,up,down));
                }
            }
        }
        list.Add(Sample(now,"update.exe","relay.example",9,410_000,20_000));
        list.Add(Sample(now.AddMinutes(-3),"agent.exe","dropbox.example",10,95_000_000,140_000));
        list.Add(Sample(now.AddMinutes(-7),"helper.exe","portal.example",11,90_000,28_000));
        for (int i = 0; i < 12; i++)
            list.Add(Sample(now.AddMinutes(-5-15*i),"bridge.exe","ping.example",15,320_000,95_000));
        db.UpsertSamples(list);
        db.UpsertBatch(list);
        db.AddToWhitelist(new WhitelistEntry { Dest = "media.example" });
        db.AddToWhitelist(new WhitelistEntry { Dest = "storage.example", LastChecked = now.AddDays(-15).ToString("yyyy-MM-dd HH:mm:ss") });
        db.AddToWhitelist(new WhitelistEntry { Dest = "inbox.example" });
        db.UpsertVt("inbox.example",false,0,1,69,"","",0,"");
        var candidates = db.GetCheckCandidates(100, []).Select(x => x.Dest).ToArray();
        Check(candidates.Contains("storage.example") && !candidates.Contains("media.example") && candidates.Contains("inbox.example"),
            "Allowlist expiry and single suspicious result");
        db.UpsertVt("inbox.example",false,0,0,69,"","",0,"");
        db.Remember("192.0.2.9","AbuseIPDB",91);
        db.Remember("portal.example","RDAP",DateTimeOffset.UtcNow.AddDays(-3).ToUnixTimeSeconds());
    }

    private static void ShowFixture(Database db, SettingsStore store, string? output,int profile)
    {
        Seed(db);
        store.Current.Detectors.LearningMode=false;
        if(profile>0)
        {
            long end=Database.Now;
            var p=new NetWatch.Detect.ProcessContext(@"C:\Program Files\Browser\chrome.exe",Signature:"Valid");
            for(int i=14*24*60;i>0;i-=480)
            {
                var history=Enumerable.Range(i-479,480).Select(index=>new NetWatch.Detect.FlowEvent(
                    end-index*60000L,p,"192.0.2.77",443,Domain:"history.example",Sent:128,Received:1024)).ToArray();
                db.StoreEvents(history,[]);
                db.UpsertSamples(history.Select(f=>{
                    var stamp=DateTimeOffset.FromUnixTimeMilliseconds(f.TimeMs).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss");
                    return new ConnectionDelta{FirstSeen=stamp,LastSeen=stamp,ProcessPath=p.Path,ProcessName=p.Name,
                        Protocol=f.Protocol,Domain=f.Domain!,RemoteIp=f.RemoteIp,RemotePort=443,BytesReceived=f.Received,BytesSent=f.Sent};
                }).ToList());
            }
        }
        var app = new Application();
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
        app.Resources = new ResourceDictionary { Source = new Uri("/NETRA;component/Workspace.xaml", UriKind.Relative) };
        Theme.Apply("atlas");
        using (var normal = AppIcon.LoadTrayIcon())
        using (var alertIcon = AppIcon.LoadAlertTrayIcon())
            Check(normal.Width > 0 && alertIcon.Width > 0 && !ReferenceEquals(normal, System.Drawing.SystemIcons.Application), "NETRA tray and notification art");
        Loc.Use("en",store.Current.SimpleMode);
        var win = new MainWindow(db,new EtwCollector(db,store),store,
            new VirusTotalService(db,store),new FirewallManager(),(_,_)=>{})
        {
            Width = 1390, Height = 900, ShowInTaskbar = false, WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -5000, Top = -3000, ShowActivated = false
        };
        T Get<T>(string name) where T : class => (T)win.FindName(name);
        Get<CheckBox>("ChkAuto").IsChecked = false;
        win.Show();
        void Wait(Func<bool> ready)
        {
            var limit = DateTime.UtcNow.AddSeconds(12);
            do
            {
                var frame = new DispatcherFrame();
                Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () => frame.Continue = false);
                Dispatcher.PushFrame(frame);
                if (DateTime.UtcNow > limit) throw new Exception(Get<TextBlock>("StatusText").Text);
                Thread.Sleep(12);
            } while (!ready());
            win.UpdateLayout();
            if (Get<TextBlock>("StatusText").Text.StartsWith("Query error"))
                throw new Exception(Get<TextBlock>("StatusText").Text);
        }
        void Save(string name, Window? source = null)
        {
            if (output == null) return;
            Directory.CreateDirectory(output);
            Get<TextBlock>("StatusText").Text = "SAMPLE DATA     ·     Offline preview     ·     No live network capture";
            source ??= win;
            source.UpdateLayout();
            var root = (FrameworkElement)source.Content;
            var bmp = new RenderTargetBitmap((int)root.ActualWidth,(int)root.ActualHeight,96,96,PixelFormats.Pbgra32);
            // The window supplies the outer RTL transform, which would be
            // lost when rendering a detached content root.
            if(source.FlowDirection==FlowDirection.RightToLeft)bmp.Render(source);
            else bmp.Render(root);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bmp));
            using var stream = File.Create(Path.Combine(output, name + ".png"));
            png.Save(stream);
        }
        Wait(()=>!win.IsBusy);
        var tabs = Get<ListBox>("Tabs");
        Check(tabs.SelectedIndex==0 && Get<NetWatch.Controls.AlertsPane>("AlertsPanel").IsVisible,"Alerts opens by default");
        tabs.SelectedIndex=1;
        Wait(() => Get<DataGrid>("PreviewGrid").Items.Count > 0);
        Check(Get<TextBlock>("CaptureStatus").Text == "Capture inactive", "Stopped capture status");
        Save("overview");
        if(profile>0)
        {
            using var self=System.Diagnostics.Process.GetCurrentProcess();
            var cpu=self.TotalProcessorTime;
            var timer=System.Diagnostics.Stopwatch.StartNew();
            var frame=new DispatcherFrame();
            var tick=new DispatcherTimer{Interval=TimeSpan.FromSeconds(10)};
            var previousCpu=cpu;
            var previousSeconds=0d;
            int samples=0;
            tick.Tick+=(_,_)=>{
                self.Refresh();
                var currentCpu=self.TotalProcessorTime;
                var seconds=timer.Elapsed.TotalSeconds;
                var interval=100*(currentCpu-previousCpu).TotalSeconds/(seconds-previousSeconds)/Environment.ProcessorCount;
                if(profile>1)Console.WriteLine($"IDLE {seconds:F1}s · {interval:F2}% CPU · {self.WorkingSet64/1048576d:F1} MiB");
                previousCpu=currentCpu;
                previousSeconds=seconds;
                if(++samples>=profile){tick.Stop();frame.Continue=false;}
            };
            tick.Start();
            Dispatcher.PushFrame(frame);
            self.Refresh();
            double percent=100*(self.TotalProcessorTime-cpu).TotalSeconds/timer.Elapsed.TotalSeconds/Environment.ProcessorCount;
            Console.WriteLine($"PROFILE 14 days · 20160 observations + samples · {timer.Elapsed.TotalSeconds:F2}s idle · {percent:F2}% total CPU · {self.WorkingSet64/1048576d:F1} MiB working set · {self.PrivateMemorySize64/1048576d:F1} MiB private · capture and auto-refresh off");
            win.Hide();
            return;
        }
        var plot = Get<NetWatch.Controls.TrafficChart>("OverviewChart");
        foreach (var mode in Enum.GetValues<NetWatch.Controls.PlotStyle>())
        {
            var control = Get<RadioButton>("Plot" + mode);
            control.IsChecked = true;
            control.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
            Check(plot.Mode == mode, "Chart switch " + mode);
            Wait(() => true);
            if (mode == NetWatch.Controls.PlotStyle.Bars) Save("bars");
        }
        var area = Get<RadioButton>("PlotArea");
        area.IsChecked = true;
        area.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
        Get<DataGrid>("PreviewGrid").SelectedIndex = 0;
        var grid = Get<DataGrid>("ReviewGrid");
        Wait(() => grid.SelectedItem != null);
        Check(((ConnectionReview)grid.SelectedItem).Priority == 3, "Overview opens selected evidence");
        Save("connections");
        Get<Button>("TableMode").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(grid.Columns.Last().Visibility == Visibility.Visible, "Expanded table");
        Get<Button>("TableMode").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(grid.Columns.Last().Visibility == Visibility.Collapsed, "Summary table");
        var flagged = Get<RadioButton>("Filter1");
        flagged.IsChecked = true;
        flagged.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
        Check(grid.Items.Count > 0 && grid.Items.Cast<ConnectionReview>().All(x => x.Flagged), "Flagged connections only");
        Get<RadioButton>("Filter0").IsChecked = true;
        Get<TextBox>("Query").Text = "portal.example";
        Check(grid.Items.Count == (DateTime.Now.TimeOfDay.TotalMinutes >= 7 ? 1 : 0), "Search narrows displayed results");
        Get<TextBox>("Query").Clear();
        var engine=new NetWatch.Alerts.AlertEngine(db,()=>store.Current.Detectors);
        var ts=Database.Now;
        var sample=new NetWatch.Detect.ProcessContext(@"C:\Users\Public\svchost.exe",122,ts-60000,
            Sha256:new string('A',64),Signature:"Unsigned",SignatureSource:"embedded",ParentPid:102,Parent:@"C:\Windows\explorer.exe",
            User:@"EXAMPLE\Analyst",CommandLine:"svchost.exe",FileCreatedMs:ts-70000,Zone:3,OriginalFilename:"notepad.exe");
        var flows=new NetWatch.Detect.FlowEvent[]{
            new(ts-240000,new(@"C:\Windows\System32\notepad.exe",Signature:"Valid"),"192.0.2.7",443,Domain:"assets.example"),
            new(ts-190000,new(@"C:\Windows\System32\certutil.exe",Signature:"Valid"),"192.0.2.8",443,Domain:"cache.example"),
            new(ts-35000,new(@"C:\Temp\agent.exe",Signature:"Unsigned"),"192.0.2.10",80,Domain:"events.example"),
            new(ts,sample,"192.0.2.9",443,Domain:"relay.example")};
        var rules=new NetWatch.Detect.ProcessRules(()=>store.Current.Detectors);
        var baseline=new NetWatch.Detect.FirstSeenDetector(()=>store.Current.Detectors);
        foreach(var flow in db.StoreEvents(flows,[]))
            foreach(var finding in rules.Evaluate(flow).Concat(baseline.Evaluate(flow)))engine.Submit(finding);
        Check(grid.ContextMenu?.Items.OfType<MenuItem>().Any(item=>item.Name=="ExportRows")==true,"CSV available from grid");
        tabs.SelectedIndex = 0;
        Wait(() => !win.IsBusy);
        var alerts=Get<NetWatch.Controls.AlertsPane>("AlertsPanel");
        Check(((DataGrid)alerts.FindName("Rows")).Items.Count>0,"Alerts view shows stored evidence");
        Save("alerts");
        var policy=new NetWatch.Detect.BehaviourPolicy(()=>store.Current.Detectors,db);
        var regular=Enumerable.Range(0,231).Select(i=>new NetWatch.Detect.FlowEvent(ts-13900000+i*60000L+7000*(i%3),
            sample,"192.0.2.9",443,Domain:"relay.example",Sent:380,Received:120)).ToArray();
        db.StoreEvents(regular,[]);
        var signal=new NetWatch.Detect.BeaconDetector(policy).Detect(regular,ts,false,0).Single();
        var beacon=engine.Submit(signal)!;
        var evidence=new NetWatch.Controls.BehaviourWindow(win,db,beacon){ShowInTaskbar=false,ShowActivated=false,
            WindowStartupLocation=WindowStartupLocation.Manual,Left=-5000,Top=-3000};
        evidence.Show();
        Wait(()=>evidence.IsLoaded);
        Save("beacon",evidence);
        var events=evidence.Events();Wait(()=>events.IsCompleted);
        Check(events.GetAwaiter().GetResult().Count>=regular.Length,"Beacon chart opens its retained timeline");
        evidence.Close();
        var parameters=new NetWatch.Controls.BehaviourSettingsWindow(win,store,db){ShowInTaskbar=false,ShowActivated=false,
            WindowStartupLocation=WindowStartupLocation.Manual,Left=-5000,Top=-3000};
        parameters.Show();
        Wait(()=>parameters.IsLoaded);
        for(int i=1;i<=9;i++)
        {
            parameters.Select(i);
            Wait(()=>true);
            Check(parameters.LayoutFits,"Settings pane fits · "+i);
            if(i==1)Save("behaviour",parameters);
        }
        Check(((ListBox)parameters.FindName("Sections")).SelectedIndex==9,"All nine behaviour rule settings render");
        parameters.Close();
        var dns=Enumerable.Range(0,218).Select(i=>new NetWatch.Detect.DnsEvent(
            ts-ts%3600000L-3600000L+i*14550L,sample,$"a6h54ke2rbx9zm03sf8w1cd7pqg4nv{i:d4}.telemetry.example",
            16,"NOERROR",[]){RegisteredDomain="telemetry.example"}).ToArray();
        db.StoreEvents([],dns);
        var dnsSignal=new NetWatch.Detect.TunnelDetector(policy).Detect(dns,db,ts,0).Single();
        var upload=new NetWatch.Detect.FlowEvent(ts-100,sample,"192.0.2.48",443,Domain:"transfer.example",Sent:64*1048576L,Received:2000);
        db.StoreEvents([upload],[]);
        var burst=new NetWatch.Detect.UploadDetector(policy).Detect(db,ts,ts-1000).First(s=>s.Detector=="upload_single");
        foreach(var (eventSignal,title) in new[]{(dnsSignal,"dns-behaviour"),(burst,"upload")})
        {
            var a=engine.Submit(eventSignal)!;
            var view=new NetWatch.Controls.BehaviourWindow(win,db,a){ShowInTaskbar=false,ShowActivated=false,
                WindowStartupLocation=WindowStartupLocation.Manual,Left=-5000,Top=-3000};
            view.Show();Wait(()=>view.IsLoaded);
            Save(title,view);
            var timeline=view.Events();Wait(()=>timeline.IsCompleted);
            Check(timeline.GetAwaiter().GetResult().Count>0,"Evidence and timeline · "+title);
            view.Close();
        }
        store.Current.Detectors.LearningMode=true;
        engine.Reset(ts-360000);
        foreach(var flow in db.StoreEvents(flows,[]))
            foreach(var finding in rules.Evaluate(flow).Concat(baseline.Evaluate(flow)))engine.Submit(finding);
        var paneRefresh=alerts.RefreshAsync(DateTime.Now.AddHours(-2).ToString("yyyy-MM-dd HH:mm"),DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
        Wait(()=>paneRefresh.IsCompleted);
        paneRefresh.GetAwaiter().GetResult();
        Check(((DataGrid)alerts.FindName("Rows")).Items.Count==0 && ((Button)alerts.FindName("Preliminary")).IsVisible,"Learning hides alerts and shows quiet preliminary indicator");
        Save("learning");
        var vendorFlows = new[] { "github.com", "api.github.com", "raw.githubusercontent.com" }
            .SelectMany(host => new[] { sample, sample with {Path=@"C:\Program Files\Example\Browser.exe",Pid=150} }
                .Select(p => new NetWatch.Detect.FlowEvent(ts-1000,p,"192.0.2.121",443,Domain:host))).ToArray();
        db.StoreEvents(vendorFlows,vendorFlows.Select(f =>
            new NetWatch.Detect.DnsEvent(ts-2000,f.Process,f.Domain!,1,"NOERROR",[f.RemoteIp])).ToArray());
        engine.ChangeLearning(Database.Now,0);
        var review=new NetWatch.Controls.ReviewWindow(win,engine,store,null){ShowInTaskbar=false,ShowActivated=false,
            WindowStartupLocation=WindowStartupLocation.Manual,Left=-5000,Top=-3000};
        review.Show();
        Wait(()=>review.Ready);
        Save("trust",review);
        for(int i=1;i<=5;i++)
        {
            review.Step(i);
            Wait(()=>review.Ready);
            if (i==1)
            {
                var body=(StackPanel)review.FindName("Body");
                var switches=body.Children.OfType<Border>().Select(b => (StackPanel)b.Child)
                    .SelectMany(c => c.Children.OfType<CheckBox>())
                    .Where(b => b.Tag is NetWatch.Alerts.VendorPreference).ToArray();
                var site=switches.Single(b => b.Tag is NetWatch.Alerts.VendorPreference {Host:"github.com"});
                var shared=switches.Where(b => b.Tag is NetWatch.Alerts.VendorPreference {Host:"raw.githubusercontent.com"}).ToArray();
                Check(site.IsEnabled && site.IsChecked==true && shared.Length==2 &&
                    shared.All(b=>b.IsEnabled && b.IsChecked==false),"Official and hosted names have usable switches");
                Save("vendor-services",review);
                var save=(Button)review.FindName("SaveServices");
                site.IsChecked=false;
                shared[0].IsChecked=true;
                Check(save.IsEnabled && shared[1].IsChecked==false,"Switching one shared client does not affect the other");
                save.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                var saved=engine.Review(Database.Now).Vendors;
                Check(!save.IsEnabled && saved.Any(v=>v.Host=="github.com" && !v.Enabled)
                    && saved.Count(v=>v.Host=="raw.githubusercontent.com" && v.Enabled)==1,
                    "Save vendor preferences directly without finishing the review");
                site.IsChecked=true;
                shared[0].IsChecked=false;
                save.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Check(engine.Review(Database.Now).Vendors.Any(v=>v.Host=="github.com" && v.Enabled),
                    "Restore the normal vendor default");
            }
            if(i==3)Save("needs-review",review);
            if(i==4)Save("preview",review);
        }
        review.Close();
        Check(engine.Review(Database.Now).Risks>=1,"Trust wizard, risk admission and preview");
        store.Current.Detectors.LearningMode=false;
        var investigation=NetWatch.Controls.ExploreWindow.FromAlert(win,win,db,store,beacon,"beacon");
        investigation.ShowInTaskbar=false;investigation.ShowActivated=false;
        investigation.WindowStartupLocation=WindowStartupLocation.Manual;
        investigation.Left=-5000;investigation.Top=-3000;
        investigation.Show();
        Wait(()=>investigation.IsLoaded && !investigation.Busy);
        Check(investigation.Mode==1 && investigation.Results.Items.Count>=regular.Length,
            "Beacon opens filtered timeline · "+investigation.Status.Text);
        Check(investigation.Results.Columns[1].ActualWidth>=160 && investigation.Results.Columns[4].ActualWidth>=130 &&
            investigation.Results.Columns[9].ActualWidth>=100,"Timeline clock, address and risk remain readable");
        Save("timeline",investigation);
        int allStarts=investigation.Results.Items.Count;
        investigation.ZoomInto(ts-700000,ts-100000);
        Wait(()=>!investigation.Busy);
        Check(investigation.Results.Items.Count>0 && investigation.Results.Items.Count<allStarts,"Zoom narrows timeline and table");
        investigation.ResetZoom.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Wait(()=>!investigation.Busy);
        Check(investigation.Results.Items.Count==allStarts,"Reset restores the original beacon window");
        InvestigationFixture.Seed(db,ts);
        foreach(var (view,title) in new[]{(0,"search"),(2,"tree"),(3,"graph"),(4,"map")})
        {
            investigation.Navigate("",view);
            Wait(()=>!investigation.Busy);
            investigation.UpdateLayout();
            Save(title,investigation);
            Check(view switch{0=>investigation.Results.Items.Count>0,2=>investigation.Families.Items.Count>0,
                _=>investigation.Picture.Drawn>=6},"Explore "+title+" · "+investigation.Status.Text);
        }
        investigation.Navigate("proc:browser",0);
        Wait(()=>!investigation.Busy);
        investigation.SaveQuery.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(store.Current.SavedSearches.Contains("proc:browser"),"Saved search persisted through Settings");
        investigation.Navigate("proc:unseen",0);
        Wait(()=>!investigation.Busy);
        Check(investigation.Results.Items.Count==0 && investigation.Empty.IsVisible,"No results view");
        investigation.Navigate("sent:no",0);
        Wait(()=>!investigation.Busy);
        Check(investigation.Status.Text.Contains("Invalid"),"Invalid filters stay local");
        investigation.Close();
        void CaptureDialog(string name,Window dialog)
        {
            dialog.ShowInTaskbar=false;dialog.ShowActivated=false;
            dialog.WindowStartupLocation=WindowStartupLocation.Manual;
            dialog.Left=-5000;dialog.Top=-3000;
            dialog.Show();
            Wait(()=>dialog.IsLoaded && (dialog is not NetWatch.Controls.TuningWindow weekly || weekly.Ready) &&
                (dialog is not NetWatch.Controls.FeedWindow sources || sources.Ready) &&
                (dialog is not NetWatch.Controls.PacketWindow packets || packets.Ready) &&
                (dialog is not NetWatch.Controls.FingerprintsWindow history || history.Ready));
            Save(name,dialog);
            Check(dialog.ActualWidth>600 && dialog.ActualHeight>400,"Dialog · "+name);
            dialog.Close();
        }
        var handshakeFlow=db.StoreEvents([new NetWatch.Detect.FlowEvent(ts-1000,
            new(@"C:\Program Files\Example\Browser.exe",123),"192.0.2.231",443,Domain:"portal.example",LocalIp:"192.0.2.11",LocalPort:56001)],[]).Single();
        var tuple=new NetWatch.Capture.SocketKey("192.0.2.11",56001,"192.0.2.231",443,"TCP");
        var clientHello=new NetWatch.Capture.Hello(Ja3:new string('b',32),Ja4:"t13d1516h2_8daaf6152771_e5627efa2ab1",
            Sni:"portal.example",Alpn:"h2",Version:0x304);
        db.SavePacket(handshakeFlow,new(ts-1000,tuple,true,"TLS",clientHello));
        db.SavePacket(handshakeFlow,new(ts-990,tuple,false,"TLS",new(Ja3S:new string('c',32),ServerHash:"8de756fabcd1",Version:0x304)));
        var tlsRow=db.Investigate(new(ts-2000,ts,"ja4:"+clientHello.Ja4)).Single();
        Check(tlsRow.JA3==clientHello.Ja3 && tlsRow.Sni=="portal.example","Fingerprint search with ETW process");
        var firstRun = new NetWatch.Controls.PurposeWindow();
        Check(firstRun.Languages.SelectedIndex == 0 && firstRun.Introduction.Locale == "en", "First launch defaults to English");
        firstRun.Languages.SelectedIndex = 1;
        Check(Loc.Code == "fa" && firstRun.Introduction.Locale == "fa" && firstRun.FlowDirection == FlowDirection.RightToLeft,
            "Introduction switches to Persian before setup");
        firstRun.Languages.SelectedIndex = 2;
        Check(Loc.Code == "ar" && firstRun.Introduction.Locale == "ar", "Introduction switches to Arabic");
        firstRun.Languages.SelectedIndex = 0;
        Check(firstRun.FlowDirection == FlowDirection.LeftToRight && Loc.Code == "en", "Return to English before setup");
        CaptureDialog("choose-language", firstRun);
        foreach(var code in new[]{"fa","ar","en"})
        {
            var help=new NetWatch.Controls.GuideWindow(win,store,true);
            help.Languages.SelectedIndex=Array.IndexOf(Loc.Codes,code);
            Wait(()=>!win.IsBusy);
            Check(Loc.Code==code && store.Current.UiLanguage==code,"Select and persist "+code);
            var purpose = new NetWatch.Controls.PurposeWindow();
            Check(purpose.Introduction.Locale == code && purpose.Introduction == help.Topics.SelectedItem as NetWatch.Controls.Lesson,
                "Same first-run and tour introduction " + code);
            CaptureDialog("purpose-" + code, purpose);
            Check(help.Topics.Items.Count==8 && help.Sheet.Children.Count==4,"Tour "+code);
            help.Next.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Check(help.Topics.SelectedIndex==1,"Advance tour "+code);
            CaptureDialog("tour-"+code,help);
            CaptureDialog("welcome-"+code,new NetWatch.Controls.StartWindow(new SettingsStore(Path.Combine(Path.GetDirectoryName(db.DbPath)!,"welcome.json")),false));
            var warning=new NetWatch.Controls.BlockReview(win,"domain","store.example",0,["192.0.2.1","192.0.2.2"],10,true);
            Check(!warning.Apply.IsEnabled && warning.Acknowledge.IsChecked==false,"Block starts unconfirmed "+code);
            warning.Acknowledge.IsChecked=true;
            Check(warning.Apply.IsEnabled,"Block enabled after acknowledgment "+code);
            warning.Acknowledge.IsChecked=false;
            Check(!warning.Apply.IsEnabled,"Block disabled when unchecked "+code);
            CaptureDialog("block-"+code,warning);
            var guide=new NetWatch.Controls.GuideWindow(win,store,false);
            Check(guide.Topics.SelectedItem as NetWatch.Controls.Lesson == purpose.Introduction, "Destination guidance opens first " + code);
            Check(guide.Topics.Items.Count>=31,"Reference "+code);
            for(int i=0;i<guide.Topics.Items.Count;i++)
            {
                guide.Topics.SelectedIndex=i;
                if(guide.Sheet.Children.Count!=4)throw new Exception("Incomplete help page "+code);
            }
            Check(guide.Next.IsEnabled && guide.Topics.SelectedIndex==guide.Topics.Items.Count-1,"Every lesson "+code);
            guide.Search.Text="Ctrl+K";
            Check(guide.Topics.Items.Count>0 && guide.Topics.Items.Count<12,"Guide keyword "+code);
            guide.Search.Clear();guide.Topics.SelectedIndex=0;
            CaptureDialog("guide-"+code,guide);
            Check(win.FlowDirection==(code=="en"?FlowDirection.LeftToRight:FlowDirection.RightToLeft),"Reading direction "+code);
            if(code!="en")
            {
                win.Tabs.SelectedIndex=1;
                Wait(()=>!win.IsBusy);
                Check(Get<TextBlock>("AtlasHint").Text == Loc.T("Search this device’s history for an IP or domain"), "Atlas search hint " + code);
                Save("atlas-"+code,win);
                win.Tabs.SelectedIndex=0;
                Wait(()=>!win.IsBusy);
                Check(win.AlertsPanel.Queue.ItemTemplate!=null,"Localised filters "+code);
                Save("alerts-"+code,win);
                if(code=="fa")
                {
                    var icon=NetWatch.Controls.ProgramIcon.Read(Path.Combine(Environment.SystemDirectory,"notepad.exe"));
                    Wait(()=>icon.IsCompleted);
                    Check(icon.Result is {IsFrozen:true},"Extract local Windows executable icon");
                    var link=new NetWatch.Controls.LinkText{Value="T1071.004 · https://attack.mitre.org/"};
                    Check(link.Inlines.OfType<System.Windows.Documents.Hyperlink>().Count()==2,"MITRE and HTTPS links");
                    Check(win.FontFamily.Source.Contains("Vazirmatn") && Fonts.GetFontFamilies(new Uri("pack://application:,,,/NETRA;component/Resources/"))
                        .Any(f=>f.FamilyNames.Values.Contains("Vazirmatn")),"Embedded Persian typeface");
                    var drawing=new DrawingGroup();
                    using(var dc=drawing.Open())
                        dc.DrawText(new FormattedText("پایش شبکه",CultureInfo.GetCultureInfo("fa-IR"),FlowDirection.RightToLeft,
                            new Typeface(win.FontFamily,FontStyles.Normal,FontWeights.Normal,FontStretches.Normal),16,Brushes.White,1),new Point(0,0));
                    static IEnumerable<GlyphRunDrawing> Glyphs(Drawing d)
                    {
                        if(d is GlyphRunDrawing glyph)yield return glyph;
                        if(d is DrawingGroup group)
                            foreach(var run in group.Children.SelectMany(Glyphs))yield return run;
                    }
                    var faces=Glyphs(drawing).SelectMany(g=>g.GlyphRun.GlyphTypeface.FamilyNames.Values).Distinct().ToList();
                    Check(faces.Contains("Vazirmatn"),"Persian glyphs rendered in Vazirmatn · "+string.Join(",",faces));
                    Check(win.AppsGrid.ContextMenu?.Items.OfType<MenuItem>().Any(item=>item.Header?.ToString() is "Copy cell" or "کپی این خانه")==true,
                        "Grid copy action");
                    CaptureDialog("facts-fa",new NetWatch.Controls.FactsWindow(win,beacon,engine.Facts(beacon)));
                    void ToggleOption(string key,bool value)
                    {
                        var toggle=Get<CheckBox>(key);
                        toggle.IsChecked=value;
                        toggle.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        Wait(()=>!win.IsBusy);
                    }
                    ToggleOption("SimpleView",false);
                    Check(!Loc.Simple && !store.Current.SimpleMode,"Advanced display mode");
                    Save("advanced-fa",win);
                    ToggleOption("SimpleView",true);
                    Check(Loc.Simple && store.Current.SimpleMode,"Simple display mode");
                    ToggleOption("IranFilter",false);
                    Check(!store.Current.HideIran && !db.HideIran,"Show all destinations");
                    ToggleOption("IranFilter",true);
                    Check(store.Current.HideIran && db.HideIran,"Restore destination filter");
                }
                CaptureDialog("response-"+code,new NetWatch.Controls.ResponseWindow(win,store,db,
                    new NetWatch.Response.Isolation(db,new PreviewProfiles())));
                CaptureDialog("settings-"+code,new SettingsWindow(store,db));
                var map=new NetWatch.Controls.ExploreWindow(win,win,db,store,ts-86400000,ts,"",4){
                    ShowInTaskbar=false,ShowActivated=false,WindowStartupLocation=WindowStartupLocation.Manual,Left=-5000,Top=-3000};
                map.Show();Wait(()=>!map.Busy && map.IsLoaded);
                Check(map.Picture.Drawn>0 && map.Title==Loc.T("NETRA · Investigate"),"Localised map "+code);
                Save("map-"+code,map);map.Close();
            }
        }
        CaptureDialog("response",new NetWatch.Controls.ResponseWindow(win,store,db,
            new NetWatch.Response.Isolation(db,new PreviewProfiles())));
        CaptureDialog("contain",new NetWatch.Controls.ContainWindow(win,store,db,beacon with{
            Process=handshakeFlow.Process with{CreatedMs=ts-75000}}));
        CaptureDialog("packets",new NetWatch.Controls.PacketWindow(win,store,db));
        CaptureDialog("fingerprints",new NetWatch.Controls.FingerprintsWindow(win,db,handshakeFlow.Process.ImageKey));
        CaptureDialog("tls",new NetWatch.Controls.TlsWindow(win,tlsRow));
        CaptureDialog("detectors",new NetWatch.Controls.CalibrationWindow(win,store,db,engine));
        CaptureDialog("score",new NetWatch.Controls.ScoreWindow(win,beacon));
        var tuneFlow=new NetWatch.Detect.FlowEvent(ts-100000,new(@"C:\Program Files\Example\Sync.exe",Signature:"Valid"),
            "192.0.2.218",443,Domain:"sync.example");
        for(int i=0;i<3;i++)
        {
            var activity=NetWatch.Detect.Signal.From(tuneFlow with{TimeMs=ts-3*3600000+i*3600000},
                "upload_pair",30,"Upload above the past weekly average",new());
            var item=engine.Submit(activity)!;
            engine.Respond(item,"Acknowledged","Reviewed in offline demo");
        }
        CaptureDialog("tuning",new NetWatch.Controls.TuningWindow(win,store,engine));
        engine.Suppress(engine.Tuning(Database.Now).Suggestions.First(x=>x.Detector=="upload_pair"),Database.Now);
        using(var fixture=db.Open())fixture.Exec("UPDATE config_audit SET actor='Sample analyst'");
        CaptureDialog("suppressions",new NetWatch.Controls.SuppressionWindow(win,engine));
        CaptureDialog("feeds",new NetWatch.Controls.FeedWindow(win,store,db));
        tabs.SelectedIndex = 2;
        Wait(() => Get<DataGrid>("AppsGrid").Items.Count > 0);
        Save("apps");
        tabs.SelectedIndex = 3;
        Wait(() => Get<DataGrid>("DestGrid").Items.Count > 0);
        tabs.SelectedIndex = 5;
        tabs.SelectedIndex = 1;
        win.SelectPalette("atlas", false);
        Wait(() => !win.IsBusy);
        Check(Get<Border>("AtlasSearchBar").IsVisible && win.FindResource("Wash") is DrawingBrush { IsFrozen:true }, "Atlas grid and search");
        Save("atlas");
        Get<TextBox>("AtlasQuery").Text = "  example  ";
        Get<Button>("AtlasSearchButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Wait(() => !win.IsBusy);
        Check(tabs.SelectedIndex==3 && Get<TextBox>("DestSearch").Text == "example" && !Get<Border>("AtlasSearchBar").IsVisible, "Open filtered local destination history");
        Get<TextBox>("DestSearch").Clear();
        Get<TextBox>("AtlasQuery").Clear();
        tabs.SelectedIndex = 5;
        Wait(() => !win.IsBusy);
        var chooser = new NetWatch.Controls.ThemeWindow(win,"atlas");
        chooser.Choose("atlas");
        CaptureDialog("themes",chooser);
        Check(db.GetMeta("theme")!="atlas","Cancelling a preview keeps the stored theme");
        foreach(var palette in Theme.All)
        {
            win.SelectPalette(palette.Id,false);
            Wait(()=>!win.IsBusy);
            Check(((SolidColorBrush)win.FindResource("Accent")).Color.ToString().EndsWith(palette.Accent[1..]),"Applied "+palette.Id);
            Save("theme-"+palette.Id,win);
        }
        var light=new NetWatch.Controls.ThemeWindow(win,"night");
        light.Choose("day");
        light.ApplyButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Wait(() => Get<NetWatch.Controls.ActivityHeatmap>("ActivityMap").IsVisible && !win.IsBusy);
        Check(db.GetMeta("theme") == "day","Light theme persisted");
        Save("reports");
        tabs.SelectedIndex = 1;
        Wait(() => !win.IsBusy);
        Save("day");
        win.Width = 1080;
        win.Height = 680;
        Wait(() => true);
        Save("compact");
        var custom = Get<RadioButton>("Custom");
        custom.IsChecked = true;
        custom.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
        Get<TextBox>("FromTime").Text = "00:00";
        Get<TextBox>("ToTime").Text = "00:00";
        Wait(() => !win.IsBusy);
        Check(Get<TextBlock>("RangeText").Text.EndsWith("00:00"),"Single minute custom range");
        Get<RadioButton>("Week").RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
        Wait(() => !win.IsBusy);
        Check(plot.Hourly, "Week uses hourly aggregation");
        var intel = new IpIntelligenceWindow("192.0.2.1", new IpIntelligenceService(store,db), "media.example")
            { WindowStartupLocation = WindowStartupLocation.Manual, Left = -5000, Top = -3000, ShowActivated = false, ShowInTaskbar = false };
        intel.Show();
        var domains = (DataGrid)intel.FindName("Domains");
        Wait(() => domains.Items.Count != 0);
        domains.SelectedIndex = 0;
        Wait(() => ((TextBlock)intel.FindName("History")).Text.Contains("On this device"));
        Check(((TextBlock)intel.FindName("Status")).Text.Contains("disabled"),"Offline history with external lookups disabled");
        Save("history", intel);
        intel.Close();
        foreach (var dialog in new Window[] { win.ProcessDialog(sample,[sample]), new SettingsWindow(store,db), new LookupResultWindow(new VtResult { Item = "sample.example" }),
            new MaliciousWindow(db, _=>{}, ()=>{}), new BlockedWindow(db,new FirewallManager()), new WhitelistWindow(db) })
        {
            dialog.ShowInTaskbar = false;
            dialog.WindowStartupLocation = WindowStartupLocation.Manual;
            dialog.Left = -5000;
            dialog.Top = -3000;
            dialog.ShowActivated = false;
            dialog.Show();
            Wait(() => dialog.IsLoaded);
            if(dialog is NetWatch.Controls.FormWindow) Save("process",dialog);
            if (dialog is SettingsWindow)
            {
                Save("settings",dialog);
                ((RadioButton)dialog.FindName("ExportTab")).IsChecked=true;
                Wait(()=>((Button)dialog.FindName("TestOutput")).IsVisible);
                Save("export",dialog);
                ((RadioButton)dialog.FindName("StorageTab")).IsChecked=true;
                var size=(TextBlock)dialog.FindName("HistorySize");
                Wait(()=>size.IsVisible && size.Text!="…");
                Check(((TextBox)dialog.FindName("RawDays")).Text=="14" && ((TextBox)dialog.FindName("RollupDays")).Text=="180",
                    "Storage stats and retention settings");
                Save("storage",dialog);
                ((RadioButton)dialog.FindName("AboutTab")).IsChecked=true;
                Wait(()=>((Button)dialog.FindName("DownloadRanks")).IsVisible);
                Check(((CheckBox)dialog.FindName("MonthlyRanks")).IsChecked==false,"Tranco updates off by default");
                Save("tranco",dialog);
            }
            dialog.Close();
        }
        Console.WriteLine("OK  Settings, VirusTotal result, alert history, block and allowlist dialogs");
        win.Hide();
        Console.WriteLine("OK  All six views rendered");
    }
}
