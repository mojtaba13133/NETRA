using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using NetWatch.Capture;
using System.IO;
using NetWatch.Data;
using NetWatch.Controls;
using NetWatch.Collector;
using NetWatch.Enrich;
using NetWatch.Firewall;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
namespace NetWatch.Smoke;

// Only accepts an isolated SQLite backup. Do not write to the live collection.
internal static class LocalReview
{
    internal static void Measure(string path,string temp)
    {
        if(!File.Exists(path) || Path.GetFileName(path)!="copy.db" ||
           !Path.GetFullPath(path).StartsWith(Path.GetTempPath(),StringComparison.OrdinalIgnoreCase) ||
           File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new ArgumentException("Expected TEMP backup.");
        var db=new Database(path);
        db.Initialize();
        using var c=db.Open();
        var end=c.Number("SELECT max(ts_last_ms) FROM flow_events");
        var f=new ExploreFilter(end-Database.Day,end);
        Console.WriteLine($"Retained at review · {c.Number("SELECT COUNT(*) FROM flow_events")} flows, {c.Number("SELECT COUNT(*) FROM dns_events")} DNS, {c.Number("SELECT COUNT(*) FROM alerts")} alerts. Schema {c.Number("SELECT MAX(version) FROM schema_version")}");
        void Test(string name,Func<string> run)
        {
            var clock=Stopwatch.StartNew();
            var value=run();
            Console.WriteLine($"{name} · {value} · {clock.ElapsedMilliseconds} ms · {Process.GetCurrentProcess().WorkingSet64/1048576} MiB");
        }
        Test("search",()=>db.Investigate(f).Count.ToString());
        Test("timeline",()=>db.Investigate(f,true).Count.ToString());
        Test("map",()=>{
            var r=db.Connections(f,true,false,0);
            return $"{r.Count} destinations, {r.Count(i=>i.Country!=null)} country, {r.Count(i=>i.Lat!=null)} positioned";
        });
        Test("graph",()=>db.Connections(f,false,false,0).Count.ToString());
        Test("tree",()=>db.Tree(f).Count.ToString());
        Test("vendor controls", () =>
        {
            var options = new NetWatch.Detect.DetectorSettings();
            var engine = new NetWatch.Alerts.AlertEngine(db, () => options);
            var review = engine.Review(end);
            var official = review.Vendors.Where(v => v.AllPrograms).ToArray();
            if (official.GroupBy(v => v.Host).Any(g => g.Count() != 1))
                throw new InvalidOperationException("Duplicate site control");
            int verified = 0;
            using var tx = c.BeginTransaction();
            foreach (var item in official)
            {
                var flow = item.Pairs[0].VerifiedFlow!;
                var signal = NetWatch.Detect.Signal.From(flow, "first_seen", 20, "Test", new());
                var before = engine.Trust.Evaluate(c,signal);
                if (before.Action != "Skip" || !item.Enabled) continue;
                item.Enabled = false;
                NetWatch.Alerts.TrustService.Save(c,item.Change(null)!,flow.TimeMs,"test");
                if (engine.Trust.Evaluate(c,signal).Action != "None")
                    throw new InvalidOperationException("Off failed to restore normal checks");
                verified++;
            }
            tx.Rollback();
            return $"{official.Length} official hosts, {official.Sum(v=>v.Pairs.Length)} program pairs, " +
                $"{review.Vendors.Length-official.Length} hosted pairs, {verified} off checks rolled back";
        });
        Test("alert export",()=>{
            var alerts=new NetWatch.Alerts.AlertEngine(db,()=>new()).List(100000);
            foreach(var item in alerts)
            {
                using var document=System.Text.Json.JsonDocument.Parse(item.Json());
                if(document.RootElement.GetProperty("schema").GetString()!="netwatch.alert/1" ||
                   document.RootElement.GetProperty("id").GetString()!=$"a-{item.Id:D6}")
                    throw new InvalidOperationException("Bad export");
            }
            return $"{alerts.Count} parsed in memory with schema and ID checked";
        });
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        using var client=new TcpClient(AddressFamily.InterNetwork);
        var port=((IPEndPoint)listener.LocalEndpoint).Port;
        client.Connect(IPAddress.Loopback,port);
        using var server=listener.AcceptTcpClient();
        client.GetStream().WriteByte(42);
        server.ReceiveTimeout=3000;
        var key=new SocketKey("127.0.0.1",((IPEndPoint)client.Client.LocalEndPoint!).Port,"127.0.0.1",port,"TCP");
        if(server.GetStream().ReadByte()!=42 || !SpinWait.SpinUntil(
            ()=>new SocketOwners().Lookup(key,Database.Now)==Environment.ProcessId,3000))
            throw new InvalidOperationException("Live connection was not attributed to the test process");
        Console.WriteLine("OK  TCP loopback · transferred a byte and verified the owner PID through Windows IP Helper");
        var sockets=new[]{false,true}.SelectMany(v=>NetWatch.Capture.SocketOwners.TableForReview(v)).ToArray();
        Console.WriteLine($"Live TCP table · {sockets.Length} records, {sockets.Count(p=>p.Value>0 && p.Key.Port>0)} established or closing with owners");
        Screens(db,f,temp);
    }
    static IEnumerable<T> Find<T>(DependencyObject source) where T:DependencyObject
    {
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(source);i++)
        {
            var child=VisualTreeHelper.GetChild(source,i);
            if(child is T value)yield return value;
            foreach(var next in Find<T>(child))yield return next;
        }
    }
    static void Resize(DataGrid grid)
    {
        var header=Find<DataGridColumnHeader>(grid).First(h=>h.Column?.DisplayIndex==0);
        var grip=(Thumb)header.Template.FindName("PART_RightHeaderGripper",header);
        double initial=header.Column.ActualWidth;
        grip.RaiseEvent(new DragStartedEventArgs(0,0){RoutedEvent=Thumb.DragStartedEvent});
        grip.RaiseEvent(new DragDeltaEventArgs(115,0){RoutedEvent=Thumb.DragDeltaEvent});
        grid.UpdateLayout();
        var wide=header.Column.ActualWidth;
        grip.RaiseEvent(new DragDeltaEventArgs(-66,0){RoutedEvent=Thumb.DragDeltaEvent});
        grip.RaiseEvent(new DragCompletedEventArgs(49,0,false){RoutedEvent=Thumb.DragCompletedEvent});
        grid.UpdateLayout();
        Console.WriteLine($"Divider · {initial:F0} → {wide:F0} → {header.Column.ActualWidth:F0}");
        if(wide<=initial || header.Column.ActualWidth>=wide)throw new InvalidOperationException("Column resize failed.");
    }
    static void Screens(Database db,ExploreFilter filter,string temp)
    {
        var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
        app.Resources=new ResourceDictionary{Source=new Uri("/NETRA;component/Workspace.xaml",UriKind.Relative)};
        Loc.Use("en");
        Theme.Apply(true);
        var store=new SettingsStore(Path.Combine(temp,"local.settings"));
        var win=new MainWindow(db,new EtwCollector(db,store),store,new VirusTotalService(db,store),new FirewallManager(),(_,_)=>{})
            {ShowActivated=false,ShowInTaskbar=false,Left=-6000,Top=-3000,WindowStartupLocation=WindowStartupLocation.Manual};
        win.ChkAuto.IsChecked=false;
        var clock=Stopwatch.StartNew();
        void Wait(Func<bool> done,string name)
        {
            long last=clock.ElapsedMilliseconds,peak=0,start=last;
            do
            {
                var frame=new DispatcherFrame();
                Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle,()=>frame.Continue=false);
                Dispatcher.PushFrame(frame);
                peak=Math.Max(peak,clock.ElapsedMilliseconds-last);last=clock.ElapsedMilliseconds;
                if(last-start>60000)throw new TimeoutException(name);
                Thread.Sleep(10);
            }while(!done());
            Console.WriteLine($"UI {name} · {last-start} ms, longest dispatcher interval {peak} ms");
        }
        win.Show();Wait(()=>!win.IsBusy,"alerts");
        foreach(int n in new[]{1,2,3,4,5})
        {
            win.Tabs.SelectedIndex=n;Wait(()=>!win.IsBusy,"dashboard "+n);
            if(win.StatusText.Text.StartsWith("Query error"))throw new InvalidOperationException("Dashboard error");
            if(n==2)Resize(win.AppsGrid);
        }
        var view=new ExploreWindow(win,win,db,store,filter.Start,filter.End)
            {ShowActivated=false,ShowInTaskbar=false,Left=-6000,Top=-3000,WindowStartupLocation=WindowStartupLocation.Manual};
        view.Show();
        foreach(int n in new[]{0,1,2,3,4})
        {
            if(n!=0)view.Navigate("",n);
            Wait(()=>!view.Busy,"investigate "+n);
            if(view.Status.Text.Contains("Could not load") || n<2 && view.Results.Items.Count==0 ||
                n==2 && view.Families.Items.Count==0 || n>=3 && view.Picture.Drawn==0)throw new InvalidOperationException("No result in view "+n);
            if(n==0)Resize(view.Results);
            if(n==4)
            {
                var canvas=(FrameworkElement)view.Content;
                var bitmap=new RenderTargetBitmap((int)canvas.ActualWidth,(int)canvas.ActualHeight,96,96,PixelFormats.Pbgra32);
                bitmap.Render(canvas);var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(bitmap));
                using var output=File.Create(Path.Combine(Path.GetDirectoryName(db.DbPath)!,"map.png"));png.Save(output);
                Console.WriteLine($"Map · {view.Picture.Drawn} markers, {view.Countries.Items.Count} country groups");
            }
        }
        view.Countries.SelectedIndex=view.Countries.Items.Cast<string>().ToList().FindIndex(s=>!s.StartsWith("Unknown",StringComparison.Ordinal));
        view.Countries.RaiseEvent(new System.Windows.Input.MouseButtonEventArgs(System.Windows.Input.Mouse.PrimaryDevice,0,System.Windows.Input.MouseButton.Left)
            {RoutedEvent=Control.MouseDoubleClickEvent});
        Wait(()=>!view.Busy,"map to results");
        if(view.Mode!=0 || view.Results.Items.Count==0 || !view.Query.Text.StartsWith("country:"))
            throw new InvalidOperationException("Country pivot did not return results");
        Console.WriteLine("OK  Country pivot returned "+view.Results.Items.Count+" records in the visible page");
        view.Navigate("port:443",4);
        Wait(()=>!view.Busy,"filtered map");
        view.Countries.SelectedIndex=view.Countries.Items.Cast<string>().ToList().FindIndex(s=>s.StartsWith("Unknown",StringComparison.Ordinal));
        if(view.Countries.SelectedIndex>=0)
        {
            view.Countries.RaiseEvent(new System.Windows.Input.MouseButtonEventArgs(System.Windows.Input.Mouse.PrimaryDevice,0,System.Windows.Input.MouseButton.Left)
                {RoutedEvent=Control.MouseDoubleClickEvent});
            Wait(()=>!view.Busy,"unknown destinations to results");
            if(view.Mode!=0 || view.Results.Items.Count==0 || view.Results.Items.Cast<ExploreRow>().Any(
                x=>x.Port!=443 || x.Internal || x.Kind!="Flow" || x.Country is not (null or "Unknown")))
                throw new InvalidOperationException("Unknown pivot lost its filter");
            Console.WriteLine("OK  Unknown country drill-down preserved port and external scope");
        }
        for(int i=0;i<16;i++)view.Navigate("port:443",i%5);
        view.Navigate("",0);Wait(()=>!view.Busy,"cancel 16 switches");
        if(view.Results.Items.Count==0 || view.Mode!=0)throw new InvalidOperationException("Last request lost");
        int interrupted=0;
        for(int i=0;i<5;i++)
        {
            view.Navigate("port:443",i);
            long until=clock.ElapsedMilliseconds+85;
            Wait(()=>clock.ElapsedMilliseconds>=until,"switch during query "+i);
            if(view.Busy)interrupted++;
        }
        view.Navigate("",0);Wait(()=>!view.Busy,"recover after in-flight cancellation");
        if(view.Results.Items.Count==0 || view.Mode!=0 || interrupted==0)
            throw new InvalidOperationException("In-flight query cancellation did not recover");
        Console.WriteLine($"OK  Recovered from {interrupted} in-flight switches");
        view.Close();
        Loc.Use("fa");Wait(()=>!win.IsBusy,"language refresh");
        var rtl=new ExploreWindow(win,win,db,store,filter.Start,filter.End,"",4)
            {ShowActivated=false,ShowInTaskbar=false,Left=-6000,Top=-3000,WindowStartupLocation=WindowStartupLocation.Manual};
        rtl.Show();Wait(()=>!rtl.Busy,"Persian map");
        if(rtl.FlowDirection!=FlowDirection.RightToLeft || rtl.Picture.Drawn==0)throw new InvalidOperationException("Missing RTL map");
        var photo=new RenderTargetBitmap((int)rtl.ActualWidth,(int)rtl.ActualHeight,96,96,PixelFormats.Pbgra32);
        photo.Render(rtl);
        var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(photo));
        using(var output=File.Create(Path.Combine(Path.GetDirectoryName(db.DbPath)!,"map-fa.png")))encoder.Save(output);
        rtl.Navigate("",0);Wait(()=>!rtl.Busy,"Persian search");
        Resize(rtl.Results);
        rtl.Close();win.Close();
    }
}
