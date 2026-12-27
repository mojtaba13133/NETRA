using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using NetWatch.Data;
using NetWatch.Monitoring;
using System.ServiceProcess;
using NetWatch.Controls;
using NetWatch.Collector;
using NetWatch.Enrich;
using NetWatch.Firewall;

namespace NetWatch.Smoke;

// Only the Explore window reads the collecting database. Both SQLite read-only
// mode and query_only prevent migrations, metadata or setup writes.
internal static class LiveReview
{
    internal static void CheckService(string folder,bool restart=true)
    {
        if(!CollectorInstall.Registered || !CollectorInstall.UsesServiceData)throw new InvalidOperationException("Install NetWatch first.");
        using var output=new StreamWriter(new FileStream(Path.Combine(CollectorInstall.Root,
            "collector-check-"+DateTime.UtcNow.ToString("yyyyMMddHHmmss")+".txt"),FileMode.CreateNew,FileAccess.Write,FileShare.Read)){AutoFlush=true};
        Console.SetOut(output);
        try
        {
            using var service=new ServiceController(CollectorInstall.Name);
            Check(service.StartType==ServiceStartMode.Automatic && service.Status==ServiceControllerStatus.Running,"Automatic Windows service is running");
            var first=CollectorInstall.Read()!;
            Check(first is {Fresh:true,Active:true},"ETW heartbeat");
            Run(CollectorInstall.Db,folder);
            var end=CollectorInstall.Read()!;
            Check(end.Transfers>first.Transfers,"ETW transfers advanced by "+(end.Transfers-first.Transfers));
            Check(end.Received>first.Received,"Npcap frames advanced by "+(end.Received-first.Received));
            Console.WriteLine($"Counters · {end.Adapters} adapters · {end.Parsed} parsed · {end.Matched} matched · {end.Dropped} dropped · {end.Lost} ETW lost · {end.Drops} pipeline drops");
            Check(end.Paused==first.Paused && end.Adapters>0 && end.Active && end.Fresh,"ETW and Npcap stayed active during investigation");
            Console.WriteLine($"During review · {end.Dropped-first.Dropped} Npcap drops · {end.Lost-first.Lost} ETW lost · {end.Drops-first.Drops} pipeline drops");
            if(!restart){Console.WriteLine("Completed");return;}
            Console.WriteLine("Requesting a controlled collector restart");
            try{CollectorInstall.Stop();}
            finally{CollectorInstall.Start();}
            Check(SpinWait.SpinUntil(()=>CollectorInstall.Read() is {Fresh:true,Active:true,Adapters:>0,Transfers:>0,Received:>0},45000),
                "Restarted collector is receiving ETW and Npcap without a dashboard");
            var resumed=CollectorInstall.Read()!;
            Thread.Sleep(30000);
            var steady=CollectorInstall.Read()!;
            Check(steady.Fresh && steady.Adapters>0 && steady.Active && steady.Transfers>resumed.Transfers &&
                steady.Received>resumed.Received && steady.Paused==0,"Collector sustained capture after restart");
            Console.WriteLine($"Post-restart · {steady.Transfers} transfers · {steady.Received} packets · {steady.Adapters} adapters · {steady.Paused} pauses");
            Console.WriteLine("Completed");
        }
        catch(Exception ex){Console.WriteLine("FAILED · "+ex.GetType().Name+" · "+ex.Message);Environment.ExitCode=1;}
        static void Check(bool ok,string message)
        {
            if(!ok)throw new InvalidOperationException(message);
            Console.WriteLine("OK  "+message);
        }
    }

    internal static void MeasureDisplay(string file)
    {
        if(!File.Exists(file))throw new FileNotFoundException();
        var db=new Database(file,true){HideIran=true};
        using var c=db.Open();
        if(c.Number("PRAGMA query_only")!=1)throw new InvalidOperationException();
        long end=c.Number("SELECT max(ts_last_ms) FROM flow_events");
        var f=new ExploreFilter(end-Database.Day,end);
        void Measure(string name,Func<int> count)
        {
            var clock=Stopwatch.StartNew();
            Console.WriteLine($"{name} · {count()} results · {clock.ElapsedMilliseconds}ms");
        }
        Measure("Search",()=>db.Investigate(f).Count);
        Measure("Timeline",()=>db.Investigate(f,true).Count);
        Measure("Tree",()=>db.Tree(f).Count);
        Measure("Graph",()=>db.Connections(f,false,false,0).Count);
        Measure("Map",()=>db.Connections(f,true,false,0).Count);
    }

    internal static void Run(string file,string folder)
    {
        if(!File.Exists(file))throw new FileNotFoundException();
        var live=new Database(file,true){HideIran=true};
        using(var filtered=live.Display())
        {
            if(filtered.Number("PRAGMA query_only")!=1)throw new InvalidOperationException();
            Console.WriteLine("Visible samples · "+filtered.Number("SELECT COUNT(*) FROM samples")+" / "+filtered.Number("SELECT COUNT(*) FROM main.samples"));
        }
        using var c=live.Open();
        if(c.Number("PRAGMA query_only")!=1)throw new InvalidOperationException();
        long Flows()=>c.Number("SELECT coalesce(max(id),0) FROM flow_events");
        long Dns()=>c.Number("SELECT coalesce(max(id),0) FROM dns_events");
        long Sent()=>c.Number("SELECT coalesce(max(ts_last_ms),0) FROM flow_events");
        long first=Flows(),names=Dns(),last=Sent();
        var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
        app.Resources=new ResourceDictionary{Source=new Uri("/NETRA;component/Workspace.xaml",UriKind.Relative)};
        Loc.Use("fa",true);Theme.Apply(true);
        var settings=new SettingsStore(Path.Combine(folder,"test.json"));
        var scratch=new Database(Path.Combine(folder,"scratch.db"));
        scratch.Initialize();
        var host=new MainWindow(scratch,new EtwCollector(scratch,settings),settings,new VirusTotalService(scratch,settings),new FirewallManager(),(_,_)=>{})
            {ShowActivated=false,ShowInTaskbar=false,Left=-6000,Top=-3000,WindowStartupLocation=WindowStartupLocation.Manual};
        host.ChkAuto.IsChecked=false;
        var clock=Stopwatch.StartNew();
        var previous=clock.ElapsedMilliseconds;
        long gap=0,stalls=0,interactiveGap=0;
        bool interactive=false;
        var heartbeat=new DispatcherTimer(DispatcherPriority.Input){Interval=TimeSpan.FromMilliseconds(20)};
        heartbeat.Tick+=(_,_)=>{
            var now=clock.ElapsedMilliseconds;
            gap=Math.Max(gap,now-previous);
            if(interactive)interactiveGap=Math.Max(interactiveGap,now-previous);
            if(now-previous>1000)stalls++;
            previous=now;
        };
        heartbeat.Start();
        void Wait(Func<bool> done)
        {
            long until=clock.ElapsedMilliseconds+45000;
            do
            {
                var frame=new DispatcherFrame();
                Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle,()=>frame.Continue=false);
                Dispatcher.PushFrame(frame);
                if(clock.ElapsedMilliseconds>until)throw new System.TimeoutException();
                Thread.Sleep(8);
            }while(!done());
        }
        host.Show();Wait(()=>!host.IsBusy);
        long end=Database.Now;
        var view=new ExploreWindow(host,host,live,settings,end-Database.Day,end,"",4){
            ShowActivated=false,ShowInTaskbar=false,WindowStartupLocation=WindowStartupLocation.Manual,Left=-6000,Top=-3000};
        view.Show();
        void Complete(int mode)
        {
            Wait(()=>!view.Busy);
            if(view.Mode!=mode || mode>=3 && view.Picture.Drawn==0 || mode<2 && view.Results.Items.Count==0 ||
                mode==2 && view.Families.Items.Count==0)throw new InvalidOperationException("No results for mode "+mode);
        }
        Complete(4);
        Console.WriteLine($"Live read-only WPF · {view.Picture.Drawn} map markers · last flow age {(Database.Now-last)/1000}s");
        Console.WriteLine($"Startup · maximum dispatcher gap {gap}ms including cold WPF initialization");
        interactive=true;
        int cancelled=0;
        for(int round=0;round<4;round++)
        {
            long until=clock.ElapsedMilliseconds+10000;
            foreach(int mode in new[]{0,1,2,3,4})
            {
                var stage=clock.ElapsedMilliseconds;
                try{view.Navigate("",mode);Complete(mode);}
                finally{Console.WriteLine($"View {mode} · {clock.ElapsedMilliseconds-stage}ms");}
            }
            for(int i=0;i<5;i++){
                view.Navigate("port:443",i);
                long stop=clock.ElapsedMilliseconds+100;
                Wait(()=>clock.ElapsedMilliseconds>=stop);
                if(view.Busy)cancelled++;
            }
            view.Navigate("",4);Complete(4);
            Wait(()=>clock.ElapsedMilliseconds>=until);
            var prior=view.Dates.Text;
            view.Live.IsChecked=true;view.RefreshLiveMap();Complete(4);
            if(view.Dates.Text==prior)throw new InvalidOperationException("No map clock refresh");
            Console.WriteLine($"Round {round+1} · {Flows()-first} new flows, {Dns()-names} new DNS records · {view.Picture.Drawn} markers · max interactive heartbeat gap {interactiveGap}ms");
        }
        heartbeat.Stop();view.Close();host.Close();
        var advanced=Sent()-last;
        Console.WriteLine($"Live results · {clock.Elapsed.TotalSeconds:F1}s · {cancelled} interrupted queries · {stalls} stalls over 1s · {advanced}ms flow progress");
        if(advanced<=0 || stalls>0)throw new InvalidOperationException("Live stream did not advance or dispatcher stalled");
    }
}
