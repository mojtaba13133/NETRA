using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NetWatch.Capture;
using NetWatch.Data;
using Button=System.Windows.Controls.Button;
using TextBox=System.Windows.Controls.TextBox;
using CheckBox=System.Windows.Controls.CheckBox;
using Clipboard=System.Windows.Clipboard;
using ComboBox=System.Windows.Controls.ComboBox;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class PacketWindow:ReviewSurface
{
    readonly SettingsStore store;
    readonly Database db;
    readonly CheckBox enabled,dns,tls,icmp,protocol,evidence;
    readonly ComboBox backend;
    readonly TextBlock availability,health;
    readonly Button install;
    readonly Dictionary<string,TextBox> fields=[];
    readonly TextBox bad,profiles,allowed;
    bool available;
    internal bool Ready {get;private set;}
    internal PacketWindow(Window owner,SettingsStore store,Database db):base(owner,"Packet analysis",
        "Optional local analysis   /   ETW keeps working when the packet module is off.",920,875)
    {
        this.store=store;this.db=db;
        var o=store.Current.Packets;
        var source=Card(Body);
        enabled=Toggle("Enable packet analysis",o.Enabled);
        backend=new ComboBox{ItemsSource=new[]{"Npcap","pktmon"},SelectedIndex=o.Backend=="Npcap"?0:1,Width=155,Height=34,Padding=new(8,5,8,4)};
        source.Children.Add(Row(enabled,Text("Capture source",13,"Secondary"),backend));
        availability=Text("Checking capture support…",13,"Amber",true);
        install=Action("Install Npcap ↗",()=>Browse("https://npcap.com/"));
        source.Children.Add(Row(availability,install,Action("Check again",Check)));
        source.Children.Add(Text("Npcap is installed separately under its own licence. For personal use, check installation limits and select administrator-only access. Review OEM terms for organisational use.",12,"Muted"));
        backend.SelectionChanged+=(_,_)=>Source();
        var panel=Card(Body);
        panel.Children.Add(Row(Text("Capture health",16,"Ink",true),Action("Fingerprints seen",()=>new FingerprintsWindow(this,db).ShowDialog())));
        health=Text("",13,"Accent",true);
        panel.Children.Add(health);
        var stats=new Grid{Margin=new(0,8,0,2)};
        panel.Children.Add(stats);
        var counters=new List<TextBlock>();
        foreach(string name in new[]{"Metadata","ETW matches","Truncated","Dropped","Auto-pauses","Ring MiB"})
        {
            stats.ColumnDefinitions.Add(new());
            var p=new StackPanel();
            Grid.SetColumn(p,counters.Count);stats.Children.Add(p);
            var n=Text("0",20,counters.Count is 2 or 3?"Amber":"Sky",true);
            counters.Add(n);p.Children.Add(n);p.Children.Add(Text(name,12,"Muted"));
        }
        var detail=Text("",12,"Secondary");panel.Children.Add(detail);
        void Refresh()
        {
            var m=db.ServicePulse?.Packets()??db.Packets?.Metrics??new PacketMetrics();
            health.Text=m.State;
            long[] totals=[m.Parsed,m.Matches,m.Truncated,m.DriverDrops+m.Dropped,m.Paused];
            for(int i=0;i<5;i++)counters[i].Text=totals[i].ToString("N0");
            counters[5].Text=(m.RingBytes/1048576d).ToString("N1");
            detail.Text=$"{m.Received:N0} packets   ·   {m.Adapters} interfaces   ·   {m.Invalid:N0} invalid   ·   {m.Duplicates:N0} duplicates   ·   {m.Unattributed:N0} unattributed   ·   CPU {m.Cpu:F1}% / {m.ProcessCpu:F1}%";
        }
        var timer=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
        timer.Tick+=(_,_)=>Refresh();
        Loaded+=(_,_)=>{Check();Refresh();timer.Start();};
        Closed+=(_,_)=>timer.Stop();
        var scope=Card(Body,"Metadata");
        var checks=new WrapPanel{Margin=new(0,4,0,6)};
        tls=Toggle("TLS fingerprints",o.Tls);dns=Toggle("DNS TTL",o.Dns);icmp=Toggle("ICMP echo",o.Icmp);
        protocol=Toggle("Protocol and port",o.Protocol);
        foreach(var item in new[]{tls,dns,icmp,protocol})checks.Children.Add(item);
        scope.Children.Add(checks);
        scope.Children.Add(Text("512 bytes limits exposure but can truncate modern ClientHello messages. Choose 4096 for longer TLS or QUIC handshakes. TLS 1.3 hides certificates. Only visible SNI can be shown.",12,"Secondary"));
        TextBox Field(string property,double width)
        {
            var value=typeof(PacketOptions).GetProperty(property)!.GetValue(o);
            var box=Input(JsonSerializer.Serialize(value),width);
            fields[property]=box;
            return box;
        }
        var length=Field("SnapLength",70);
        scope.Children.Add(Row(Text("Bytes per packet",13,"Ink",true),length,Action("512",()=>length.Text="512"),
            Action("4096",()=>length.Text="4096"),Text("First packets per direction",13,"Secondary"),Field("FirstPackets",58)));
        var pcap=Card(Body);
        evidence=Toggle("Keep short PCAP evidence for High and Critical alerts",o.Evidence);
        pcap.Children.Add(evidence);
        pcap.Children.Add(Text("Optional packet samples may include sensitive content. Matching flows are written locally as PCAPNG. Turn this off for metadata-only storage. Previously saved files follow the retention period.",12,"Amber"));
        var limits=new WrapPanel{Margin=new(0,6,0,0)};
        foreach(var (label,name) in new[]{("Seconds","RingSeconds"),("Ring MiB","RingMiB"),("File MiB","FileMiB"),("Retain days","KeepDays")})
        {limits.Children.Add(Text(label,12,"Secondary"));limits.Children.Add(Field(name,54));}
        pcap.Children.Add(limits);
        var tuning=Card(Body);
        var advanced=Toggle("Limits, thresholds and local lists",false);
        var more=new StackPanel{Visibility=Visibility.Collapsed};
        advanced.Checked+=(_,_)=>more.Visibility=Visibility.Visible;
        advanced.Unchecked+=(_,_)=>more.Visibility=Visibility.Collapsed;
        tuning.Children.Add(advanced);tuning.Children.Add(more);
        foreach(var (label,name) in new[]{("Packet limit per second","MaxPacketsSecond"),("Packet CPU limit (%)","CpuPercent"),
            ("pktmon component IDs (JSON array, [] for NICs)","PktmonComponents"),
            ("Expected TLS ports (JSON array)","TlsPorts"),("Short certificate validity (days)","ShortValidityDays"),
            ("Long certificate validity (years)","LongValidityYears"),("Recent certificate (days)","RecentDays"),
            ("ICMP window (minutes)","IcmpMinutes"),("Mean payload (bytes)","MeanBytes"),("Maximum payload (bytes)","PeakBytes"),
            ("Entropy (bits per byte)","Entropy"),("Requests per second","Rate"),("Sustained interval (seconds)","SustainedSeconds")})
            more.Children.Add(Row(Text(label),Field(name,name=="TlsPorts"?410:180)));
        TextBox Lines(string label,string[] lines)
        {
            more.Children.Add(Text(label,13,"Sky",true));
            var box=Input(string.Join("\r\n",lines));box.Height=74;box.AcceptsReturn=true;
            box.VerticalScrollBarVisibility=ScrollBarVisibility.Auto;more.Children.Add(box);return box;
        }
        bad=Lines("Local watchlist   /   One JA3, JA3S or client JA4 per line",o.BadFingerprints);
        profiles=Lines("Client profile examples   /   Browser, Go, Python or curl fingerprints",o.ClientProfiles);
        allowed=Lines("Protocol exceptions   /   Exact executable name or path per line",o.AllowedProcesses);
        Footer.Children.Add(Action("Apply changes",Save,true));
        Footer.Children.Add(Action("Close",Close));
        Footer.Children.Add(Text("Changes apply immediately to this PC. No driver is bundled.",12,"Muted"));
    }

    async void Check()
    {
        available=await Task.Run(NpcapSource.Available);
        Source();Ready=true;
    }
    void Source()
    {
        bool native=backend.SelectedIndex==0;
        install.Visibility=native && !available?Visibility.Visible:Visibility.Collapsed;
        availability.Text=native?available?"Npcap available   ·   Non-promiscuous capture":"Npcap unavailable   ·   Install separately or choose pktmon":
            File.Exists(PktmonSource.Exe)?"pktmon   ·   Best effort, temporary ETL and PCAPNG files, capture gaps possible":"pktmon is unavailable on this system";
        enabled.IsEnabled=native?available:File.Exists(PktmonSource.Exe);
        if(!enabled.IsEnabled)enabled.IsChecked=false;
    }

    void Save()
    {
        string[] Lines(TextBox input)=>input.Text.Split(['\r','\n'],StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries).Distinct().ToArray();
        var o=new PacketOptions{Enabled=enabled.IsChecked==true,Backend=(string)backend.SelectedItem,
            Dns=dns.IsChecked==true,Tls=tls.IsChecked==true,Icmp=icmp.IsChecked==true,Protocol=protocol.IsChecked==true,
            Evidence=evidence.IsChecked==true,NoticeAccepted=store.Current.Packets.NoticeAccepted,
            BadFingerprints=Lines(bad),ClientProfiles=Lines(profiles),AllowedProcesses=Lines(allowed)};
        foreach(var (name,box) in fields)
        {
            var property=typeof(PacketOptions).GetProperty(name)!;
            try{property.SetValue(o,JsonSerializer.Deserialize(box.Text,property.PropertyType));}
            catch(JsonException){Status.Text="Check the value for "+name;return;}
        }
        var old=store.Current.Packets;
        if(o.Enabled && (!old.Enabled || !old.NoticeAccepted || old.Backend!=o.Backend || o.Evidence && !old.Evidence))
        {
            var source=o.Backend=="Npcap"?"Npcap is a separate installation with its own licence. Check personal-use limits and OEM terms at npcap.com.":
                "pktmon uses Windows' shared packet monitor. Short-lived ETL and PCAPNG files can include payload bytes. Existing system filters will apply.";
            if(MessageBox.Show(this,source+"\n\nMonitor traffic on active local adapters?"+
                (o.Evidence?" High and Critical alerts can retain sensitive packet samples.":""),
                "Enable packet analysis",MessageBoxButton.YesNo,MessageBoxImage.Information,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            o.NoticeAccepted=true;
        }
        if(o.Validate() is {} reason){Status.Text=reason;return;}
        var s=store.Current.Copy();s.Packets=o;store.Save(s);
        Status.Text=Loc.T("Packet settings saved.");
    }
}

internal sealed class FingerprintsWindow:ReviewSurface
{
    internal bool Ready {get;private set;}
    internal FingerprintsWindow(Window owner,Database db,string? image=null,Action<string>? search=null)
        :base(owner,"Fingerprints seen",image==null?"Recent application fingerprints on this PC   /   first observation in local time":image.TrimEnd('#'),950,715)
    {
        var input=Input("");
        var listing=new StackPanel();
        input.ToolTip="Filter by process, fingerprint or type";
        Body.Children.Add(input);Body.Children.Add(listing);
        Footer.Children.Add(Action("Close",Close,true));
        Loaded+=async (_,_)=>{
            try
            {
                var history=await Task.Run(()=>db.Fingerprints(image));
                void Show()
                {
                    listing.Children.Clear();
                    var matches=history.Where(x=>(x.App+" "+x.Value+" "+x.Kind).Contains(input.Text,StringComparison.OrdinalIgnoreCase)).ToList();
                    Status.Text=$"{matches.Count:N0} matches   ·   Search by application, type or fingerprint. Showing up to 100.";
                    foreach(var r in matches.Take(100))
                    {
                        var card=Card(listing);
                        card.Children.Add(Row(Text(r.App+"    /    "+r.Kind,15,"Accent",true),
                            Text($"First seen {r.Since}   ·   {r.Count:N0} {(r.Count==1?"observation":"observations")}",12,"Muted"),
                            Action("Copy",()=>Clipboard.SetText(r.Value))));
                        card.Children.Add(Text(r.Value,14));
                        if(search!=null && r.Kind!="Certificate")card.Children.Add(Action("Search for this fingerprint",
                            ()=>{Close();search(r.Kind.ToLowerInvariant()+":"+InvestigationQuery.Quote(r.Value));}));
                    }
                    if(matches.Count==0)Card(listing,"No fingerprints in this view").Children.Add(Text("A complete clear handshake is needed. Check packet size and capture health.",13,"Secondary"));
                }
                input.TextChanged+=(_,_)=>Show();Show();Ready=true;
            }
            catch(Exception){Status.Text=Loc.T("Could not read fingerprint history.");}
        };
    }
}

internal sealed class TlsWindow:ReviewSurface
{
    internal TlsWindow(Window owner,ExploreRow row):base(owner,"TLS details",$"{row.App}   →   {row.Ip}:{row.Port}    ·    {row.When}",790,720)
    {
        var card=Card(Body,row.Sni??"No visible SNI");
        card.Children.Add(Text($"TLS {row.Version switch{"13"=>"1.3","12"=>"1.2","11"=>"1.1","10"=>"1.0",_=>row.Version??"—"}}    ·    ALPN {row.Alpn??"—"}",13,"Secondary"));
        foreach(var (label,hash) in new[]{("JA4 client",row.JA4),("JA3",row.JA3),("JA3S",row.JA3S),("ServerHello SHA-256 prefix",row.ServerHash)})
            if(hash!=null)
            {
                card.Children.Add(Text(label,13,"Sky",true));
                card.Children.Add(Row(Text(hash,14),Action("Copy",()=>Clipboard.SetText(hash))));
            }
        var chain=Card(Body,"Leaf certificate");
        if(row.Certificate!=null && JsonSerializer.Deserialize<CertificateInfo>(row.Certificate) is {} c)
        {
            chain.Children.Add(Text(c.Subject,15,"Accent",true));
            chain.Children.Add(Text("Issuer   ·   "+c.Issuer));
            chain.Children.Add(Text($"{DateTimeOffset.FromUnixTimeMilliseconds(c.From):yyyy-MM-dd}   →   {DateTimeOffset.FromUnixTimeMilliseconds(c.Until):yyyy-MM-dd} UTC"));
            chain.Children.Add(Text($"{c.SanCount} alternative names    ·    {c.KeyBits} bits    ·    {(c.SelfSigned?"Self-signed":"No self-signature")}"));
            chain.Children.Add(Text("SHA-256    "+c.Sha256,13,"Sky"));
        }
        else chain.Children.Add(Text("No certificate was visible. TLS 1.3 encrypts this part of the handshake. A short packet limit can also hide the certificate.",13,"Secondary"));
        Footer.Children.Add(Action("Close",Close,true));
    }
}
