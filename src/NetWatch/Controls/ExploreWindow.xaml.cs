using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Alerts;
using NetWatch.Enrich;
using DataGridCell=System.Windows.Controls.DataGridCell;
using Button=System.Windows.Controls.Button;
using MenuItem=System.Windows.Controls.MenuItem;
using ContextMenu=System.Windows.Controls.ContextMenu;
using MessageBox=System.Windows.MessageBox;
using RadioButton=System.Windows.Controls.RadioButton;
using Clipboard=System.Windows.Clipboard;

namespace NetWatch.Controls;

public partial class ExploreWindow : Window
{
    readonly Database db;
    readonly SettingsStore store;
    readonly MainWindow host;
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(10)};
    readonly RadioButton[] tabs;
    long start,end,initialStart,initialEnd;
    int page,version;
    bool ready;
    readonly SemaphoreSlim worker=new(1,1);
    string[] countryNames=[];
    string activeText="",mapFilter="";
    CancellationTokenSource? job;
    internal bool Busy {get;private set;}
    internal int Mode=>Array.FindIndex(tabs,t=>t.IsChecked==true);
    static Visibility Show(bool yes)=>yes?Visibility.Visible:Visibility.Collapsed;
    static string Quote(string s)=>InvestigationQuery.Quote(s);
    static string ImageQuery(ProcessContext p)=>"image:"+Quote(p.ImageKey);
    static string PairQuery(ProcessContext p,string? dest)=>ImageQuery(p)+(string.IsNullOrEmpty(dest)?"":" dest:"+Quote(dest));

    internal ExploreWindow(Window owner,MainWindow main,Database database,SettingsStore settings,
        long from,long to,string query="",int mode=0)
    {
        InitializeComponent();
        Owner=owner;host=main;db=database;store=settings;
        Width=Math.Min(Width,SystemParameters.WorkArea.Width);
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        tabs=[FindView,TimeView,TreeViewButton,GraphView,MapView];
        Scope.ItemsSource=new[]{"All networks","External","Internal"};
        Scope.SelectedIndex=0;
        Range.ItemsSource=new[]{"Selection","Last hour","Last 4 hours","Last 24 hours","Last 7 days","Last 14 days"};
        Range.SelectedIndex=0;
        Grouping.ItemsSource=new[]{"Domain","ASN"};
        Grouping.SelectedIndex=0;
        Query.Text=query;
        MapView.Visibility=Show(settings.Current.LiveMap);
        tabs[mode].IsChecked=true;
        Live.IsChecked=Math.Abs(to-Database.Now)<=60000;
        start=initialStart=from;end=initialEnd=Math.Max(to,from+1);
        GridCsv.Attach(Results);
        Plot.Zoom+=ZoomInto;
        Picture.Pivot+=item=>{
            if(Mode==4)
            {
                if(item.StartsWith("country:",StringComparison.Ordinal))MapResults(item,0);
                else MapResults("ip:"+Quote(item),1);
                return;
            }
            Navigate(item.Contains('#')?"image:"+Quote(item):
                item.StartsWith("AS") && int.TryParse(item[2..],out _)? "asn:"+item[2..]:"dest:"+Quote(item),1);
        };
        var filtered=store.Current.HideIran;
        void DisplayChanged()=>Dispatcher.BeginInvoke(()=>{
            if(!ready || filtered==store.Current.HideIran)return;
            filtered=store.Current.HideIran;
            Results.ItemsSource=Families.ItemsSource=Countries.ItemsSource=null;
            Picture.Update([],false,2);Plot.Update([],start,end,false);
            page=0;
            Refresh();
        });
        Loaded+=(_,_)=>{ready=true;store.Changed+=DisplayChanged;Refresh();timer.Start();};
        Closed+=(_,_)=>{ready=false;store.Changed-=DisplayChanged;timer.Stop();job?.Cancel();};
        timer.Tick+=(_,_)=>{if(IsActive)RefreshLiveMap();};
    }
    internal void RefreshLiveMap()
    {
            if(Mode!=4 || Live.IsChecked!=true || Busy || !IsVisible || WindowState==WindowState.Minimized)return;
            if(Query.IsKeyboardFocused && Query.Text!=activeText)return;
            long length=end-start;end=Database.Now;start=end-length;
            Refresh();
    }

    internal static ExploreWindow FromAlert(Window owner,MainWindow main,Database database,SettingsStore settings,AlertRecord a,
        string? selected=null)
    {
        var key=selected??(a.Evidence.ContainsKey("beacon")?"beacon":a.Evidence.ContainsKey("dns_beacon")?"dns_beacon":
            a.Evidence.FirstOrDefault(e=>e.Value?["window_start"]!=null).Key);
        var facts=key==null?null:a.Evidence[key];
        bool dns=key is "dns_beacon" or "dns_random" or "dns_words" or "dns_nxdomain" or "dns_flux" or "dns_tunnel";
        long first=facts?["window_start"]?.GetValue<long>()??a.TimeMs-Database.Hour;
        long last=facts?["window_end"]?.GetValue<long>()??a.TimeMs+60000;
        string search=key=="dns_flux"?"dest:"+Quote(a.Destination??"*"):PairQuery(a.Process,a.Destination);
        return new(owner,main,database,settings,first,last,search+(dns?" type:dns":""),1);
    }
    void ChangeView(object sender,RoutedEventArgs args)
    {
        if(!ready)return;
        page=0;
        if(sender==MapView && Math.Abs(end-Database.Now)>60000)Live.IsChecked=false;
        Refresh();
    }
    void ScopeChanged(object sender,SelectionChangedEventArgs args){if(ready){page=0;Refresh();}}
    void RangeChanged(object sender,SelectionChangedEventArgs args)
    {
        if(!ready)return;
        int i=Range.SelectedIndex;
        if(i<=0){start=initialStart;end=initialEnd;}
        else{end=Database.Now;start=end-new long[]{0,1,4,24,168,336}[i]*Database.Hour;}
        page=0;Refresh();
    }
    internal void ZoomInto(long from,long to)
    {
        if(to<=from || from<start || to>end)return;
        start=from;end=to;page=0;Refresh();
    }
    void Unzoom(object sender,RoutedEventArgs args)=>RangeChanged(this,null!);
    void Run(object sender,RoutedEventArgs args){page=0;Refresh();}
    void Page(object sender,RoutedEventArgs args){page=Math.Max(0,page+(sender==Next?1:-1));Refresh();}
    void Reset(object sender,RoutedEventArgs args)
    {
        ready=false;
        Scope.SelectedIndex=Range.SelectedIndex=Grouping.SelectedIndex=0;
        Query.Clear();NodeCount.Text="40";MinBytes.Text="0";
        ready=true;Unzoom(this,args);
    }
    internal void Navigate(string query,int mode)
    {
        Query.Text=query;page=0;
        if(Mode==mode)Refresh();else tabs[mode].IsChecked=true;
    }
    static string Local(long ms)=>DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime.ToString("MMM d, yyyy  HH:mm:ss");
    async void Refresh()
    {
        if(!ready)return;
        int request=++version,mode=Mode,index=page;
        job?.Cancel();
        var current=job=new();
        var token=current.Token;
        Busy=true;
        if(activeText!=Query.Text)page=index=0;
        activeText=Query.Text;
        var filter=new ExploreFilter(start,end,activeText,Scope.SelectedIndex,store.Filter);
        bool asn=Grouping.SelectedIndex==1;
        ListPane.Visibility=PageControls.Visibility=Show(mode<2);
        FamilyPane.Visibility=Show(mode==2);
        VisualPane.Visibility=Show(mode>=3);
        Strip.Visibility=Show(mode==1);
        GraphTools.Visibility=Show(mode==3);
        CountriesPane.Visibility=Live.Visibility=Show(mode==4);
        Dates.Text=$"{Local(start)}   —   {Local(end)}    ·    {Loc.T("Local time")}";
        Dates.ToolTip=Dates.Text;
        Status.Foreground=(System.Windows.Media.Brush)FindResource("Secondary");
        Status.Text=Loc.T("Reading retained observations…");
        bool acquired=false;
        try
        {
            await worker.WaitAsync(token);
            acquired=true;
            token.ThrowIfCancellationRequested();
            if(mode<2)
            {
                bool dns=mode==1 && InvestigationQuery.Parse(activeText).Terms.Any(t=>t.Field=="type" &&
                    string.Equals(t.Value.ToString(),"dns",StringComparison.OrdinalIgnoreCase));
                var rows=await Task.Run(()=>db.Investigate(filter,mode==1 && !dns,index,token),token);
                if(!ready || version!=request)return;
                bool more=rows.Count>Database.ExploreLimit;
                if(more)rows.RemoveAt(rows.Count-1);
                bool hasPacket=rows.Any(x=>x.JA3!=null || x.JA3S!=null || x.Detected!=null);
                foreach(var column in Results.Columns)
                    if(Loc.Header(column) is "JA4" or "JA3" or "SNI" or "JA3S" or "Server hash" or "ALPN" or "TLS" or "Detected")
                        column.Visibility=Show(hasPacket);
                Results.ItemsSource=rows;
                if(rows.Count>0)Results.ScrollIntoView(rows[0]);
                Empty.Visibility=Show(rows.Count==0);
                ListTitle.Text=$"{rows.Count:N0} {(mode==0?"observations":dns?"queries":"connections")}";
                Totals.Text=mode==0?$"{rows.Count(x=>x.Kind=="Flow"):N0} flows    /    {rows.Count(x=>x.Kind=="DNS"):N0} DNS    /    {rows.Count(x=>x.Kind=="Alert"):N0} alerts":
                    dns?"DNS timing":$"↑  {LinkStat.Size(rows.Sum(x=>x.Sent??0))} sent     ↓  {LinkStat.Size(rows.Sum(x=>x.Received??0))} received";
                if(mode==1)
                {
                    LaneTitle.Text=dns?"DNS activity":"Connection activity";
                    Plot.Update(rows,start,end,dns);
                }
                if(Loc.Rtl)
                {
                    ListTitle.Text=$"{rows.Count:N0} "+Loc.Pick("",dns?"پرس‌وجو":mode==0?"مشاهده":"ارتباط",dns?"استعلام":mode==0?"ملاحظة":"اتصال");
                    Totals.Text=mode==0?$"{rows.Count(x=>x.Kind=="Flow"):N0} {Loc.T("Flow")} · {rows.Count(x=>x.Kind=="DNS"):N0} DNS · {rows.Count(x=>x.Kind=="Alert"):N0} {Loc.T("Alert")}":
                        dns?Loc.T("DNS activity"):$"{Loc.T("Sent")} {LinkStat.Size(rows.Sum(x=>x.Sent??0))} · {Loc.T("Received")} {LinkStat.Size(rows.Sum(x=>x.Received??0))}";
                }
                Previous.IsEnabled=page>0;Next.IsEnabled=more;
                if(mode==1 && rows.Count>0)
                {
                    var r=rows[0];
                    string who=rows.All(x=>x.App==r.App)?r.App:"All processes";
                    string where=rows.All(x=>x.Key==r.Key)?r.Key??r.Name:"Multiple peers";
                    ListTitle.Text+=$"    ·    {who}   →   {where}";
                }
                Status.Text=(more||page>0?$"Page {page+1} · charts and totals use this page. Narrow the range for detail.":
                    "Right-click a cell for actions    ·    Double-click to open the timeline");
                if((more || page>0) && Loc.Rtl)Status.Text=Loc.Pick("",$"صفحه {page+1} · نمودار و جمع مربوط به همین صفحه است. بازه را محدود کنید.",$"صفحة {page+1} · الرسم والمجموع لهذه الصفحة فقط. ضيّق الفترة للتفاصيل.");
            }
            else if(mode==2)
            {
                var roots=await Task.Run(()=>db.Tree(filter,token),token);
                if(!ready || version!=request)return;
                Families.ItemsSource=roots;
                BranchInfo.Text=roots.Count>0?"Select a node for the recorded path and signer. Hover for the command line.":"No matching process instances.";
                Status.Text=Loc.Pick($"{roots.Count:N0} roots    ·    Links require verified parent PID and creation time.",$"{roots.Count:N0} برنامهٔ اصلی · رابطهٔ بین برنامه‌ها با شناسه و زمان شروع آن‌ها بررسی شده است.",$"{roots.Count:N0} جذور · تُفحص الروابط بمعرّف ووقت بدء العملية الأصلية.");
            }
            else
            {
                int cap=40;long minimum=0;
                if(mode==3 && (!int.TryParse(NodeCount.Text,out cap) || cap is <2 or >300 ||
                    !long.TryParse(MinBytes.Text,out minimum) || minimum<0))throw new FormatException("Set 2–300 nodes and a nonnegative byte threshold.");
                var rows=await Task.Run(()=>db.Connections(filter,mode==4,asn,minimum,token),token);
                if(!ready || version!=request)return;
                bool capped=rows.Count>Database.LinkLimit;
                if(capped)rows.RemoveAt(rows.Count-1);
                Picture.Update(rows,mode==4,cap);
                VisualTitle.Text=Loc.T(mode==4?"Destination geography":"Communication graph");
                VisualLegend.Text=mode==4?"Size by traffic    ·    Natural Earth":"●  Process    ■  Peer    ·    Line width by bytes";
                if(mode==4)
                {
                    mapFilter=filter.Text;
                    var groups=rows.GroupBy(x=>x.Country??"Unknown").OrderByDescending(g=>g.Sum(e=>e.Bytes)).ToArray();
                    countryNames=groups.Select(g=>g.Key).ToArray();
                    string Country(string name)=>CountryLabels.Get(name) is {} p?Loc.Pick(name,p.Fa,p.Ar):Loc.T(name);
                    Countries.ItemsSource=groups.Select(g=>$"{Country(g.Key)}  ·  {g.Count():N0}").ToArray();
                    int located=rows.Count(r=>r.Lat!=null && r.Lon!=null);
                    int estimated=rows.Count(r=>r.Approximate);
                    Status.Text=Loc.Pick($"{located:N0} mapped   ·   {estimated:N0} by country   ·   {rows.Count-located:N0} unknown   ·   Click a marker or double-click a country.",$"{located:N0} مقصد روی نقشه   ·   {estimated:N0} تقریبی   ·   {rows.Count-located:N0} نامشخص   ·   روی نشانگر کلیک یا روی کشور دوبار کلیک کنید.",$"{located:N0} وجهة على الخريطة   ·   {estimated:N0} تقريبية   ·   {rows.Count-located:N0} مجهولة   ·   انقر على مؤشر أو مرّتين على البلد.");
                }
                else Status.Text="Click to highlight   ·   Double-click to expand neighbours   ·   Ctrl+click for timeline";
                if(capped)Status.Text+="   ·   Top 20,000 by bytes";
            }
        }
        catch(Exception) when(token.IsCancellationRequested){}
        catch(Exception ex)
        {
            if(request!=version)return;
            Results.ItemsSource=null;Families.ItemsSource=null;Countries.ItemsSource=null;
            Picture.Update([],false,2);Plot.Update([],start,end,false);
            ListTitle.Text="Search paused";Totals.Text="";Empty.Visibility=Visibility.Collapsed;
            Status.Foreground=(System.Windows.Media.Brush)FindResource("Amber");
            Status.Text=ex is FormatException?ex.Message:"Could not load this view · "+ex.Message;
        }
        finally
        {
            if(request==version)
            {
                if(db.HideInternal && filter.Network==2)Status.Text="Internal history is hidden by the private range filter in Settings.";
                if(Loc.Rtl)
                {
                    VisualLegend.Text=Loc.T(VisualLegend.Text);Status.Text=Loc.T(Status.Text);
                    LaneTitle.Text=Loc.T(LaneTitle.Text);BranchInfo.Text=Loc.T(BranchInfo.Text);
                }
                Busy=false;job=null;
            }
            if(acquired)worker.Release();
            current.Dispose();
        }
    }

    void SelectBranch(object sender,RoutedPropertyChangedEventArgs<object> e)
    {
        if(e.NewValue is ProcessBranch n)
            BranchInfo.Text=$"{n.Process.Path}\n{n.Process.Signer??n.Signing}   ·   {(n.Process.CreatedMs>0?Local(n.Process.CreatedMs):"Start time unavailable")}";
    }
    void BranchDetails(object s,RoutedEventArgs e)
    {
        if(Families.SelectedItem is ProcessBranch branch)host.InspectProcess(this,branch.Process);
    }
    void BranchTime(object s,RoutedEventArgs e)
    {
        if(Families.SelectedItem is ProcessBranch branch)
            Navigate($"{ImageQuery(branch.Process)} pid:{branch.Process.Pid} created:{branch.Process.CreatedMs}",1);
    }
    void FamilyTimeline(object sender,MouseButtonEventArgs e)=>BranchTime(sender,e);
    void MapResults(string clause,int view)
    {
        // Keep the investigation context. Only external flow rows contributed to these totals.
        var text=(clause+" type:flow internal:false "+mapFilter).Trim();
        if(InvestigationQuery.Parse(mapFilter).Terms.Count>21 || text.Length>2000)
        {
            Status.Text=Loc.Pick("Shorten the query before opening this group.","برای باز کردن این گروه جست‌وجو را کوتاه کنید.","اختصر البحث قبل فتح المجموعة.");
            return;
        }
        Navigate(text,view);
    }
    void CountryPick(object sender,MouseButtonEventArgs e)
    {
        if(Countries.SelectedIndex>=0 && Countries.SelectedIndex<countryNames.Length && countryNames[Countries.SelectedIndex] is string name)
            MapResults("country:"+Quote(name),0);
    }
    void Csv(object s,RoutedEventArgs e)=>GridCsv.Save(Results);
    void Help(object s,RoutedEventArgs e)=>MessageBox.Show(this,
        Loc.Pick("Combine filters with spaces. Use * for a wildcard and double quotes for spaces.",
            "شرط‌ها را با فاصله جدا کنید. برای الگو از * و برای عبارت چندکلمه‌ای از گیومهٔ انگلیسی استفاده کنید.",
            "افصل الشروط بمسافة. استخدم * للأنماط وضع الأسماء المركبة بين علامتي اقتباس.")+"\n\n"+
        "proc:powershell  dest:203.0.113.*  port:443\n"+
        "domain:*.xyz  signer:unsigned  sent:>10MB\n"+
        "score:>=70  internal:false  type:flow\n"+
        "dns:qname~\"^[a-z0-9]{20,}\"\n\n"+
        "ip · hash · proto · country:unknown · asn · pid · received · image · key · ja3 · ja4 · sni\n\n"+
        Loc.Pick("Risk on traffic rows is the highest related alert for the same image and registered destination in this range. DNS-only timelines use type:dns.",
            "ریسک از بالاترین هشدار مرتبط با همین برنامه و مقصد در این بازه گرفته می‌شود. برای خط زمان DNS از type:dns استفاده کنید.",
            "الخطر هو أعلى تنبيه مرتبط بالتطبيق والوجهة في الفترة. استخدم type:dns لعرض استعلامات DNS وحدها."),
        Loc.Pick("Search syntax","روش جست‌وجو","صيغة البحث"));
    void Remember(object s,RoutedEventArgs e)
    {
        var text=Query.Text.Trim();
        if(text=="")return;
        try
        {
            InvestigationQuery.Parse(text);
            SaveSearches(new[]{text}.Concat(store.Current.SavedSearches??[]).Distinct().Take(50).ToList());
            Status.Text=Loc.Pick("Saved on this device.","روی این دستگاه ذخیره شد.","حُفظ على الجهاز.");
        }
        catch(Exception ex){Status.Text=ex.Message;}
    }
    void SaveSearches(List<string> next)
    {
        var old=store.Current.SavedSearches;
        store.Current.SavedSearches=next;
        try{store.Save(store.Current);}
        catch{store.Current.SavedSearches=old;throw;}
    }
    static void ActionItem(ContextMenu menu,string label,Action action)
    {
        var item=new MenuItem{Header=Loc.T(label)};
        item.Click+=(_,_)=>action();
        menu.Items.Add(item);
    }
    void Recall(object sender,RoutedEventArgs e)
    {
        var menu=new ContextMenu{PlacementTarget=(Button)sender};
        foreach(string saved in store.Current.SavedSearches??[])
            ActionItem(menu,saved,()=>Navigate(saved,Mode));
        if(menu.Items.Count==0)menu.Items.Add(new MenuItem{Header="No saved searches",IsEnabled=false});
        else if(store.Current.SavedSearches!.Contains(Query.Text.Trim()))
        {
            menu.Items.Add(new Separator());
            ActionItem(menu,"Remove current search",()=>{
                try{SaveSearches(store.Current.SavedSearches.Where(x=>x!=Query.Text.Trim()).ToList());}
                catch(Exception ex){Status.Text=ex.Message;}
            });
        }
        menu.IsOpen=true;
    }
    void RowTimeline(object sender,MouseButtonEventArgs e)
    {
        if(e.OriginalSource is DependencyObject source && ItemsControl.ContainerFromElement(Results,source) is DataGridRow {Item:ExploreRow row})OpenRow(row);
    }
    void OpenRow(ExploreRow row)
    {
        if(row.Kind=="Alert" && host.Record(row.Id) is {} alert)
        {
            var key=alert.Evidence.ContainsKey("beacon")?"beacon":alert.Evidence.ContainsKey("dns_beacon")?"dns_beacon":null;
            if(key!=null)
            {
                start=alert.Evidence[key]?["window_start"]?.GetValue<long>()??alert.TimeMs-Database.Hour;
                end=alert.Evidence[key]?["window_end"]?.GetValue<long>()??alert.TimeMs;
            }
            Navigate(PairQuery(alert.Process,alert.Destination)+(key=="dns_beacon"?" type:dns":""),1);
            return;
        }
        Navigate((row.Process==null?"dest:"+Quote(row.Name):PairQuery(row.Process,row.Key??row.Name))+
            (row.Kind=="DNS"?" type:dns":""),1);
    }
    void PickCell(object sender,MouseButtonEventArgs e)
    {
        var element=e.OriginalSource as DependencyObject;
        while(element is Visual && element is not DataGridCell)element=VisualTreeHelper.GetParent(element);
        if(element is not DataGridCell cell || cell.DataContext is not ExploreRow row)return;
        Results.SelectedItem=row;
        string header=Loc.Header(cell.Column);
        var (field,value)=header switch
        {
            "JA4"=>("ja4",row.JA4),"JA3"=>("ja3",row.JA3),"JA3S"=>("ja3s",row.JA3S),
            "Server hash"=>("server",row.ServerHash),"SNI"=>("sni",row.Sni),"Detected"=>("detected",row.Detected),
            "Process"=>("proc",row.Process?.Path),"Address"=>("ip",row.Ip),"Domain"=>("domain",row.Domain),
            "Port"=>("port",row.Port?.ToString()),"SHA-256"=>("hash",row.Hash),"PID"=>("pid",row.Process?.Pid.ToString()),
            "Country"=>("country",row.Country),"ASN"=>("asn",row.Asn?.ToString()),"Signature"=>("signer",row.Signing),
            _=>("dest",row.Domain??row.Ip)
        };
        var menu=Results.ContextMenu=new ContextMenu();
        if(!string.IsNullOrEmpty(value))
        {
            bool fingerprint=field is "ja3" or "ja3s" or "ja4" or "server";
            ActionItem(menu,fingerprint?"Search for this fingerprint":"Search for this",()=>Navigate(field+":"+Quote(value),0));
            ActionItem(menu,fingerprint?"Copy fingerprint":"Copy",()=>{try{Clipboard.SetText(value);}catch(Exception ex){Status.Text=ex.Message;}});
        }
        if(row.JA3!=null || row.JA3S!=null || row.Certificate!=null)
            ActionItem(menu,"TLS details",()=>new TlsWindow(this,row).ShowDialog());
        ActionItem(menu,"Open timeline",()=>OpenRow(row));
        if(row.Process is {} process)
        {
            ActionItem(menu,"Process details",()=>host.InspectProcess(this,process));
            ActionItem(menu,"Process tree",()=>Navigate(ImageQuery(process),2));
        }
        ActionItem(menu,"Block…",()=>host.InspectBlock(this,row));
        if(row.Domain!=null || row.Ip!=null || row.Hash!=null)
            ActionItem(menu,"Check on VirusTotal…",()=>host.InspectVt(this,row,field));
        GridCsv.Attach(Results);
    }
}
