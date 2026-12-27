using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Alerts;
using NetWatch.Data;
using ComboBox = System.Windows.Controls.ComboBox;
using MessageBox = System.Windows.MessageBox;

namespace NetWatch.Controls;

public partial class AlertsPane : System.Windows.Controls.UserControl
{
    private AlertEngine _engine = null!;
    private SettingsStore _store = null!;
    private Database _db = null!;
    private Action<string> _pivot = null!;
    private List<AlertRecord> _rows = [];
    private bool _updating;
    private AlertRecord? Current => Rows.SelectedItem as AlertRecord;
    public AlertsPane() { InitializeComponent(); GridCsv.Attach(Rows); }
    internal void Initialize(Database db, AlertEngine engine, SettingsStore store, Action<string> pivot)
    {
        Queue.ItemsSource=new[]{"Alerts","Review queue","Learning findings","Observations","All review items"};
        Queue.SelectedIndex=0;
        _db = db; _engine = engine; _store = store; _pivot = pivot;
    }

    internal async Task RefreshAsync(string from, string to)
    {
        long Local(string value) => new DateTimeOffset(DateTime.ParseExact(value, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)).ToUnixTimeMilliseconds();
        long first = Local(from), last = Local(to) + 59999;
        _from=from; _to=to;
        int view=Queue.SelectedIndex;
        long now=Database.Now;
        var search=Search.Text.Trim();
        static string Choice(ComboBox b)=>b.SelectedIndex<=0?"":(string)b.SelectedItem;
        string severity=Choice(SeverityBox),status=Choice(StatusBox),detector=Choice(DetectorBox),app=Choice(ProcessBox);
        int page=_page,request=++_request;
        var data=await Task.Run(()=>
        {
            var state=_engine.State(now);
            var records=_engine.Page(now,view,first,last,page,search,severity,status,detector,app);
            return (state,records,preliminary:_engine.Preliminary(now));
        });
        if(request!=_request)return;
        _updating=true;
        var state=data.state;
        _rows=data.records.Take(100).ToList();
        Next.IsEnabled=data.records.Count>100;
        Back.IsEnabled=_page>0;
        PageLabel.Text=Loc.Pick($"Page {_page+1}",$"صفحه {_page+1}",$"صفحة {_page+1}");
        Preliminary.Visibility=data.preliminary!=null?Visibility.Visible:Visibility.Collapsed;
        Preliminary.Content=Loc.T("Preliminary finding")+"   ·   "+Loc.T(data.preliminary??"");
        Extend.Visibility=EndEarly.Visibility=LearnBar.Visibility=state.Learning?Visibility.Visible:Visibility.Collapsed;
        Restart.Visibility=state.Learning?Visibility.Visible:Visibility.Collapsed;
        LearnBar.Value=Math.Clamp(100d*(now-state.Start)/Math.Max(1,state.End-state.Start),0,100);
        Summary.Text=!_store.Current.Detectors.Enabled?"Detection paused":state.Caption(now)+"    ·    "+_rows.Count+" items";
        SeverityColumn.Visibility=view==2?Visibility.Collapsed:Visibility.Visible;
        ScoreColumn.Visibility=view==2 || Loc.Simple?Visibility.Collapsed:Visibility.Visible;
        EmptyTitle.Text=state.Learning && view!=2?"Building your baseline":view==2?"No findings during this period":"No matching items";
        ShowLearning.Visibility=state.Learning && view!=2?Visibility.Visible:Visibility.Collapsed;
        Empty.Text=state.Learning && view!=2?"NETRA is recording which programs connect to each destination. Notifications stay quiet until learning ends.":
            (state.Ramping(now)||state.Pending) && view is 1 or 3 or 4?"Only evidence tiers 2 and 3 are visible during review and ramp-up.":
            "No matching items. Adjust the dates or filters.";
        Empty.Text=Loc.T(Empty.Text);
        EmptyTitle.Text=Loc.T(EmptyTitle.Text);
        if(Loc.Simple)ShowRaw.IsChecked=false;
        if(Loc.Rtl)Summary.Text=Loc.T(!_store.Current.Detectors.Enabled?"Detection paused":state.Learning?
            Loc.Pick("",$"یادگیری · {state.Remaining(now)} روز مانده",$"التعلّم · متبقّي {state.Remaining(now)} أيام"):state.Pending?"Trust review":"Monitoring")+"    ·    "+Loc.Pick("",$"{_rows.Count} مورد در این صفحه",$"{_rows.Count} عناصر في الصفحة");
        static void Set(ComboBox box, IEnumerable<string> options)
        {
            if (box.IsDropDownOpen) return;
            var prev = box.SelectedItem as string;
            box.ItemsSource = new[] { "All" }.Concat(options.Concat(prev==null || prev=="All"?[]:[prev]).Distinct()).ToArray();
            box.SelectedItem = prev != null && box.Items.Contains(prev) ? prev : "All";
        }
        Set(SeverityBox, ["Critical", "High", "Medium", "Low", "Info"]);
        Set(StatusBox, ["New", "Updated", "Acknowledged", "Confirmed", "FalsePositive", "AutoClosed"]);
        Set(DetectorBox, _rows.SelectMany(x => x.Evidence.Select(y => y.Key)).Order());
        Set(ProcessBox, _rows.Select(x => x.App).Order());
        _updating = false;
        Filter();
    }

    private int _page,_request;
    private string? _from,_to;
    private async void Reload()
    {
        if(_from==null || _to==null)return;
        try{await RefreshAsync(_from,_to);}catch(Exception ex){Summary.Text=ex.Message;}
    }
    private void FiltersChanged(object sender, RoutedEventArgs e)
    {
        if(!IsLoaded || _updating)return;
        _page=0;Reload();
    }
    private void Filter()
    {
        var rows=_rows;
        var id = Current?.Id;
        Rows.ItemsSource = rows;
        Rows.SelectedItem = rows.FirstOrDefault(x => x.Id == id) ?? rows.FirstOrDefault();
        EmptyState.Visibility=rows.Count==0?Visibility.Visible:Visibility.Collapsed;
        Divider.Visibility=rows.Count==0?Visibility.Collapsed:Visibility.Visible;
        Grid.SetRowSpan(Rows,rows.Count==0?3:1);
        Grid.SetRowSpan(EmptyState,3);

    }
    private void Selected(object sender, SelectionChangedEventArgs e)
    {
        Charts.Visibility=Current?.Evidence.Any(x=>x.Value?["behavioural"]?.GetValue<bool>()==true)==true?Visibility.Visible:Visibility.Collapsed;
        ContainAction.Visibility=_store.Current.Response.Containment?Visibility.Visible:Visibility.Collapsed;
        SnapshotActions.Visibility=Current?.SnapshotPath!=null?Visibility.Visible:Visibility.Collapsed;
        PacketEvidence.Visibility=Current!=null && _db.EvidencePath(Current.Id)!=null?Visibility.Visible:Visibility.Collapsed;
        SourceRecord.Visibility=EntryLink()!=null?Visibility.Visible:Visibility.Collapsed;
        Details.DataContext = Current;
        Details.Visibility = Current == null ? Visibility.Collapsed : Visibility.Visible;
    }
    private void Contain_Click(object sender,RoutedEventArgs e)
    {
        if(Current is not {} row || !_store.Current.Response.Containment)return;
        new ContainWindow(Window.GetWindow(this),_store,_db,row).ShowDialog();
        Reload();
    }
    private void Snapshot_Click(object sender,RoutedEventArgs e)=>Snapshot(false);
    private void CopySnapshot_Click(object sender,RoutedEventArgs e)=>Snapshot(true);
    private void Snapshot(bool copy)
    {
        try
        {
            if(Current==null || Response.Containment.Latest(_db,Current.Id) is not {} folder)
            {MessageBox.Show(Loc.T("The evidence folder is no longer available."));return;}
            if(copy)System.Windows.Clipboard.SetText(folder);
            else System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(folder){UseShellExecute=true});
        }
        catch(Exception ex){MessageBox.Show(ex.Message);}
    }
    private void CopyPacket(object sender,RoutedEventArgs e)
    {
        try{if(Current!=null && _db.EvidencePath(Current.Id) is {} path)System.Windows.Clipboard.SetText(path);}
        catch(Exception){MessageBox.Show(Loc.T("Could not copy the path."));}
    }
    private void OpenPacket(object sender,RoutedEventArgs e)
    {
        try
        {
            if(Current!=null && _db.EvidencePath(Current.Id) is {} path)
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path){UseShellExecute=true});
        }
        catch(Exception){MessageBox.Show(Loc.T("Choose a default Windows application for PCAPNG files."));}
    }
    private string? EntryLink()=>Current?.Evidence.Select(p=>p.Value?["entry_link"]?.ToString())
        .FirstOrDefault(link=>link!=null && ScoreWindow.IsEntry(link));
    private void Source_Click(object sender,RoutedEventArgs e)
    {
        if(EntryLink() is not {} link)return;
        try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(link){UseShellExecute=true});}
        catch(Exception){MessageBox.Show(Loc.T("Could not open the feed record."));}
    }
    private async void Respond(string status, Suppression? scope = null)
    {
        if (Current is not { } a) return;
        try
        {
            await Task.Run(() => _engine.Respond(a, status, scope?.Reason ?? "", scope));
            _rows = _rows.Select(x => x.Id == a.Id ? x with { Status = status, Note = scope?.Reason } : x).ToList();
            Filter();
        }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
    }
    private void Ack(object sender, RoutedEventArgs e) => Respond("Acknowledged");
    private void Confirm(object sender, RoutedEventArgs e) => Respond("Confirmed");
    private void Suppress(object sender, RoutedEventArgs e)
    {
        if (Current is not { } a) return;
        var form = new FormWindow("Mark as normal", Window.GetWindow(this));
        form.Label($"This pair would have silenced {_engine.Impact(a)} past items. Verified indicators remain visible.");
        if(a.Target!=a.Destination)form.Label("Destination suppression applies to "+a.Destination+" and its subdomains.");
        var target = form.Choose("Scope", a.Destination == null ? ["Process"] : ["Process and destination"]);
        var detector = form.Choose("Detector", ["Any", .. a.Evidence.Select(x => x.Key)]);
        var until = form.Choose("Expires", ["7 days", "30 days", "Never"]);
        var reason = form.Input("Reason", "Expected activity");
        form.Validate = () => string.IsNullOrWhiteSpace(reason.Text) ? "Enter a reason." : null;
        if (form.ShowDialog() != true) return;
        var key = target.Text;
        Respond("FalsePositive", new(key == "Destination" ? null : a.Process.ImageKey, key == "Process" ? null : a.Destination,
            detector.SelectedIndex == 0 ? null : detector.Text, until.SelectedIndex == 2 ? null : Database.Now + (until.SelectedIndex == 0 ? 7 : 30) * 86400000L, reason.Text));
    }
    internal Action<AlertRecord>? RequestProcess, RequestBlock;
    internal void AnalystVisible(bool enabled)=>TimelineAction.Visibility=enabled?Visibility.Visible:Visibility.Collapsed;
    void TimelineClick(object sender,RoutedEventArgs e)
    {
        if(Current is {} a && Window.GetWindow(this) is MainWindow main)main.InspectAlert(main,a);
    }
    private void ProcessDetails(object sender, RoutedEventArgs e) { if (Current is { } a) RequestProcess?.Invoke(a); }
    private void Block(object sender, RoutedEventArgs e) { if (Current is { } a) RequestBlock?.Invoke(a); }
    private void Pivot(object sender, RoutedEventArgs e) { if (Current?.Target is { } d) _pivot(d); }
    private void Copy(object sender, RoutedEventArgs e)
    {
        try { if (Current is { } a) System.Windows.Clipboard.SetText(a.Json()); }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
    }
    private void Export_Click(object sender, RoutedEventArgs e) => GridCsv.Save(Rows);
    private void PrevPage(object s,RoutedEventArgs e){_page=Math.Max(0,_page-1);Reload();}
    private void NextPage(object s,RoutedEventArgs e){_page++;Reload();}
    private void Preliminary_Click(object s,RoutedEventArgs e)=>Queue.SelectedIndex=2;
    private void Restart_Click(object s,RoutedEventArgs e)
    {
        if(MessageBox.Show(Loc.T("Reset the baseline and restart learning?"),"NETRA",MessageBoxButton.YesNo)==MessageBoxResult.Yes)
        {_engine.Reset(Database.Now);Reload();}
    }
    private void Extend_Click(object s,RoutedEventArgs e){_engine.ChangeLearning(Database.Now,1);Reload();}
    private void End_Click(object s,RoutedEventArgs e)
    {
        if(MessageBox.Show(Loc.T("End learning and review your baseline now?"),"NETRA",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
        _engine.ChangeLearning(Database.Now,0);
        OpenReview();
    }
    internal void OpenReview()
    {
        var window=new ReviewWindow(Window.GetWindow(this),_engine,_store,RequestReviewBlock);
        window.ShowDialog();
        Reload();
    }
    internal Action<Detect.FlowEvent>? RequestReviewBlock;
    private void Trust_Click(object s,RoutedEventArgs e)=>OpenReview();
    void Verify_Click(object sender,RoutedEventArgs e)=>ShowFacts(null);
    void Factor_Click(object sender,RoutedEventArgs e)=>ShowFacts(((FrameworkElement)sender).DataContext is AlertRecord.Factor f?f.Id:null);
    bool factsBusy;
    private async void ShowFacts(string? id)
    {
        if(factsBusy || Current is not { } a)return;
        factsBusy=true;
        try
        {
            var facts=await Task.Run(()=>_engine.Facts(a));
            if(IsLoaded && Window.GetWindow(this) is {} owner)new FactsWindow(owner,a,facts,id).ShowDialog();
        }
        catch(Exception ex){MessageBox.Show(ex.Message);}
        finally{factsBusy=false;}
    }
    private void Digest_Click(object s,RoutedEventArgs e)
    {
        var form=new FormWindow("Daily digest",Window.GetWindow(this),"Close"){Width=670,Height=650};
        form.Label(_engine.Digest(Database.Now)??"No data.");
        form.ShowDialog();
    }
    private void Behaviour_Click(object s,RoutedEventArgs e)
    {
        new BehaviourSettingsWindow(Window.GetWindow(this),_store,_db).ShowDialog();
        Reload();
    }
    private void Charts_Click(object s,RoutedEventArgs e)
    {
        if(Current is {} alert)new BehaviourWindow(Window.GetWindow(this),_db,alert).ShowDialog();
    }
    private void Settings_Click(object sender, RoutedEventArgs e)
        => new CalibrationWindow(Window.GetWindow(this),_store,_db,_engine).ShowDialog();
    private void Explain_Click(object sender,RoutedEventArgs e)
    {
        if(Current is {} alert)new ScoreWindow(Window.GetWindow(this),alert).ShowDialog();
    }
}
