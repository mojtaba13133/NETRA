using System.Globalization;
using System.Windows;
using NetWatch.Data;
using NetWatch.Controls;
using NetWatch.Detect;
using NetWatch.Models;
using System.Windows.Media;
using System.Windows.Controls;
using MenuItem=System.Windows.Controls.MenuItem;
using NetWatch.Alerts;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch;

public partial class MainWindow
{
    void AddPivots(params System.Windows.Controls.DataGrid[] grids)
    {
        foreach(var grid in grids)
        {
            string query="",value="";
            var menu=grid.ContextMenu!;
            var search=new MenuItem{Header="Search for this"};
            var time=new MenuItem{Header="Open timeline"};
            var copy=new MenuItem{Header="Copy value"};
            search.Click+=(_,_)=>OpenExplorer(query);
            time.Click+=(_,_)=>OpenExplorer(query,1);
            copy.Click+=(_,_)=>{try{System.Windows.Clipboard.SetText(value);}catch(Exception ex){StatusText.Text=ex.Message;}};
            menu.Items.Insert(0,copy);menu.Items.Insert(0,time);menu.Items.Insert(0,search);
            grid.PreviewMouseRightButtonDown+=(_,ev)=>
            {
                value=query="";
                var element=ev.OriginalSource as DependencyObject;
                while(element is Visual && element is not System.Windows.Controls.DataGridCell)
                    element=VisualTreeHelper.GetParent(element);
                if(element is not System.Windows.Controls.DataGridCell cell)return;
                grid.SelectedItem=cell.DataContext;
                var header=Loc.Header(cell.Column);
                var result=cell.DataContext switch
                {
                    AppUsage app when app.ProcessPath!=AllAppsPath=>("proc",app.ProcessPath),
                    AppRow row=>("proc",row.ProcessPath),
                    DestinationUsage d when d.Destination!=AllDestKey=>header=="Address"?("ip",d.RemoteIp):("dest",d.Destination),
                    DestinationRow d=>header=="Port"?("port",d.RemotePort.ToString()):header=="Address" || d.Domain==""?
                        ("ip",d.RemoteIp):("domain",d.Domain),
                    ConnectionReview r=>header switch
                    {
                        "Application" or "Path"=>("proc",r.Key.ProcessPath),
                        "Address"=>("ip",r.Ip),"Protocol"=>("port",r.Key.Port.ToString()),
                        _=>("dest",r.Destination)
                    },
                    _=>("","")
                };
                value=result.Item2??"";
                if(value!="")query=result.Item1+":"+InvestigationQuery.Quote(value);
            };
            menu.Opened+=(_,_)=>{
                search.Visibility=time.Visibility=copy.Visibility=_store.Current.AnalystTools && query!=""?Visibility.Visible:Visibility.Collapsed;
            };
            grid.SelectionChanged+=(_,_)=>{if(!menu.IsOpen)query=value="";};
        }
    }

    void Display_Click(object sender,RoutedEventArgs e)
    {
        var next=_store.Current.Copy();
        next.SimpleMode=SimpleView.IsChecked==true;
        next.HideIran=IranFilter.IsChecked==true;
        try
        {
            _store.Save(next);
            if(Loc.Simple!=next.SimpleMode)Loc.Use(next.UiLanguage,next.SimpleMode);
        }
        catch(Exception ex){SetAnalystVisibility();System.Windows.MessageBox.Show(ex.Message);}
    }
    void SetAnalystVisibility()
    {
        ExplainPage();
        SimpleView.IsChecked=_store.Current.SimpleMode;
        IranFilter.IsChecked=_store.Current.HideIran;
        Investigate.Visibility=_store.Current.AnalystTools?Visibility.Visible:Visibility.Collapsed;
        AlertsPanel.AnalystVisible(_store.Current.AnalystTools);
    }

    void Explore_Click(object sender,RoutedEventArgs e)=>OpenExplorer();
    void OpenExplorer(string query="",int view=0,Window? owner=null)
    {
        if(!_store.Current.AnalystTools)return;
        long Time(string value)=>new DateTimeOffset(DateTime.ParseExact(value,"yyyy-MM-dd HH:mm",CultureInfo.InvariantCulture)).ToUnixTimeMilliseconds();
        var range=GetRange();
        new ExploreWindow(owner??this,this,_db,_store,Time(range.from),Time(range.to)+59999,query,view).ShowDialog();
    }

    internal bool InspectAlert(Window owner,AlertRecord a,string? detector=null)
    {
        if(!_store.Current.AnalystTools)return false;
        ExploreWindow.FromAlert(owner,this,_db,_store,a,detector).ShowDialog();
        return true;
    }
    internal AlertRecord? Record(long id)=>_collector.Engine.Find(id);
    internal void InspectBlock(Window origin,ExploreRow row)=>OfferBlock(row.Process?.Path,row.Ip,row.Domain,
        row.Kind=="Alert"?row.Id:null,origin:origin);
    internal async void InspectProcess(Window owner,ProcessContext process)
    {
        try
        {
            var chain=await Task.Run(()=>_db.Ancestry(process.Path,process.Pid,process.CreatedMs));
            if(!owner.IsVisible)return;
            var dialog=ProcessDialog(process,chain);
            dialog.Owner=owner;
            dialog.ShowDialog();
        }
        catch(Exception ex){if(owner.IsVisible)MessageBox.Show(owner,ex.Message);}
    }
    internal async void InspectVt(Window owner,ExploreRow row,string field)
    {
        try
        {
            bool digest=field is "hash" or "proc" && row.Hash!=null;
            var target=digest?row.Hash:field=="ip"?row.Ip:row.Domain??row.Ip;
            if(string.IsNullOrEmpty(target))return;
            if(!digest && row.Internal){MessageBox.Show(owner,"Internal peers stay on this device.");return;}
            if(!digest && System.Net.IPAddress.TryParse(target,out var ip) && Collector.NetUtil.IsPrivate(ip))
            {MessageBox.Show(owner,"Private addresses stay on this device.");return;}
            if(MessageBox.Show(owner,$"Send {target} to VirusTotal for a report?","Online lookup",
                MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            if(digest && row.Process!=null)MessageBox.Show(owner,await _vt.HashReport(row.Process));
            else await DoCheckAsync(target,owner);
        }
        catch(Exception ex){if(owner.IsVisible)MessageBox.Show(owner,ex.Message);}
    }
}
