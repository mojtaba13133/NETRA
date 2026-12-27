using System.Windows;
using NetWatch.Data;
using NetWatch.Firewall;
using NetWatch.Models;
using Binding = System.Windows.Data.Binding;
using Button = System.Windows.Controls.Button;
using DataGrid = System.Windows.Controls.DataGrid;
using DataGridLength = System.Windows.Controls.DataGridLength;
using DataGridTextColumn = System.Windows.Controls.DataGridTextColumn;
using Dock = System.Windows.Controls.Dock;
using DockPanel = System.Windows.Controls.DockPanel;
using HorizontalAlignment = System.Windows.HorizontalAlignment;
using Orientation = System.Windows.Controls.Orientation;
using StackPanel = System.Windows.Controls.StackPanel;

namespace NetWatch;

/// <summary>Lists current Windows Firewall blocks created by NETRA, with an Unblock action.</summary>
public sealed class BlockedWindow : Window
{
    private readonly Database _db;
    private readonly FirewallManager _fw;
    private readonly DataGrid _grid;

    public BlockedWindow(Database db, FirewallManager fw,Action<long>? openAlert=null)
    {
        _db = db;
        _fw = fw;

        Style = (Style)FindResource("Shell");
        Title = "Blocked items — Windows Firewall";
        Width = Math.Min(1240,SystemParameters.WorkArea.Width);
        Height = 510;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI");
        Icon = AppIcon.Image;

        var root = new DockPanel { Margin = new Thickness(14) };

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        DockPanel.SetDock(buttons, Dock.Bottom);

        var unblock = new Button { Content = "Unblock selected", Width = 130, Margin = new Thickness(0, 0, 8, 0) };
        unblock.Click += (_, _) => UnblockSelected();
        var close = new Button { Content = "Close", Width = 90, IsCancel = true };
        close.Click += (_, _) => Close();
        var link=new Button { Content="Open alert",Margin=new Thickness(0,0,8,0),IsEnabled=false };
        buttons.Children.Add(link);
        buttons.Children.Add(unblock);
        buttons.Children.Add(close);
        root.Children.Add(buttons);

        _grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            CanUserAddRows = false,
            HeadersVisibility = System.Windows.Controls.DataGridHeadersVisibility.Column,
            SelectionMode = System.Windows.Controls.DataGridSelectionMode.Single,
        };
        Controls.GridCsv.Attach(_grid);
        _grid.Columns.Add(Col("Type", nameof(BlockEntry.KindDisplay), 110));
        _grid.Columns.Add(Col("Blocked", nameof(BlockEntry.Key), 0, star: true));
        _grid.Columns.Add(Col("Current IPs",nameof(BlockEntry.Addresses),176));
        _grid.Columns.Add(Col("Next refresh",nameof(BlockEntry.Refresh),146));
        _grid.Columns.Add(Col("Domain status",nameof(BlockEntry.Warning),155));
        _grid.Columns.Add(Col("Reason / name", nameof(BlockEntry.Label), 160));
        _grid.Columns.Add(Col("Created", nameof(BlockEntry.Created), 140));
        _grid.Columns.Add(Col("Expires in", nameof(BlockEntry.Remaining),120));
        _grid.Columns.Add(Col("Alert",nameof(BlockEntry.AlertId),75));
        var preview=new System.Windows.Controls.TextBox{IsReadOnly=true,TextWrapping=TextWrapping.Wrap,MaxHeight=82,
            VerticalScrollBarVisibility=System.Windows.Controls.ScrollBarVisibility.Auto,Margin=new(0,8,0,0)};
        DockPanel.SetDock(preview,Dock.Bottom);root.Children.Add(preview);
        _grid.SelectionChanged+=(_,_)=>preview.Text=_grid.SelectedItem is BlockEntry{Kind:"domain"} hit?
            hit.Key+"    ·    "+hit.Warning+Environment.NewLine+hit.Addresses:"Select a domain to inspect all current addresses.";
        _grid.SelectionChanged+=(_,_)=>link.IsEnabled=openAlert!=null && _grid.SelectedItem is BlockEntry{AlertId:not null};
        link.Click+=(_,_)=>{if(_grid.SelectedItem is BlockEntry{AlertId:long id}){Close();openAlert?.Invoke(id);}};
        var tick=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
        tick.Tick+=(_,_)=>Reload();
        Closed+=(_,_)=>tick.Stop();
        tick.Start();
        root.Children.Add(_grid);

        Content = root;
        Loaded += (_, _) => Reload();
    }

    private static DataGridTextColumn Col(string header, string path, double width, bool star = false)
        => new()
        {
            Header = header,
            Binding = new Binding(path),
            Width = star ? new DataGridLength(1, System.Windows.Controls.DataGridLengthUnitType.Star) : new DataGridLength(width),
        };

    private void Reload()
    {
        var selected=(_grid.SelectedItem as BlockEntry)?.RuleName;
        var rows=new Response.TimedBlocks(_db,new Response.WindowsRules()).List();
        rows.AddRange(_db.GetBlocks());
        _grid.ItemsSource=rows;
        _grid.SelectedItem=rows.Find(x=>x.RuleName==selected);
    }

    private void UnblockSelected()
    {
        if (_grid.SelectedItem is not BlockEntry entry) return;

        if(System.Windows.MessageBox.Show(this,"Unblock "+entry.Key+"?","NETRA",MessageBoxButton.YesNo,
            MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        if(entry.State!=null)
        {
            try{new Response.TimedBlocks(_db,new Response.WindowsRules()).Remove(entry.RuleName);}
            catch(Exception ex){System.Windows.MessageBox.Show(this,ex.Message);}
            Reload();
            return;
        }
        var res = _fw.Remove(entry.RuleName);
        if(res.Ok)_db.RemoveBlock(entry.Kind, entry.Key);
        Reload();

        if (!res.Ok)
            System.Windows.MessageBox.Show(this,
                "Could not remove the firewall rule:\n" + res.Error,
                "NETRA", MessageBoxButton.OK, MessageBoxImage.Warning);
    }
}
