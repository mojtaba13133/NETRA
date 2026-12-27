using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using DataGrid=System.Windows.Controls.DataGrid;

namespace NetWatch.Controls;

// A star column otherwise tries to borrow space from neighbours that have
// already reached their minimum widths, so dragging the divider does nothing.
internal static class GridSizing
{
    static bool installed;
    internal static void Install()
    {
        if(installed)return;
        installed=true;
        EventManager.RegisterClassHandler(typeof(DataGrid),FrameworkElement.LoadedEvent,
            new RoutedEventHandler((sender,_)=>{
                var grid=(DataGrid)sender;
                foreach(var col in grid.Columns)
                {
                    if(!col.CanUserResize)continue;
                    col.MinWidth=Math.Min(48,col.MinWidth);
                }
            }));
        EventManager.RegisterClassHandler(typeof(DataGridColumnHeader),Thumb.DragStartedEvent,
            new DragStartedEventHandler((s,e)=>{
                var h=(DataGridColumnHeader)s;
                if(e.OriginalSource is not Thumb || h.Column==null)return;
                DependencyObject? parent=h;
                while(parent!=null && parent is not DataGrid)parent=VisualTreeHelper.GetParent(parent);
                if(parent is not DataGrid grid)return;
                if(h.Column.DisplayIndex<grid.FrozenColumnCount)grid.FrozenColumnCount=0;
                var widths=grid.Columns.Where(c=>c.Visibility==Visibility.Visible && c.Width.IsStar)
                    .Select(c=>(col:c,value:c.ActualWidth)).ToArray();
                foreach(var (col,value) in widths)col.Width=new DataGridLength(Math.Max(col.MinWidth,value));
            }),true);
    }
}
