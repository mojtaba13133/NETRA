using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using MenuItem=System.Windows.Controls.MenuItem;
using ContextMenu=System.Windows.Controls.ContextMenu;
using MessageBox=System.Windows.MessageBox;
using Clipboard=System.Windows.Clipboard;

namespace NetWatch.Controls;

public sealed class LinkText:TextBlock
{
    public static readonly DependencyProperty ValueProperty=DependencyProperty.Register(nameof(Value),typeof(string),typeof(LinkText),
        new PropertyMetadata("",(d,e)=>TextActions.Links((TextBlock)d,e.NewValue as string??"")));
    public string Value {get=>(string)GetValue(ValueProperty);set=>SetValue(ValueProperty,value);}
}

internal static class TextActions
{
    static readonly Regex Tokens=new(@"https?://[^\s<>""'«»]+|(?<![\w])(?:T[0-9]{4}(?:\.[0-9]{3})?|DET[0-9]{4})(?![\w])",
        RegexOptions.CultureInvariant);
    internal static string? Address(string raw)
    {
        if(Regex.IsMatch(raw,@"^T[0-9]{4}(\.[0-9]{3})?\z"))
            return "https://attack.mitre.org/techniques/"+raw.Replace('.','/')+"/";
        if(Regex.IsMatch(raw,@"^DET[0-9]{4}\z"))
            return "https://attack.mitre.org/detectionstrategies/"+raw+"/";
        if(raw.Length>2048 || raw.Contains('\\') || raw.Any(char.IsControl) ||
           !Uri.TryCreate(raw,UriKind.Absolute,out var url) || url.Scheme!="https" ||
           !url.IsDefaultPort || url.IsLoopback || url.UserInfo.Length!=0 || url.HostNameType!=UriHostNameType.Dns ||
           !url.IdnHost.Contains('.'))return null;
        return url.AbsoluteUri;
    }
    static void Open(string safe)
    {
        try
        {
            string host=new Uri(safe).IdnHost;
            if(host!="attack.mitre.org" && !UrlGuard.IsAllowed(safe) &&
                MessageBox.Show(Loc.Pick("Open this link in your browser?","این نشانی در مرورگر باز شود؟","هل تفتح الرابط في المتصفح؟")+
                    "\n\n"+safe,host,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            Process.Start(new ProcessStartInfo(safe){UseShellExecute=true});
        }
        catch(Exception ex){MessageBox.Show(ex.Message);}
    }
    internal static void Copy(string value)
    {
        try{Clipboard.SetText(value);}
        catch(Exception ex){MessageBox.Show(ex.Message);}
    }

    internal static void Links(TextBlock text,string value)
    {
        text.Inlines.Clear();
        int at=0;
        foreach(Match m in Tokens.Matches(value))
        {
            string label=m.Value.TrimEnd('.',',','،','؛',')',']');
            if(Address(label) is not {} link)continue;
            if(m.Index>at)text.Inlines.Add(new Run(value[at..m.Index]));
            var item=new Hyperlink(new Run(label)){ToolTip=link,Cursor=System.Windows.Input.Cursors.Hand};
            item.SetResourceReference(TextElement.ForegroundProperty,"Sky");
            item.Click+=(_,_)=>Open(link);
            var menu=new ContextMenu();
            var copy=new MenuItem{Header=Loc.Pick("Copy link","کپی پیوند","نسخ الرابط")};
            copy.Click+=(_,_)=>Copy(link);menu.Items.Add(copy);
            var line=new MenuItem{Header=Loc.Pick("Copy text","کپی متن","نسخ النص")};
            line.Click+=(_,_)=>Copy(value);menu.Items.Add(line);item.ContextMenu=menu;
            text.Inlines.Add(item);
            at=m.Index+label.Length;
        }
        if(at<value.Length)text.Inlines.Add(new Run(value[at..]));
    }

    internal static void Install()
    {
        EventManager.RegisterClassHandler(typeof(TextBlock),FrameworkElement.LoadedEvent,new RoutedEventHandler((sender,_)=>{
            var b=(TextBlock)sender;
            if(b is LinkText || b.TemplatedParent!=null || b.Text.Length>12000 ||
                BindingOperations.IsDataBound(b,TextBlock.TextProperty) ||
                (!b.Text.Contains("https://") && !b.Text.Contains('T')) ||
                !Tokens.IsMatch(b.Text) || b.Inlines.OfType<Hyperlink>().Any())return;
            Links(b,b.Text);
        }));
        EventManager.RegisterClassHandler(typeof(TextBlock),ContextMenuService.ContextMenuOpeningEvent,
            new ContextMenuEventHandler((sender,e)=>{
                var b=(TextBlock)sender;
                if(e.Handled || b.ContextMenu!=null || b.TemplatedParent is PasswordBox ||
                    e.OriginalSource is Hyperlink || string.IsNullOrWhiteSpace(b.Text))return;
                // Keep the grid's normal actions. GridCsv supplies a cell-copy command.
                for(DependencyObject? p=b;p is System.Windows.Media.Visual;p=System.Windows.Media.VisualTreeHelper.GetParent(p))
                    if(p is System.Windows.Controls.DataGridCell or PasswordBox or System.Windows.Controls.TextBox or FrameworkElement{ContextMenu:not null})return;
                var menu=new ContextMenu{PlacementTarget=b,Placement=System.Windows.Controls.Primitives.PlacementMode.MousePoint};
                var copy=new MenuItem{Header=Loc.Pick("Copy text","کپی متن","نسخ النص")};
                copy.Click+=(_,_)=>Copy(b.Text);menu.Items.Add(copy);menu.IsOpen=true;e.Handled=true;
            }));
    }
}
