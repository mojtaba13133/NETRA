using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;
using ComboBox=System.Windows.Controls.ComboBox;
using DataGrid=System.Windows.Controls.DataGrid;
using FlowDirection=System.Windows.FlowDirection;
using Application=System.Windows.Application;
using ContextMenu=System.Windows.Controls.ContextMenu;
using MenuItem=System.Windows.Controls.MenuItem;
using Binding=System.Windows.Data.Binding;

namespace NetWatch;

// Translation affects presentation only. Protocol names, detector keys, query
// syntax, filenames, user-entered values and forensic records stay unchanged.
internal static class Loc
{
    internal static readonly string[] Codes=["en","fa","ar"];
    internal static readonly string[] Names=["English","فارسی","العربية"];
    internal static int Index {get;private set;}
    internal static string Code=>Codes[Index];
    internal static bool Rtl=>Index!=0;
    internal static bool Simple {get;private set;}
    static readonly Lazy<System.Windows.Media.FontFamily> PersianFace=new(()=>new(new Uri("pack://application:,,,/NETRA;component/"),"./Resources/#Vazirmatn, Segoe UI"));
    internal static System.Windows.Media.FontFamily Persian=>PersianFace.Value;
    internal static readonly System.Windows.Media.FontFamily Latin=new("Segoe UI Variable Text, Segoe UI");
    internal static System.Windows.Media.FontFamily Font=>Rtl?Persian:Latin;
    static readonly Lazy<Dictionary<string,string[]>> Plain=new(()=>Read("simple").ToDictionary(r=>r[0]));
    internal static string Pick(string en,string fa,string ar)=>Index switch{1=>fa,2=>ar,_=>en};
    static readonly Lazy<Dictionary<string,string[]>> Words=new(()=>Read("labels").ToDictionary(r=>r[0]));
    static readonly ConditionalWeakTable<DependencyObject,Dictionary<DependencyProperty,(string Key,string Last)>> Originals=new();
    static bool installed;
    internal static IEnumerable<string[]> Read(string resource)
    {
        using var stream=typeof(Loc).Assembly.GetManifestResourceStream("NetWatch."+resource)??throw new InvalidDataException(resource);
        using var reader=new StreamReader(stream);
        while(reader.ReadLine() is {} row)
            if(!string.IsNullOrWhiteSpace(row))yield return row.Split('\t');
    }
    static string Key(string value)=>string.Join(" ",value.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries));
    internal static string T(string value)
    {
        if(string.IsNullOrWhiteSpace(value))return value;
        if(Simple && Plain.Value.TryGetValue(Key(value),out var plain))return plain[Index+1];
        if(Index==0)return value;
        if(Words.Value.TryGetValue(Key(value),out var translations))
            return value[..(value.Length-value.TrimStart().Length)]+translations[Index]+value[value.TrimEnd().Length..];
        int rule=value.LastIndexOf(" (R-",StringComparison.Ordinal);
        if(rule>0 && value.EndsWith(')'))return T(value[..rule])+value[rule..];
        if(value.Contains('·'))return string.Join("  ·  ",value.Split('·').Select(x=>T(x.Trim())));
        return value;
    }
    internal static string Header(DataGridColumn column)=>Originals.TryGetValue(column,out var properties) &&
        properties.TryGetValue(DataGridColumn.HeaderProperty,out var value)?value.Key:column.Header?.ToString()??"";
    static void Label(DependencyObject item,DependencyProperty property)
    {
        if(item.GetValue(property) is not string text || string.IsNullOrWhiteSpace(text) ||
            BindingOperations.IsDataBound(item,property))return;
        if(Originals.TryGetValue(item,out var known) && known.TryGetValue(property,out var saved) &&
            saved.Last==text)text=saved.Key;
        else if(!Plain.Value.ContainsKey(Key(text)) && !Words.Value.ContainsKey(Key(text)) && !text.StartsWith("NETRA   ·   ",StringComparison.Ordinal))return;
        string translated=T(text);
        Originals.GetOrCreateValue(item)[property]=(text,translated);
        if(!Equals(item.GetValue(property),translated))item.SetCurrentValue(property,translated);
    }
    static void Walk(DependencyObject element)
    {
        if(element is Window win)
        {
            win.FontFamily=win is Controls.ChooseLanguageWindow?Persian:Font;
            if(win is Controls.GuideWindow or Controls.ChooseLanguageWindow)return;
        }
        if(element is FrameworkElement e)
        {
            if(e.Tag is "AdvancedOnly" or "SimpleOnly")
                e.Visibility=(e.Tag is "SimpleOnly")==Simple?Visibility.Visible:Visibility.Collapsed;
            Label(e,FrameworkElement.ToolTipProperty);
            if(e.ContextMenu!=null)Walk(e.ContextMenu);
            if(e is System.Windows.Controls.TextBox or PasswordBox or DatePicker)
            {
                e.FlowDirection=FlowDirection.LeftToRight;
                return;
            }
        }
        switch(element)
        {
            case TextBlock b:Label(b,TextBlock.TextProperty);return;
            case MenuItem mi:Label(mi,HeaderedItemsControl.HeaderProperty);break;
            case Window w:
                w.FlowDirection=Rtl?FlowDirection.RightToLeft:FlowDirection.LeftToRight;
                Label(w,Window.TitleProperty);break;
            case ContentControl control:Label(control,ContentControl.ContentProperty);break;
            case DataGrid grid:
                foreach(var col in grid.Columns)Label(col,DataGridColumn.HeaderProperty);
                return;
            case ComboBox combo when combo.Name is "Scope" or "Grouping" or "Range" or "Queue" or "StatusBox" or "SeverityBox" or "ProcessBox" or "DetectorBox" or "Detector":
                combo.ItemTemplate=null;
                if(Rtl || Simple)combo.ItemTemplate=(DataTemplate)Application.Current.FindResource("LocalChoice");
                return;
        }
        if(element is ItemsControl {ItemsSource:not null})return;
        foreach(var child in LogicalTreeHelper.GetChildren(element).OfType<DependencyObject>().ToArray())Walk(child);
    }
    internal static void Use(string? code,bool? simple=null)
    {
        Simple=simple??Simple;
        Index=Math.Max(0,Array.IndexOf(Codes,code));
        if(!installed)
        {
            installed=true;
            Controls.TextActions.Install();
            EventManager.RegisterClassHandler(typeof(Window),FrameworkElement.LoadedEvent,
                new RoutedEventHandler((sender,_)=>Walk((Window)sender)));
            EventManager.RegisterClassHandler(typeof(ContextMenu),FrameworkElement.LoadedEvent,
                new RoutedEventHandler((sender,_)=>{Walk((ContextMenu)sender);}));
        }
        foreach(Window w in Application.Current.Windows.Cast<Window>().ToArray())
        {
            Walk(w);
            if(w is MainWindow m)m.LanguageChanged();
            w.InvalidateVisual();
        }
    }
    internal static void Save(SettingsStore store,string code,bool? viewed=null)
    {
        var settings=store.Current.Copy();
        settings.UiLanguage=Codes.Contains(code)?code:"en";
        settings.TourSeen=viewed??settings.TourSeen;
        store.Save(settings);
        if(Code!=settings.UiLanguage || Simple!=settings.SimpleMode)Use(settings.UiLanguage,settings.SimpleMode);
    }
}

public sealed class LocalTextConverter:IValueConverter
{
    public object Convert(object value,Type type,object parameter,CultureInfo culture)=>value is string s?Loc.T(s):value;
    public object ConvertBack(object value,Type type,object parameter,CultureInfo culture)=>Binding.DoNothing;
}
