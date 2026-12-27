using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Brush=System.Windows.Media.Brush;
using FlowDirection=System.Windows.FlowDirection;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal record Lesson(string Key,string Locale,string Title,string Lead,string Steps,string Example,string Caution)
{
    internal static readonly Lesson[] All=Loc.Read("guide").Select(a=>new Lesson(a[0],a[1],a[2],a[3],a[4],a[5],a[6])).ToArray();
    internal static readonly string[] Tour=["welcome","first","alerts","evidence","ordinary","investigate","decision","privacy"];
    internal bool Match(string text)=>new[]{Title,Lead,Steps,Example,Caution}.Any(value=>value.Contains(text,StringComparison.OrdinalIgnoreCase));
}

public partial class GuideWindow:Window
{
    readonly SettingsStore store;
    bool tour,changing;
    Lesson[] list=[];
    internal GuideWindow(Window owner,SettingsStore store,bool wizard)
    {
        changing=true;
        this.store=store;tour=wizard;
        InitializeComponent();
        Owner=owner;
        Width=Math.Min(Width,SystemParameters.WorkArea.Width);
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        Languages.ItemsSource=Loc.Names;Languages.SelectedIndex=Loc.Index;
        Reload();
        Closed+=(_,_)=>{if(!store.Current.TourSeen)try{Loc.Save(store,Loc.Code,true);}catch(Exception){}};
    }
    void SwitchLanguage(object sender,SelectionChangedEventArgs e)
    {
        if(changing || Languages.SelectedIndex<0)return;
        var key=Topics.SelectedItem is Lesson l?l.Key:null;
        try
        {
            Loc.Save(store,Loc.Codes[Languages.SelectedIndex]);
            Reload(key);
        }
        catch(Exception ex){MessageBox.Show(this,ex.Message);}
    }
    void Reload(string? key=null)
    {
        changing=true;
        FontFamily=Loc.Font;
        FlowDirection=Loc.Rtl?FlowDirection.RightToLeft:FlowDirection.LeftToRight;
        Head.Text=Loc.T(tour?"Getting started":"Help & training");
        Title="NETRA · "+Head.Text;
        Mode.Content=Loc.T(tour?"Open guide":"Start tour");
        Back.Content=Loc.T("Back");
        Skip.Content=tour?Loc.Pick("Skip tour","رد کردن آموزش","تخطّي الجولة"):Loc.T("Close");
        Hint.Text=Loc.Pick("Press F1 on the dashboard to return here.","برای بازگشت از داشبورد F1 را بزنید.","اضغط F1 في اللوحة للعودة إلى الدليل.");
        CopyPage.Content=Loc.T("Copy lesson");
        SearchHint.Text=Loc.Pick("Find a topic or keyword","جست‌وجوی عنوان یا کلمه","ابحث عن موضوع أو كلمة");
        Search.ToolTip=SearchHint.Text;
        SearchHint.Visibility=Search.Visibility=tour?Visibility.Collapsed:Visibility.Visible;
        Search.Clear();
        Topics.DisplayMemberPath=nameof(Lesson.Title);
        changing=false;
        List(key);
    }
    void List(string? key)
    {
        var items=Lesson.All.Where(p=>p.Locale==Loc.Code).ToArray();
        list=tour?Lesson.Tour.Select(k=>items.Single(x=>x.Key==k)).ToArray():
            items.Where(p=>p.Match(Search.Text.Trim())).ToArray();
        Topics.ItemsSource=list;
        Topics.SelectedIndex=list.Length==0?-1:Math.Max(0,Array.FindIndex(list,l=>l.Key==key));
        if(list.Length==0)Render();
    }
    void Filter(object sender,TextChangedEventArgs e){if(!changing)List(null);}
    void SelectPage(object sender,SelectionChangedEventArgs e){if(!changing)Render();}
    void ToggleMode(object sender,RoutedEventArgs e)
    {
        var key=(Topics.SelectedItem as Lesson)?.Key;
        tour=!tour;Reload(tour?null:key);
    }
    void Previous(object sender,RoutedEventArgs e){if(Topics.SelectedIndex>0)Topics.SelectedIndex--;}
    void Forward(object sender,RoutedEventArgs e)
    {
        if(Topics.SelectedIndex==list.Length-1)Close();
        else Topics.SelectedIndex++;
    }
    void CopyLesson(object sender,RoutedEventArgs e)
    {
        if(Topics.SelectedItem is Lesson p)TextActions.Copy(string.Join(Environment.NewLine+Environment.NewLine,
            p.Title,p.Lead,p.Steps,p.Example,p.Caution));
    }
    void Finish(object sender,RoutedEventArgs e)=>Close();
    Brush Colour(string key)=>(Brush)FindResource(key);
    void Render()
    {
        Sheet.Children.Clear();PageScroll.ScrollToTop();
        int i=Topics.SelectedIndex;
        CopyPage.IsEnabled=i>=0;
        Back.IsEnabled=i>0;Next.IsEnabled=i>=0;
        Next.Content=i==list.Length-1?Loc.Pick("Finish","پایان","إنهاء"):Loc.T("Next");
        Position.Text=i<0?Loc.T("No matching items"):Loc.Pick($"Lesson {i+1} of {list.Length}",$"درس {i+1} از {list.Length}",$"الدرس {i+1} من {list.Length}");
        Progress.Maximum=Math.Max(1,list.Length);Progress.Value=i+1;
        if(Topics.SelectedItem is not Lesson page)return;
        Topics.ScrollIntoView(page);
        void Card(string heading,string text,string colour,bool hero=false)
        {
            var p=new StackPanel();
            p.Children.Add(new TextBlock{Text=heading,TextWrapping=TextWrapping.Wrap,FontSize=hero?23:16,
                Foreground=Colour(colour),FontWeight=FontWeights.SemiBold});
            var block=new TextBlock{Text=text,TextWrapping=TextWrapping.Wrap,FontSize=Loc.Rtl?16:15,
                LineHeight=Loc.Rtl?28:24,Foreground=Colour(hero?"Ink":"Secondary"),Margin=new Thickness(0,6,0,0)};
            p.Children.Add(block);
            Sheet.Children.Add(new Border{Style=(Style)FindResource("Glass"),Padding=new Thickness(19,15,19,16),
                Child=p,Margin=new Thickness(0,0,0,11)});
        }
        Card(page.Title,page.Lead,"Accent",true);
        Card(page.Key=="welcome" ? Loc.Pick("Start with the destination","بررسی را از مقصد شروع کنید","ابدأ بالوجهة") : Loc.Pick("Try this","این کار را امتحان کنید","جرّب هذه الخطوات"),page.Steps,"Sky");
        Card(page.Key=="welcome" ? Loc.Pick("A quiet connection after installation","ارتباط کم‌حجم پس از نصب","اتصال صغير بعد التثبيت") : Loc.Pick("A practical example","مثال عملی","مثال عملي"),page.Example,"Accent");
        Card(Loc.Pick("Before you decide","پیش از تصمیم‌گیری","قبل اتخاذ القرار"),page.Caution,"Amber");
    }
}
