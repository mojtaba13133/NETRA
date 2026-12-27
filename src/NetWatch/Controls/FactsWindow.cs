using System.Windows;
using System.Windows.Controls;
using NetWatch.Alerts;
using static NetWatch.Loc;
using TextBox=System.Windows.Controls.TextBox;
using FlowDirection=System.Windows.FlowDirection;

namespace NetWatch.Controls;

internal sealed class FactsWindow:ReviewSurface
{
    internal FactsWindow(Window owner,AlertRecord a,string verified,string? focus=null):base(owner,
        Pick("Why this alert?","دلیل این هشدار چیست؟","لماذا ظهر التنبيه؟"),
        Pick("Review what was observed before acting. Right-click any paragraph to copy it.",
        "قبل از اقدام، زمان و مقصد ارتباط را بررسی کنید. برای کپی هر بخش روی آن راست‌کلیک کنید.",
        "راجع الوقت والوجهة قبل اتخاذ قرار. انقر بزر الفأرة الأيمن لنسخ أي فقرة."),910,810)
    {
        var summary=Card(Body);
        summary.Children.Add(Row(Text(FactGuide.Headline(a),21,"Ink",true),new ProgramIcon{File=a.Process.Path,Width=28,Height=28}));
        var sentence=FactGuide.Summary(a);
        summary.Children.Add(Text(sentence[(sentence.IndexOf('\n')+1)..],15,"Secondary"));
        summary.Children.Add(Text(Pick("If the time or the program is unfamiliar, compare its location and publisher, then check whether the connection repeats while you are not using it.",
            "اگر برنامه یا زمان ارتباط را نمی‌شناسید، محل فایل و نام ناشر را ببینید. بعد بررسی کنید وقتی از برنامه استفاده نمی‌کنید، باز هم به همین مقصد وصل می‌شود یا نه.",
            "إذا لم تتعرّف على الوقت أو التطبيق، راجع المسار والناشر وتحقّق من تكرار الاتصال عند عدم استخدامه."),14,"Sky"));
        foreach(var (id,node) in a.Evidence.OrderByDescending(x=>x.Key==focus))
        {
            var card=Card(Body);
            card.Children.Add(Text(FactGuide.Describe(id,node),16,id==focus?"Accent":"Ink",true));
            card.Children.Add(Text(FactGuide.Explain(id),15,"Secondary"));
            if(!Simple)
            {
                card.Children.Add(Text($"{id}   ·   {T("Score")} {node?["weight"]?.ToString()??"0"} / 100",13,"Sky"));
                if(node?["window_start"] is System.Text.Json.Nodes.JsonValue start && start.TryGetValue<long>(out var left)
                    && node?["window_end"] is System.Text.Json.Nodes.JsonValue end && end.TryGetValue<long>(out var right)
                    && left>=0 && right>=left && right<=253402300799999)
                    card.Children.Add(Text($"{DateTimeOffset.FromUnixTimeMilliseconds(left).LocalDateTime:g}  —  {DateTimeOffset.FromUnixTimeMilliseconds(right).LocalDateTime:g}",13,"Secondary"));
            }
            if(node?["entry_link"]?.ToString() is {} link && TextActions.Address(link)!=null)
                card.Children.Add(new LinkText{Value=link,TextWrapping=TextWrapping.Wrap,FlowDirection=FlowDirection.LeftToRight});
        }
        var file=Card(Body,T("What you can verify"));
        file.Children.Add(Text(a.Process.Path,15,"Sky"));
        file.Children.Add(Text(Pick("Publisher","ناشر","الناشر")+"   "+(a.Process.Signer??T("Unknown"))+"   ·   "+
            T(a.Process.Signature??"Unknown")+"   ·   PID "+a.Process.Pid,14,"Secondary"));
        if(!string.IsNullOrEmpty(a.Process.Parent))file.Children.Add(Text(Pick("Started by","برنامهٔ آغازگر","التطبيق الذي بدأه")+"   "+a.Process.Parent));
        if(!string.IsNullOrWhiteSpace(a.Mapping))
        {
            var references=Card(Body,T("References"));
            references.Children.Add(new LinkText{Value=a.Mapping,FontSize=15,FlowDirection=FlowDirection.LeftToRight,TextWrapping=TextWrapping.Wrap});
        }
        var extra=Card(Body);
        var advanced=Toggle(T("Technical details"),!Simple);
        extra.Children.Add(advanced);
        var detail=new StackPanel();
        extra.Children.Add(detail);
        detail.Children.Add(Text(Pick("Weights indicate how much each rule contributes to the score. The score is a review priority, not an infection probability. The commands below are shown for reference and do not run automatically.",
            "امتیاز نشان می‌دهد این مورد را با چه اولویتی بررسی کنید. مثلاً امتیاز ۸۰ به معنی ۸۰ درصد احتمال آلودگی نیست. دستورهای زیر برای بررسی امضا و اثر انگشت فایل هستند و خودکار اجرا نمی‌شوند.",
            "الدرجة لترتيب أولوية المراجعة ولا تمثل احتمال الإصابة. أوامر فحص التوقيع والبصمة أدناه لا تعمل تلقائيًا."),14,"Secondary"));
        var raw=new TextBox{Text=verified+"\n\n"+a.Details,IsReadOnly=true,Height=245,TextWrapping=TextWrapping.Wrap,
            FlowDirection=FlowDirection.LeftToRight,VerticalContentAlignment=VerticalAlignment.Top,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        detail.Children.Add(raw);
        void Change()=>detail.Visibility=advanced.IsChecked==true?Visibility.Visible:Visibility.Collapsed;
        advanced.Checked+=(_,_)=>Change();advanced.Unchecked+=(_,_)=>Change();Change();
        Footer.Children.Add(Action(T("Copy summary"),()=>TextActions.Copy(sentence)));
        Footer.Children.Add(Action(T("Copy full explanation"),()=>TextActions.Copy(FactGuide.Full(a)+(advanced.IsChecked==true?"\n\n"+raw.Text:""))));
        Footer.Children.Add(Action(T("Close"),Close,true));
        Status.Text=Pick("Review addresses, paths and identifiers before sharing.","پیش از فرستادن متن برای دیگران، آدرس‌ها، مسیر فایل‌ها و شناسه‌ها را بازبینی کنید.","راجع العناوين والمسارات والمعرّفات قبل مشاركة النص.");
    }
}
