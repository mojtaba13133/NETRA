using System.Windows;
using System.Windows.Controls;
using Button=System.Windows.Controls.Button;
using static NetWatch.Loc;

namespace NetWatch.Controls;

// Every interactive firewall block, including the permanent legacy route,
// requires an explicit acknowledgement of the exact scope. Cancel is the default.
internal sealed class BlockReview:ReviewSurface
{
    internal static string Duration(int index)=>index switch{
        0=>Pick("15 minutes","۱۵ دقیقه","١٥ دقيقة"),
        1=>Pick("1 hour","۱ ساعت","ساعة"),
        2=>Pick("24 hours","۲۴ ساعت","٢٤ ساعة"),
        3=>Pick("Until reboot","تا راه‌اندازی مجدد ویندوز","حتى إعادة تشغيل ويندوز"),
        _=>Pick("Permanent · remove manually","دائمی · نیاز به رفع دستی","دائم · يُزال يدويًا")};
    internal static string Kind(string kind)=>kind switch{
        "app"=>Pick("Application","برنامه","التطبيق"),
        "domain"=>Pick("Domain","دامنه","النطاق"),
        _=>"IP"};
    internal static string ScopeImpact(string kind)=>kind switch{
        "app"=>Pick("Every running and future instance at this path will lose incoming and outgoing network access. Calls, downloads and sync in that application may stop.",
            "ارتباط ورودی و خروجی همهٔ اجراهای فعلی و بعدی این برنامه در این مسیر مسدود می‌شود. تماس، دانلود یا همگام‌سازی برنامه ممکن است قطع شود.",
            "ستُحظر اتصالات كل النسخ الحالية واللاحقة من هذا المسار في الاتجاهين. قد تتوقف المكالمات والتنزيل والمزامنة في التطبيق."),
        "domain"=>Pick("Windows will block the listed IP addresses for every application, in both directions. Other sites on the same servers can stop working. The domain may also use addresses outside this list.",
            "ویندوز نشانی‌های فهرست را برای همهٔ برنامه‌ها در هر دو جهت می‌بندد. سایت‌های دیگر روی همین سرورها هم ممکن است از کار بیفتند. امکان استفادهٔ دامنه از نشانی‌های خارج این فهرست وجود دارد.",
            "سيحظر ويندوز العناوين المدرجة لجميع التطبيقات في الاتجاهين. قد تتعطل مواقع أخرى على الخوادم نفسها. قد يستخدم النطاق عناوين خارج القائمة."),
        _=>Pick("All applications will lose incoming and outgoing access to this address. Other websites, sign-in or updates on a shared server may stop working.",
            "دسترسی همهٔ برنامه‌ها به این نشانی در هر دو جهت مسدود می‌شود. اگر سرور مشترک باشد سایت‌های دیگر، ورود به حساب یا به‌روزرسانی هم ممکن است قطع شوند.",
            "تفقد كل التطبيقات الاتصال بهذا العنوان في الاتجاهين. على الخوادم المشتركة قد تتعطل مواقع أخرى أو تسجيل الدخول أو التحديثات.")};

    internal readonly Button Apply;
    internal readonly System.Windows.Controls.CheckBox Acknowledge;
    internal BlockReview(Window owner,string kind,string target,int duration,string[]? addresses=null,
        int? refreshMinutes=null,bool shared=false,bool cached=false):base(owner,
        Pick("What will disconnect?","چه ارتباطی قطع می‌شود؟","ما الاتصالات التي ستنقطع؟"),
        Pick("Windows Firewall · No rule has been applied yet","فایروال ویندوز · هنوز قاعده‌ای اعمال نشده است","جدار ويندوز الناري · لم تُطبّق أي قاعدة بعد"),820,710)
    {
        var scope=Card(Body,Kind(kind)+"   ·   "+Duration(duration));
        var exact=Text(target,17,"Sky",true);exact.FlowDirection=System.Windows.FlowDirection.LeftToRight;
        scope.Children.Add(exact);
        scope.Children.Add(Text(ScopeImpact(kind),15,"Ink"));
        if(shared)scope.Children.Add(Text(Pick("Shared IP or CDN detected","IP مشترک یا شبکهٔ توزیع محتوا شناسایی شد","اكتُشف عنوان مشترك أو شبكة توزيع محتوى"),14,"Amber",true));
        if(refreshMinutes.HasValue)scope.Children.Add(Text(Pick($"The address list will change with DNS every {refreshMinutes} minutes.",
            $"فهرست نشانی‌ها هر {refreshMinutes} دقیقه با تغییر DNS به‌روز می‌شود.",
            $"ستُحدّث العناوين وفق DNS كل {refreshMinutes} دقيقة."),14,"Amber"));
        if(cached)scope.Children.Add(Text(Pick("Using cached DNS results.","از سابقهٔ DNS استفاده می‌شود.","تُستخدم نتائج DNS المخزّنة.")));
        if(addresses is {Length:>0})scope.Children.Add(Text(string.Join("   ·   ",addresses),13,"Sky"));
        var recovery=Card(Body,Pick("Avoid losing access","پیش از اقدام","قبل التنفيذ"));
        recovery.Children.Add(Text(Pick("If you depend on this connection for remote desktop, VPN or support, you may lose access to this PC. Save your work. If in doubt, cancel and use a 15-minute rule after checking with IT.",
            "اگر دسکتاپ راه دور، VPN یا پشتیبانی شما از این مسیر استفاده کند، ممکن است دسترسی‌تان به این رایانه قطع شود. کارتان را ذخیره کنید. اگر مطمئن نیستید، لغو کنید و پس از بررسی با مسئول فناوری از مسدودسازی ۱۵ دقیقه‌ای استفاده کنید.",
            "إذا اعتمد سطح المكتب البعيد أو VPN أو الدعم على هذا الاتصال فقد تفقد الوصول للجهاز. احفظ عملك. عند الشك ألغِ وراجع قسم التقنية قبل اختيار حظر مدته ١٥ دقيقة."),14,"Amber"));
        recovery.Children.Add(Text(Pick("To undo, open Firewall rules, select the rule and choose Unblock selected. Windows may keep timed rules active until the collector runs again. Reconnect any interrupted sessions manually.",
            "برای بازگشت، در «قواعد فایروال» قانون را انتخاب کنید و «رفع مسدودی» را بزنید. اگر جمع‌آور متوقف باشد، قواعد موقت ممکن است تا اجرای مجدد آن بمانند. ارتباط قطع‌شده را دوباره برقرار کنید.",
            "للتراجع افتح قواعد الجدار الناري واختر القاعدة ثم إلغاء الحظر. قد تبقى القواعد المؤقتة حتى عودة خدمة الجمع. أعد الاتصال بالجَلسات المنقطعة يدويًا."),14,"Secondary"));
        Acknowledge=Toggle(Pick("I understand which connections may stop.","می‌دانم کدام ارتباط‌ها ممکن است قطع شوند.","أفهم ما قد ينقطع من اتصالات."),false);
        Footer.Children.Add(Acknowledge);
        var cancel=Action(Pick("Cancel","لغو","إلغاء"),()=>DialogResult=false);
        cancel.IsCancel=true;cancel.IsDefault=true;Footer.Children.Add(cancel);
        Apply=Action(Pick("Block now","اعمال مسدودسازی","تطبيق الحظر"),()=>{if(Acknowledge.IsChecked==true)DialogResult=true;});
        Apply.IsEnabled=false;
        Acknowledge.Checked+=(_,_)=>Apply.IsEnabled=true;Acknowledge.Unchecked+=(_,_)=>Apply.IsEnabled=false;
        Footer.Children.Add(Apply);
    }
}
