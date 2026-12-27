namespace NetWatch;

public partial class MainWindow
{
    void ExplainPage()
    {
        if(PageAdvice==null || Tabs==null)return;
        DisplayMode.Text=Loc.T(Loc.Simple?"Simple mode":"Advanced mode");
        PageAdvice.Text=(Loc.Simple,Tabs.SelectedIndex) switch
        {
            (true,0)=>Loc.Pick("Start with an unfamiliar app. Select its alert and open the summary to see why it matters.",
                "اول سراغ برنامه‌ای بروید که نمی‌شناسید. هشدارش را انتخاب کنید و روی خلاصه بزنید تا دلیل و راه بررسی را ببینید.",
                "ابدأ بتطبيق لا تعرفه. اختر التنبيه وافتح الملخص لمعرفة السبب والخطوة التالية."),
            (true,1)=>Loc.Pick("Look for a jump in data sent. Compare the time with calls, backups or uploads.",
                "اگر حجم ارسال ناگهان بالا رفته، ببینید همان موقع تماس تصویری، پشتیبان‌گیری یا ارسال فایل داشته‌اید یا نه.",
                "قارن أي زيادة في الإرسال بمواعيد المكالمات والنسخ الاحتياطي ورفع الملفات."),
            (true,2)=>Loc.Pick("Select an app to see where it connected. Check its file location if you do not recognize it.",
                "روی نام برنامه بزنید تا ببینید به کجا وصل شده است. اگر آن را نمی‌شناسید محل فایلش را بررسی کنید.",
                "اختر تطبيقاً لرؤية وجهاته. راجع مكان الملف إن لم تعرفه."),
            (true,3)=>Loc.Pick("Select a site to see which apps contacted it. More than one site can share an address.",
                "یک مقصد را انتخاب کنید تا برنامه‌هایی را که به آن وصل شده‌اند ببینید. چند سایت ممکن است یک IP مشترک داشته باشند.",
                "اختر وجهة لرؤية التطبيقات المتصلة بها. قد تشترك عدة مواقع في عنوان واحد."),
            (true,4)=>Loc.Pick("Select a connection to compare its time, destination and data sent with what you were doing.",
                "یک ارتباط را انتخاب کنید. زمان، مقصد و حجم ارسال را با کاری که انجام می‌دادید مقایسه کنید.",
                "اختر اتصالاً وقارن وقته ووجهته وحجم الإرسال بما كنت تفعله."),
            (true,5)=>Loc.Pick("Choose the period first. Review filters and remove personal details before sharing.",
                "اول بازهٔ زمانی و فیلترها را بررسی کنید. پیش از فرستادن گزارش، اطلاعات شخصی را از آن بردارید.",
                "اختر الفترة وراجع المرشحات واحذف المعلومات الشخصية قبل المشاركة."),
            (false,0)=>Loc.Pick("Compare evidence tiers and signal weights. Open a finding to verify the process, timeline and MITRE references.",
                "سطح شواهد و وزن هر نشانه را مقایسه کنید. برای بررسی فرایند، ترتیب رویدادها و پیوندهای MITRE یک هشدار را باز کنید.",
                "قارن مستويات الأدلة وأوزان الإشارات وراجع العملية والتسلسل الزمني ومراجع MITRE."),
            (false,1)=>Loc.Pick("Compare inbound and outbound traffic by application and endpoint within the selected interval.",
                "در بازهٔ انتخابی، ترافیک ورودی و خروجی را به تفکیک برنامه و مقصد مقایسه کنید.",
                "قارن حركة البيانات الواردة والصادرة حسب التطبيق والوجهة خلال الفترة المحددة."),
            (false,2)=>Loc.Pick("Verify executable paths and compare destination changes before trusting an image.",
                "پیش از تأیید برنامه، مسیر فایل اجرایی و تغییرات مقصدهای آن را بررسی کنید.",
                "تحقق من مسارات الملفات التنفيذية وتغير الوجهات قبل الوثوق بالتطبيق."),
            (false,3)=>Loc.Pick("Correlate IP ownership, DNS history and reputation. CDN addresses may serve unrelated sites.",
                "مالک شبکه، سابقهٔ DNS و گزارش‌های امنیتی را مقایسه کنید. سایت‌های نامرتبط می‌توانند از یک IP شبکهٔ توزیع محتوا استفاده کنند.",
                "قارن مالك الشبكة وسجل DNS والسمعة. قد تخدم عناوين CDN مواقع مختلفة."),
            (false,4)=>Loc.Pick("Compare endpoints, ports and transfer patterns. Use Ctrl+K to inspect the event timeline.",
                "مقصد، پورت و الگوی تبادل داده را مقایسه کنید. برای دنبال کردن ترتیب رویدادها از Ctrl+K استفاده کنید.",
                "قارن الوجهات والمنافذ وأنماط النقل. استخدم Ctrl+K لمراجعة التسلسل الزمني."),
            (false,5)=>Loc.Pick("Check interval and destination filters before comparing totals or exporting data.",
                "پیش از مقایسهٔ مجموع ترافیک یا گرفتن خروجی، بازهٔ زمانی و فیلتر مقصد را بررسی کنید.",
                "تحقق من الفترة ومرشحات الوجهات قبل مقارنة المجاميع أو التصدير."),
            _=>""
        };
    }
}
