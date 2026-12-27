using System.IO;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Capture;
using NetWatch.Monitoring;
using Button=System.Windows.Controls.Button;
using CheckBox=System.Windows.Controls.CheckBox;
using FlowDirection=System.Windows.FlowDirection;
using static NetWatch.Loc;
using Application=System.Windows.Application;

namespace NetWatch.Controls;

internal sealed class ChooseLanguageWindow:Window
{
    internal string? Choice;
    internal ChooseLanguageWindow()
    {
        Title="NETRA";Style=(Style)FindResource("Shell");
        Width=Math.Min(770,SystemParameters.WorkArea.Width);Height=Math.Min(410,SystemParameters.WorkArea.Height);
        WindowStartupLocation=WindowStartupLocation.CenterScreen;ResizeMode=ResizeMode.NoResize;
        var panel=new StackPanel{Margin=new Thickness(30),VerticalAlignment=VerticalAlignment.Center,FlowDirection=FlowDirection.LeftToRight};
        Content=new Border{Background=(System.Windows.Media.Brush)FindResource("Wash"),Child=panel};
        void Line(string text,int size,string color)=>panel.Children.Add(new TextBlock{Text=text,TextAlignment=TextAlignment.Center,
            TextWrapping=TextWrapping.Wrap,FontSize=size,FontWeight=FontWeights.SemiBold,Margin=new(0,0,0,12),
            Foreground=(System.Windows.Media.Brush)FindResource(color)});
        panel.Children.Add(new System.Windows.Controls.Image {
            Width=220,Height=66,Margin=new(0,0,0,8),
            Source=(System.Windows.Media.ImageSource)FindResource("NetraLogo")
        });
        Icon=AppIcon.Image;
        Line("Choose your language",21,"Ink");
        Line("زبان خود را انتخاب کنید     ·     اختر لغتك",18,"Secondary");
        var choices=new System.Windows.Controls.Primitives.UniformGrid{Columns=3,Margin=new(0,18,0,6)};
        panel.Children.Add(choices);
        for(int i=0;i<Codes.Length;i++)
        {
            string code=Codes[i];
            var button=new Button{Content=Loc.Names[i],Height=78,FontSize=21,Margin=new(7,0,7,0),
                FlowDirection=i==0?FlowDirection.LeftToRight:FlowDirection.RightToLeft};
            button.Click+=(_,_)=>{Choice=code;DialogResult=true;};
            choices.Children.Add(button);
        }
    }
}

internal sealed class StartWindow:ReviewSurface
{
    readonly SettingsStore store;
    readonly CheckBox automatic,packet,lists,online,samples,simple,hideIran;
    readonly PasswordBox vt,abuse,ipdb,feed;
    readonly bool installed;
    bool working;

    internal StartWindow(SettingsStore settings,bool managed):base(null!,
        Pick("Set up NETRA","راه‌اندازی NETRA","إعداد NETRA"),
        Pick("Review what will run on this PC. You can change these options later.",
            "قبل از شروع، امکانات فعال روی این رایانه را ببینید. بعداً در تنظیمات قابل تغییرند.",
            "راجع ما سيعمل على هذا الجهاز. يمكنك تغيير الخيارات لاحقًا."),950,870)
    {
        WindowStartupLocation=WindowStartupLocation.CenterScreen;
        store=settings;installed=managed;
        var s=store.Current;
        var experience=Card(Body,Pick("How much detail?","چقدر جزئیات می‌خواهید؟","ما مستوى التفاصيل المطلوب؟"));
        simple=Toggle(T("Simple mode"),s.SimpleMode);
        experience.Children.Add(simple);
        experience.Children.Add(Text(T("Start with a short explanation and a next step. Switch to advanced mode for technical evidence and controls."),14,"Secondary"));
        hideIran=Toggle(T("Hide destinations with Iranian IP addresses"),s.HideIran);
        experience.Children.Add(hideIran);
        experience.Children.Add(Text(T("Cloudflare stays visible. The country of an IP does not prove it is safe. Clear this option to see the full history."),14,"Secondary"));
        var setup=Card(Body,Pick("Continuous protection","پایش مداوم","الرصد المستمر"));
        bool portable = Distribution.Portable;
        if (portable)
            setup.Children.Add(Text(Pick("Portable edition. With no existing service, monitoring ends when you exit the tray. Your preferences and encrypted keys stay on this PC.",
                "نسخهٔ پرتابل است. اگر سرویس از قبل نصب نباشد، با خروج از کنار ساعت پایش متوقف می‌شود. تنظیمات و کلیدهای رمزگذاری‌شده روی همین رایانه می‌مانند.",
                "نسخة محمولة. عند عدم وجود خدمة تتوقف المراقبة بالخروج من شريط المهام. تبقى الإعدادات والمفاتيح المشفرة على الجهاز."), 14, "Accent"));
        automatic=Toggle(Pick("Start the Windows collector at boot","اجرای سرویس جمع‌آوری با روشن شدن ویندوز","بدء خدمة الجمع مع تشغيل ويندوز"),managed || !portable);
        automatic.IsEnabled=!managed && !portable;
        setup.Children.Add(automatic);
        if (!portable || managed) setup.Children.Add(Text(Pick("Collect app, destination, DNS and transfer details for this PC, including before sign-in. Closing the tray leaves collection running. Administrators can stop the service in Settings. Existing history is copied to protected machine storage.",
            "مشخصات برنامه، مقصد، DNS و حجم ترافیک این سیستم از پیش از ورود کاربر ثبت می‌شود. با خروج از کنار ساعت پایش ادامه دارد. مدیر می‌تواند سرویس را در تنظیمات متوقف کند. سابقهٔ قبلی به محل محافظت‌شدهٔ سیستم کپی می‌شود.",
            "تُسجّل تفاصيل التطبيقات والوجهات وDNS وحجم النقل قبل تسجيل الدخول. يستمر الرصد عند إغلاق أيقونة النظام. يستطيع المسؤول إيقاف الخدمة من الإعدادات. يُنسخ السجل السابق إلى مساحة محمية على الجهاز."),13,"Secondary"));
        packet=Toggle(Pick("Npcap · TLS, DNS, ICMP and protocol metadata","تحلیل فرادادهٔ TLS، DNS، ICMP و پروتکل‌ها با Npcap","تحليل بيانات TLS وDNS وICMP والبروتوكولات عبر Npcap"),!portable || File.Exists(NpcapSource.Driver));
        packet.IsEnabled = !portable || File.Exists(NpcapSource.Driver);
        setup.Children.Add(packet);
        if (portable && !packet.IsEnabled)
            setup.Children.Add(Text(Pick("Npcap is not installed. Use Setup for packet metadata, or continue with Windows ETW.",
                "Npcap نصب نیست. برای جزئیات بسته‌ها نسخهٔ نصبی را اجرا کنید. در همین نسخه می‌توانید از پایش ویندوز استفاده کنید.",
                "لم يتم تثبيت Npcap. استخدم المثبّت لتفاصيل الحزم أو تابع الرصد عبر Windows ETW."), 13, "Secondary"));
        else setup.Children.Add(Text(Pick("Reads packet headers and initial data on active adapters. If missing, the official Npcap installer opens. Review the licence and choose administrator-only access.",
            "سرآیند و بخش ابتدایی بسته‌ها روی رابط‌های فعال خوانده می‌شود. در صورت نیاز نصب‌کنندهٔ رسمی Npcap باز می‌شود. مجوز را بخوانید و دسترسی را به مدیر محدود کنید.",
            "تُقرأ رؤوس الحزم وبدايات البيانات على المحوّلات النشطة. يفتح المثبّت الرسمي عند الحاجة. راجع الترخيص واقصر الوصول على المسؤول."),13,"Secondary"));
        samples=Toggle(Pick("Keep short packet samples for High and Critical alerts (may contain private data)",
            "ذخیرهٔ نمونهٔ کوتاه بسته برای هشدارهای زیاد و بحرانی (احتمال وجود اطلاعات خصوصی)",
            "حفظ عيّنات قصيرة للتنبيهات العالية والحرجة (قد تحتوي معلومات خاصة)"),s.Packets.Evidence);
        samples.IsEnabled = packet.IsChecked == true;
        setup.Children.Add(samples);
        packet.Unchecked+=(_,_)=>{samples.IsChecked=false;samples.IsEnabled=false;};
        packet.Checked+=(_,_)=>samples.IsEnabled=true;
        var services=Card(Body,Pick("Reputation and geography","اعتبارسنجی و نقشه","السمعة والموقع"));
        lists=Toggle(Pick("Download Tranco, Feodo Tracker and Tor lists","دریافت فهرست‌های Tranco، Feodo Tracker و Tor","تنزيل قوائم Tranco وFeodo Tracker وTor"),true);
        online=Toggle(Pick("Online checks, domain age and automatic map enrichment","بررسی آنلاین، سن دامنه و تکمیل خودکار نقشه","الفحص عبر الإنترنت وعمر النطاق وتحديث الخريطة تلقائيًا"),true);
        services.Children.Add(lists);services.Children.Add(online);
        services.Children.Add(Text(Pick("Online checks share public IPs, domains or requested file hashes with the selected providers. A VirusTotal key enables scheduled reputation checks. Turn off online checks for local analysis only. Blocking always requires confirmation.",
            "بررسی آنلاین، IP عمومی، دامنه یا هش فایل درخواستی را برای ارائه‌دهندگان مربوط می‌فرستد. با کلید VirusTotal بررسی زمان‌بندی‌شده فعال می‌شود. برای تحلیل محلی گزینهٔ آنلاین را خاموش کنید. مسدودسازی همیشه تأیید جداگانه می‌خواهد.",
            "تُرسل العناوين العامة والنطاقات أو بصمات الملفات المطلوبة للمزوّدين عند الفحص عبر الإنترنت. يفعّل مفتاح VirusTotal الفحص المجدول. عطّل الفحص عبر الإنترنت للتحليل المحلي. يتطلب الحظر دائمًا تأكيدًا منفصلًا."),13,"Amber"));
        var keys=Card(Body,Pick("Optional keys · select a provider to get a key","کلیدهای اختیاری · برای دریافت کلید روی نام سرویس بزنید","مفاتيح اختيارية · اختر المزوّد للحصول على مفتاح"));
        keys.Children.Add(Text(Pick("You can start without keys. Windows protects saved keys for your account. Add or remove them later in Settings or Threat feeds.",
            "بدون کلید هم می‌توانید شروع کنید. ویندوز کلیدها را برای حساب شما محافظت می‌کند. بعداً در تنظیمات یا منابع تهدید قابل تغییرند.",
            "يمكنك البدء دون مفاتيح. يحمي ويندوز المفاتيح لحسابك. يمكنك تعديلها في الإعدادات أو مصادر التهديد."),13,"Muted"));
        PasswordBox Key(string name,string url,string value,string hint)
        {
            var box=new PasswordBox{Password=value,Width=204,Height=34,Margin=new(8,5,0,5),FlowDirection=FlowDirection.LeftToRight};
            System.Windows.Automation.AutomationProperties.SetName(box,name);
            var link=Action(name+" ↗",()=>Browse(url));link.Width=136;
            var row=new DockPanel();DockPanel.SetDock(link,Dock.Left);row.Children.Add(link);
            DockPanel.SetDock(box,Dock.Right);row.Children.Add(box);row.Children.Add(Text(hint,13,"Secondary"));
            keys.Children.Add(row);return box;
        }
        vt=Key("VirusTotal","https://www.virustotal.com/gui/my-apikey",s.VirusTotalApiKey,
            Pick("Compare security vendors’ reports for IPs, domains and file hashes.","مقایسهٔ نظر چند موتور امنیتی برای IP، دامنه و هش فایل.","قارن تقارير محرّكات الحماية للعناوين والنطاقات وبصمات الملفات."));
        abuse=Key("AbuseIPDB","https://www.abuseipdb.com/account/api",s.AbuseIpDbApiKey,
            Pick("See abuse reports and confidence scores for a public IP.","گزارش سوءاستفاده و امتیاز اعتبار یک IP عمومی را ببینید.","راجع بلاغات إساءة الاستخدام ودرجة الثقة لعنوان عام."));
        ipdb=Key("IP-DB","https://ip-db.com/",s.IpDbApiKey,
            Pick("Get a second opinion on IP reputation.","اعتبار IP را با یک منبع دیگر مقایسه کنید.","قارن سمعة العنوان بمصدر آخر."));
        feed=Key("abuse.ch","https://auth.abuse.ch/",s.FeedKey,
            Pick("Match ThreatFox and URLhaus locally. Review personal-use terms.","تطبیق محلی ThreatFox و URLhaus. شرایط استفادهٔ شخصی را بررسی کنید.","طابق ThreatFox وURLhaus محليًا. راجع شروط الاستخدام الشخصي."));
        Footer.Children.Add(Action(Pick("Apply and continue","اعمال و ادامه","تطبيق ومتابعة"),Apply,true));
        Footer.Children.Add(Action(Pick("Exit setup","خروج از راه‌اندازی","خروج من الإعداد"),Close));
        Closing+=(_,e)=>e.Cancel=working;
    }

    async void Apply()
    {
        if(working)return;
        working=true;Body.IsEnabled=Footer.IsEnabled=false;
        try
        {
            var s=CollectorInstall.FullLocal(store.Current,packet.IsChecked==true);
            s.SimpleMode=simple.IsChecked==true;s.HideIran=hideIran.IsChecked==true;
            s.Packets.Evidence=samples.IsChecked==true && s.Packets.Enabled;
            s.Feeds=System.Text.Json.JsonSerializer.Deserialize<Enrich.FeedOptions>(System.Text.Json.JsonSerializer.Serialize(s.Feeds))!;
            s.VirusTotalApiKey=vt.Password.Trim();s.AbuseIpDbApiKey=abuse.Password.Trim();
            s.IpDbApiKey=ipdb.Password.Trim();s.FeedKey=feed.Password.Trim();
            if(lists.IsChecked==true && s.FeedKey.Length>0 && !Enrich.FeedOptions.ValidKey(s.FeedKey))
            {
                Status.Text=Pick("Check the abuse.ch key or leave it blank.","کلید abuse.ch را بررسی کنید یا خالی بگذارید.","تحقّق من مفتاح abuse.ch أو اتركه فارغًا.");
                return;
            }
            s.RefreshTranco=s.Detectors.Behaviour.UsePopularityList=s.Feeds.Feodo=s.Feeds.Tor=lists.IsChecked==true;
            s.Feeds.ThreatFox=s.Feeds.Urlhaus=s.Feeds.Feodo && s.FeedKey.Length>0;
            s.Feeds.Local=true;
            s.AutoGeoLookup=s.Feeds.DomainAge=s.EnableOnlineLookups=online.IsChecked==true;
            s.DailyCheckEnabled=s.Detectors.HashLookup=s.EnableOnlineLookups && s.VirusTotalApiKey.Length>0;
            if(s.Packets.Enabled && !File.Exists(NpcapSource.Driver))
            {
                Status.Text=Pick("Waiting for Npcap installation…","منتظر نصب Npcap…","بانتظار تثبيت Npcap…");
                await NpcapInstaller.Install();
            }
            Status.Text=Pick("Preparing local storage and collector…","آماده‌سازی پایگاه داده و جمع‌آور…","تجهيز التخزين وخدمة الجمع…");
            if(!Distribution.Portable && automatic.IsChecked==true && !installed)
            {
                if(CollectorInstall.SessionActive())
                {
                    if(System.Windows.MessageBox.Show(this,Pick(
                        "Close the previous NETRA to transfer monitoring to the service? Save any open edits first. Recording will briefly pause.",
                        "برای انتقال پایش به سرویس، نسخهٔ قبلی NETRA بسته شود؟ ابتدا تغییرات باز را ذخیره کنید. ثبت برای مدت کوتاهی متوقف می‌شود.",
                        "هل تغلق نسخة NETRA السابقة لنقل الرصد إلى الخدمة؟ احفظ التعديلات أولًا. سيتوقف التسجيل لفترة قصيرة."),
                        Title,MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                    await Task.Run(()=>DesktopUpgrade.RequestExit());
                }
                await Task.Run(()=>CollectorInstall.Install(s));
            }
            s.SetupComplete=true;s.TourSeen=false;s.PurposeSeen=true;
            store.Save(s);
            working=false;DialogResult=true;
        }
        catch(Exception ex){Status.Text=ex.GetBaseException().Message;}
        finally{working=false;Body.IsEnabled=Footer.IsEnabled=true;}
    }
}
