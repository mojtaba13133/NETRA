using System.Windows;
using NetWatch.Monitoring;
using static NetWatch.Loc;
using MessageBox=System.Windows.MessageBox;

namespace NetWatch.Controls;

internal sealed class ServiceWindow:ReviewSurface
{
    internal ServiceWindow(Window owner,SettingsStore store):base(owner,T("Collector service"),
        Pick("Local monitoring · Windows Services · NetWatchCollector","پایش محلی · سرویس ویندوز · NetWatchCollector","الرصد المحلي · خدمات ويندوز · NetWatchCollector"),795,572)
    {
        var card=Card(Body);
        var state=Text("",19,"Accent",true);
        card.Children.Add(state);
        var counts=Text("",14,"Sky");card.Children.Add(counts);
        void ReadStatus()
        {
            var pulse=CollectorInstall.Read();
            state.Text=!CollectorInstall.Registered?Pick("Desktop collection","پایش از داخل برنامه","الرصد من التطبيق"):
                pulse is {Active:true,Fresh:true}?Pick("Running · automatic at boot","فعال · شروع خودکار با ویندوز","نشط · بدء تلقائي عند الإقلاع"):
                Pick("Stopped or starting","متوقف یا در حال راه‌اندازی","متوقف أو قيد البدء");
            counts.Text=pulse is {Fresh:true}?Pick($"{pulse.Transfers:N0} transfers · {pulse.Received:N0} packets · {pulse.Matched:N0} matches",
                $"{pulse.Transfers:N0} انتقال · {pulse.Received:N0} بسته · {pulse.Matched:N0} تطبیق",
                $"{pulse.Transfers:N0} عملية نقل · {pulse.Received:N0} حزمة · {pulse.Matched:N0} مطابقة"):"";
        }
        ReadStatus();
        var timer=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(2)};
        timer.Tick+=(_,_)=>ReadStatus();Loaded+=(_,_)=>timer.Start();Closed+=(_,_)=>timer.Stop();
        card.Children.Add(Text(Pick("The service records network events even after you sign out or close the tray. Stopping it creates a gap in history. Online checks and desktop notices need the app open.",
            "سرویس پس از خروج از حساب یا بستن آیکون هم رخدادها را ثبت می‌کند. توقف سرویس باعث وقفه در تاریخچه می‌شود. برای بررسی آنلاین و اعلان‌های دسکتاپ برنامه را باز نگه دارید.",
            "تسجّل الخدمة الأحداث بعد تسجيل الخروج أو إغلاق الأيقونة. إيقافها يترك فجوة في السجل. تتطلّب الفحوص عبر الإنترنت والإشعارات فتح التطبيق."),14,"Secondary"));
        card.Children.Add(Text(Pick("Stopping capture leaves existing firewall rules in place. Check Firewall rules before stopping. Removing the service preserves history and returns to desktop capture on the next launch.",
            "توقف پایش، قواعد فعلی فایروال را حذف نمی‌کند. پیش از توقف، قواعد فایروال را ببینید. حذف سرویس، سابقه را حفظ می‌کند و پایش از اجرای بعدی داخل برنامه انجام می‌شود.",
            "لا يزيل إيقاف الرصد قواعد الجدار الناري. راجعها قبل الإيقاف. تحافظ إزالة الخدمة على السجل ويعود الرصد من التطبيق عند التشغيل التالي."),13,"Amber"));
        async void Run(Action operation,string? question=null)
        {
            if(question!=null && MessageBox.Show(this,question,Title,MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            Footer.IsEnabled=false;
            try{await Task.Run(operation);ReadStatus();}
            catch(Exception e){Status.Text=e.GetBaseException().Message;}
            finally{Footer.IsEnabled=true;}
        }
        if(CollectorInstall.Registered)
        {
            Footer.Children.Add(Action(Pick("Start","شروع","بدء"),()=>Run(CollectorInstall.Start),true));
            Footer.Children.Add(Action(Pick("Stop","توقف","إيقاف"),()=>Run(CollectorInstall.Stop,
                Pick("Stop recording until started again or Windows reboots?","ضبط تا شروع مجدد یا راه‌اندازی ویندوز متوقف شود؟","هل توقف الرصد حتى بدء الخدمة أو إعادة تشغيل ويندوز؟"))));
            if (!Distribution.Portable) Footer.Children.Add(Action(Pick("Update service","به‌روزرسانی سرویس","تحديث الخدمة"),()=>Run(()=>CollectorInstall.Upgrade(),
                Pick("Replace the collector with this version of NETRA? Recording briefly pauses during the restart.",
                    "این نسخه جایگزین سرویس فعلی شود؟ ثبت هنگام راه‌اندازی دوباره کمی مکث می‌کند.",
                    "هل تستبدل الخدمة بهذا الإصدار؟ يتوقف التسجيل لفترة قصيرة أثناء إعادة التشغيل."))));
            Footer.Children.Add(Action(Pick("Remove service","حذف سرویس","إزالة الخدمة"),()=>Run(CollectorInstall.Remove,
                Pick("Remove automatic monitoring? Exit the tray and reopen NETRA afterwards.","پایش خودکار حذف شود؟ بعد از آن از کنار ساعت خارج شوید و برنامه را دوباره باز کنید.","هل تزيل الرصد التلقائي؟ اخرج من شريط النظام ثم أعد فتح التطبيق."))));
        }
        else
        {
            card.Children.Add(Text(Pick("Choose setup on next launch, exit the tray and reopen NETRA to install the service.",
                "راه‌اندازی در اجرای بعدی را انتخاب کنید. از کنار ساعت خارج و برنامه را دوباره باز کنید تا سرویس نصب شود.",
                "اختر الإعداد في التشغيل التالي ثم اخرج من شريط النظام وأعد فتح التطبيق لتثبيت الخدمة.")));
        }
        Footer.Children.Add(Action(Pick("Setup on next launch","راه‌اندازی در اجرای بعدی","الإعداد عند التشغيل التالي"),()=>{
            var copy=store.Current.Copy();copy.SetupComplete=false;store.Save(copy);Close();
        }));
        Footer.Children.Add(Action(T("Close"),Close));
    }
}
