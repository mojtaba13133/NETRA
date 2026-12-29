using System.Windows;
using System.Windows.Controls;
using NetWatch.Alerts;
using NetWatch.Data;
using CheckBox = System.Windows.Controls.CheckBox;
using MessageBox = System.Windows.MessageBox;
using static NetWatch.Loc;

namespace NetWatch.Controls;

public partial class ReviewWindow
{
    void ShowVendorServices()
    {
        Note(Pick(
            "Turn on to reduce routine alerts. Turn off to restore normal checks. Suspicious activity and confirmed threats stay visible. Your network connection is unchanged.",
            "روشن یعنی هشدارهای تکراری کمتر شود. با خاموش کردن، بررسی عادی برمی‌گردد. رفتار مشکوک و تهدیدهای تأییدشده همچنان دیده می‌شوند. اتصال شبکه قطع نمی‌شود.",
            "شغّل المفتاح لتقليل التنبيهات المعتادة وأوقفه للعودة إلى الفحص العادي. يظل النشاط المريب والتهديد المؤكد ظاهرين. لا يتغير اتصال الشبكة."));
        var preferences = session.Vendors;
        if (!store.Current.Detectors.TrustCatalog || !store.Current.Detectors.ApplyDecisions)
            Note(Pick("The catalog or saved decisions are disabled in detector settings.",
                "فهرست سرویس‌ها یا اعمال تصمیم‌های ذخیره‌شده در تنظیمات تشخیص خاموش است.",
                "قائمة الخدمات أو تطبيق القرارات المحفوظة معطل في إعدادات الكشف."));
        if (preferences.Length == 0)
            Note(Pick("No matching services with a verified DNS answer in this window.",
                "در این بازه برای سرویس‌های فهرست، پاسخ DNS قابل تأیید پیدا نشد.",
                "لم تظهر خدمات مطابقة بإجابة DNS مؤكدة في هذه الفترة."));
        else
            Note(Pick("Use Save services for permanent changes. To set an expiry, continue to Finish.",
                "با «ذخیرهٔ سرویس‌ها» انتخاب‌ها تا تغییر بعدی می‌مانند. برای تعیین تاریخ پایان، به مرحلهٔ آخر بروید و آنجا ذخیره کنید.",
                "احفظ هنا للاحتفاظ بالخيارات حتى تغيّرها. لتحديد مدة انتقل إلى الخطوة الأخيرة واحفظ هناك."));
        foreach (var section in preferences.GroupBy(v => v.AllPrograms))
        {
            Body.Children.Add(Text(section.Key
                ? Pick("Official sites  ·  All applications", "نشانی‌های رسمی  ·  همهٔ برنامه‌ها", "المواقع الرسمية  ·  كل التطبيقات")
                : Pick("Shared services  ·  Per application", "سرویس‌های اشتراکی  ·  جدا برای هر برنامه", "الخدمات المشتركة  ·  لكل تطبيق"),
                "Ink",17));
            if (!section.Key)
                Note(Pick("Customers can provide files or run sites here. Check the exact host and application first.",
                    "در این سرویس‌ها کاربران می‌توانند فایل یا سایت خود را منتشر کنند. پیش از تغییر کلید، نشانی دقیق و برنامه را بررسی کنید.",
                    "يمكن للمستخدمين نشر ملفات أو مواقع هنا. تحقق من المضيف والتطبيق قبل تغيير المفتاح."));
            foreach (var group in section.GroupBy(v => v.AllPrograms ? Company(v) : v.Host))
                ServiceCard(group.Key, group.ToArray());
        }
        UpdateServiceSave();
    }

    static string Company(VendorPreference item) => item.Pairs[0].Entry!.Id switch
    {
        "github-api" or "github-web" => "GitHub",
        "win-ctl-updater" or "ms-entra" or "ms-edge" or "ms-defender" or "ms-web" => "Microsoft",
        _ => item.Pairs[0].Entry!.Vendor
    };

    void ServiceCard(string label, VendorPreference[] items)
    {
        var card = Card();
        bool official = items[0].AllPrograms;
        var header = new DockPanel();
        var rows = new List<CheckBox>();
        var status = Text("", "Sky");
        DockPanel.SetDock(status, Dock.Right);
        header.Children.Add(status);
        header.Children.Add(Text(label, "Ink", 16));
        card.Children.Add(header);

        void Refresh()
        {
            int active = items.Count(v => v.Enabled);
            status.Text = Pick($"{active} of {items.Length} on", $"{active} از {items.Length} روشن", $"{active} من {items.Length} مفعّل");
            UpdateServiceSave();
        }
        void SetGroup(bool on)
        {
            foreach (var row in rows) row.IsChecked = on;
        }
        if (items.Length > 1)
        {
            var actions = new WrapPanel();
            if (official) actions.Children.Add(ActionButton(Pick("Turn all on", "همه روشن", "تشغيل الكل"), () => SetGroup(true)));
            actions.Children.Add(ActionButton(Pick("Turn all off", "همه خاموش", "إيقاف الكل"), () => SetGroup(false)));
            card.Children.Add(actions);
        }
        foreach (var item in items)
        {
            var process = item.Pairs[0].Flow.Process;
            var caption = official ? item.Host : process.Name;
            if (!official && items.Count(v => v.Pairs[0].Flow.Process.Name == process.Name) > 1)
            {
                string key = item.Image.Split('#').Last();
                caption += "   ·   " + (key.Length > 0 ? key[..Math.Min(key.Length, 10)] : process.Path);
            }
            var title = Text(caption, "Ink");
            title.MaxWidth = 385;
            title.Margin = new Thickness(0);
            var toggle = new CheckBox
            {
                Content = title,
                ToolTip = official ? item.Host : item.Host + "\n" + process.Path + "\n" + item.Image,
                Tag = item, Style = (Style)FindResource("Toggle"), IsChecked = item.Enabled,
                Margin = new Thickness(0,7,0,7)
            };
            System.Windows.Automation.AutomationProperties.SetName(toggle, caption);
            toggle.Checked += (_,_) => { item.Enabled = true; Refresh(); };
            toggle.Unchecked += (_,_) => { item.Enabled = false; Refresh(); };
            card.Children.Add(toggle);
            rows.Add(toggle);
            if (official)
            {
                var apps = item.Pairs.Select(p => p.Flow.Process.Name).Distinct(StringComparer.OrdinalIgnoreCase);
                var details = Text(string.Join("   ·   ", apps));
                details.Margin = new Thickness(38,0,0,8);
                card.Children.Add(details);
            }
        }
        Refresh();
    }

    void UpdateServiceSave()
    {
        int count = session.Vendors.Count(v => v.Changed);
        SaveServices.Content = Pick("Save services","ذخیرهٔ سرویس‌ها","حفظ الخدمات") + (count > 0 ? $" ({count})" : "");
        SaveServices.IsEnabled = count > 0 && store.Current.Detectors.ApplyDecisions;
    }

    void SaveServices_Click(object sender, RoutedEventArgs args)
    {
        try
        {
            engine.Trust.SaveAll(session.VendorChanges(null), "wizard", Database.Now);
            foreach (var item in session.Vendors) item.MarkSaved();
            UpdateServiceSave();
            SaveServices.Content = Pick("Saved", "ذخیره شد", "تم الحفظ");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message); }
    }
}
