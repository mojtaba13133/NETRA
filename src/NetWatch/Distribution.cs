using System.IO;
using System.Security.Cryptography;
using System.Windows;
using NetWatch.Monitoring;
using MessageBox = System.Windows.MessageBox;

namespace NetWatch;

internal static class Distribution
{
    internal static bool Portable => File.Exists(Path.Combine(AppContext.BaseDirectory, "portable.flag"));

    // The existing collector service ID and storage paths survive the product rename.
    internal static void OfferUpgrade()
    {
        if (!CollectorInstall.Registered) return;
        var existing = CollectorInstall.RegisteredExecutable();
        static byte[] Digest(string path)
        {
            using var stream = File.OpenRead(path);
            return SHA256.HashData(stream);
        }
        var previousLibrary = Path.ChangeExtension(existing, ".dll");
        if (File.Exists(previousLibrary) && Digest(previousLibrary).SequenceEqual(Digest(typeof(App).Assembly.Location)))
            return;

        if (MessageBox.Show(Loc.Pick(
            "Update the background collector? Save any open edits. The previous dashboard will close and recording will pause briefly. History and credentials are kept.",
            "سرویس پس‌زمینه به‌روزرسانی شود؟ تغییرات باز را ذخیره کنید. پنجرهٔ قبلی بسته می‌شود و ثبت اطلاعات لحظه‌ای مکث می‌کند. سوابق و کلیدها حفظ می‌شوند.",
            "هل تريد تحديث خدمة الرصد؟ احفظ التغييرات. ستغلق اللوحة السابقة ويتوقف التسجيل للحظات. سيُحفظ السجل والمفاتيح."),
            "NETRA", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes)
            CollectorInstall.Upgrade(reopen: true);
    }

    internal static void UninstallService()
    {
        if (!CollectorInstall.Registered || !CollectorInstall.UsesServiceData) return;
        var program = CollectorInstall.RegisteredExecutable();
        if (Path.GetFileName(program).Equals("NETRA.exe", StringComparison.OrdinalIgnoreCase))
            CollectorInstall.Remove();
    }
}
