using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace NetWatch;

/// <summary>Loads the embedded app icon for windows (WPF) and the tray (WinForms).</summary>
internal static class AppIcon
{
    private static readonly System.Uri Uri = new("pack://application:,,,/NETRA;component/Resources/app.ico");
    private static ImageSource? _image;

    /// <summary>Icon for WPF <c>Window.Icon</c>.</summary>
    public static ImageSource Image => _image ??= BitmapFrame.Create(Uri);

    /// <summary>Icon for the WinForms tray <c>NotifyIcon</c>.</summary>
    public static System.Drawing.Icon LoadTrayIcon() => LoadIcon(Uri);

    /// <summary>Red "threat" variant for the tray while an alert is active.</summary>
    public static System.Drawing.Icon LoadAlertTrayIcon() => Badge(System.Drawing.Color.FromArgb(245, 60, 85));

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);
    internal static System.Drawing.Icon Badge(System.Drawing.Color color)
    {
        using var icon = LoadTrayIcon();
        using var bitmap = icon.ToBitmap();
        using var g = System.Drawing.Graphics.FromImage(bitmap);
        using var brush = new System.Drawing.SolidBrush(color);
        int r = Math.Max(5, bitmap.Width * 2 / 5);
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        g.FillEllipse(brush,bitmap.Width-r,bitmap.Height-r,r-1,r-1);
        IntPtr h=bitmap.GetHicon();
        try { return (System.Drawing.Icon)System.Drawing.Icon.FromHandle(h).Clone(); }
        finally { DestroyIcon(h); }
    }

    private static System.Drawing.Icon LoadIcon(System.Uri uri)
    {
        try
        {
            var info = System.Windows.Application.GetResourceStream(uri);
            if (info?.Stream != null) return new System.Drawing.Icon(info.Stream);
        }
        catch { /* fall back below */ }
        return System.Drawing.SystemIcons.Application;
    }
}
