using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media.Imaging;

namespace NetWatch.Controls;

// Load the embedded artwork without invoking the application, a shortcut,
// a remote share or a file association handler.
public sealed class ProgramIcon:System.Windows.Controls.Image
{
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,EntryPoint="ExtractIconExW",ExactSpelling=true)]
    static extern uint Extract(string path,int index,IntPtr large,out IntPtr small,uint count);
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);
    static readonly ConcurrentDictionary<string,Lazy<Task<BitmapSource?>>> Cache=new(StringComparer.OrdinalIgnoreCase);
    static readonly SemaphoreSlim Workers=new(2);
    public static readonly DependencyProperty FileProperty=DependencyProperty.Register(nameof(File),typeof(string),typeof(ProgramIcon),
        new PropertyMetadata(null,(d,_)=>((ProgramIcon)d).Update()));
    public string? File {get=>(string?)GetValue(FileProperty);set=>SetValue(FileProperty,value);}
    public ProgramIcon()
    {
        Width=20;Height=20;Margin=new(0,0,7,0);Visibility=Visibility.Collapsed;
        System.Windows.Media.RenderOptions.SetBitmapScalingMode(this,System.Windows.Media.BitmapScalingMode.HighQuality);
    }

    internal static bool LocalPath(string? path)=>path is {Length:>6 and <1024} && char.IsAsciiLetter(path[0]) &&
        path[1]==':' && path[2]=='\\' && !path[2..].Contains(':') && path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase);

    internal static async Task<BitmapSource?> Read(string path)
    {
        if(!LocalPath(path))return null;
        await Workers.WaitAsync().ConfigureAwait(false);
        try
        {
            return await Task.Run<BitmapSource?>(()=>
            {
                if(new DriveInfo(path[..3]).DriveType!=DriveType.Fixed)return null;
                var file=new FileInfo(path);
                if(!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint))return null;
                for(var folder=file.Directory;folder!=null;folder=folder.Parent)
                    if(folder.Attributes.HasFlag(FileAttributes.ReparsePoint))return null;
                Extract(path,0,IntPtr.Zero,out var icon,1);
                if(icon==IntPtr.Zero)return null;
                try
                {
                    var source=Imaging.CreateBitmapSourceFromHIcon(icon,Int32Rect.Empty,BitmapSizeOptions.FromEmptyOptions());
                    source.Freeze();return source;
                }
                finally{DestroyIcon(icon);}
            }).ConfigureAwait(false);
        }
        catch(Exception){return null;}
        finally{Workers.Release();}
    }

    async void Update()
    {
        string? path=File;
        Source=null;Visibility=Visibility.Collapsed;
        if(!LocalPath(path))return;
        if(Cache.Count>384)Cache.Clear();
        var bitmap=await Cache.GetOrAdd(path!,p=>new(()=>Read(p))).Value;
        if(bitmap!=null && File==path){Source=bitmap;Visibility=Visibility.Visible;}
    }
}

public sealed class MissingIcon:System.Windows.Data.IValueConverter
{
    public object Convert(object value,Type type,object parameter,System.Globalization.CultureInfo culture)
        =>value is BitmapSource?Visibility.Collapsed:Visibility.Visible;
    public object ConvertBack(object value,Type type,object parameter,System.Globalization.CultureInfo culture)
        =>System.Windows.Data.Binding.DoNothing;
}
