using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using NetWatch.Capture;

namespace NetWatch.Monitoring;

// The interactive installer stays on the vendor's site. Pin the reviewed,
// Authenticode-verified build. A change requires a fresh release review.
internal static class NpcapInstaller
{
    internal const string Source="https://npcap.com/dist/npcap-1.90.exe";
    internal const string Sha256="682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6";
    internal static async Task Install()
    {
        if(File.Exists(NpcapSource.Driver))return;
        using var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false}){
            MaxResponseContentBufferSize=10*1024*1024,Timeout=TimeSpan.FromMinutes(2)};
        var bytes=await client.GetByteArrayAsync(Source);
        if(!string.Equals(Convert.ToHexString(SHA256.HashData(bytes)),Sha256,StringComparison.Ordinal))
            throw new InvalidDataException("Npcap package verification failed. See https://npcap.com");
        var folder=Directory.CreateTempSubdirectory("NetWatch-Npcap-");
        string path=Path.Combine(folder.FullName,"npcap-1.90.exe");
        try
        {
            await File.WriteAllBytesAsync(path,bytes);
            using var guard=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(Convert.ToHexString(await SHA256.HashDataAsync(guard))!=Sha256)throw new InvalidDataException();
            using var setup=Process.Start(new ProcessStartInfo(path){UseShellExecute=true,Verb="runas"})!;
            await setup.WaitForExitAsync();
            if(setup.ExitCode!=0 || !File.Exists(NpcapSource.Driver))
                throw new InvalidOperationException(Loc.Pick("Npcap setup did not finish. Retry or turn off packet analysis.",
                    "نصب Npcap تمام نشد. دوباره تلاش کنید یا تحلیل بسته را خاموش کنید.","لم يكتمل تثبيت Npcap. أعد المحاولة أو عطّل تحليل الحزم."));
        }
        finally
        {
            try{File.Delete(path);folder.Delete();}catch(IOException){}
        }
    }
}
