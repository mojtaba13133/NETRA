using System.IO;
using System.Text;
using System.Text.Json;

namespace NetWatch;

/// <summary>One encrypted file per user profile. The executable's directory and version never enter the path.</summary>
internal sealed class CredentialVault(string settingsPath)
{
    internal string FilePath { get; } = Path.ChangeExtension(settingsPath, "credentials.dat");
    private const string Format = "NETRA.DPAPI.1\n";
    private const string PreviousFormat = "Radbin.DPAPI.1\n";
    private static readonly Keys Empty = new("", "", "", "", "");
    private Keys? loaded;
    private bool blocked;

    private sealed record Keys(string VirusTotal, string AbuseIPDB, string IpDb, string AbuseCh, string Splunk)
    {
        internal static Keys From(Settings s) =>
            new(s.VirusTotalApiKey, s.AbuseIpDbApiKey, s.IpDbApiKey, s.FeedKey, s.HecToken);

        internal void Apply(Settings s)
        {
            s.VirusTotalApiKey = VirusTotal;
            s.AbuseIpDbApiKey = AbuseIPDB;
            s.IpDbApiKey = IpDb;
            s.FeedKey = AbuseCh;
            s.HecToken = Splunk;
        }
    }

    private Keys? Read()
    {
        string encoded;
        try { encoded = File.ReadAllText(FilePath, Encoding.UTF8); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        var header = encoded.StartsWith(Format, StringComparison.Ordinal) ? Format : PreviousFormat;
        if (!encoded.StartsWith(header, StringComparison.Ordinal)) throw new InvalidDataException();
        string json = SettingsCrypto.Unprotect(encoded[header.Length..]);
        if (json.Length == 0) throw new InvalidDataException();
        var result = JsonSerializer.Deserialize<Keys>(json);
        if (result is not { VirusTotal: not null, AbuseIPDB: not null, IpDb: not null, AbuseCh: not null, Splunk: not null })
            throw new InvalidDataException();
        return result;
    }

    internal bool Restore(Settings s)
    {
        try
        {
            loaded = Read();
            if (loaded is null)
            {
                static bool Unreadable(string? cipher, string? plain) =>
                    !string.IsNullOrEmpty(cipher) && string.IsNullOrEmpty(plain);
                if (Unreadable(s.VirusTotalApiKeyProtected, s.VirusTotalApiKey) ||
                    Unreadable(s.AbuseIpDbApiKeyProtected, s.AbuseIpDbApiKey) ||
                    Unreadable(s.IpDbApiKeyProtected, s.IpDbApiKey) ||
                    Unreadable(s.FeedKeyProtected, s.FeedKey) || Unreadable(s.HecTokenProtected, s.HecToken))
                    throw new InvalidDataException();
                return Keys.From(s) != Empty;
            }
            loaded.Apply(s);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            blocked = true;
        }
        return false;
    }

    internal bool Blocked => blocked;

    internal void Save(Settings s)
    {
        if (blocked) throw new InvalidDataException(Error);
        var next = Keys.From(s);
        if (next == loaded || (loaded == null && next == Empty)) return;

        // A stale editor must not overwrite credentials changed by another dashboard.
        using var guard = new FileStream(FilePath + ".lock", FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        if (Read() != loaded)
            throw new IOException(Loc.Pick("Credentials changed. Reopen NETRA before editing them.",
                "کلیدها تغییر کرده‌اند. برای ویرایش دوباره NETRA را باز کنید.",
                "تغيّرت المفاتيح. أعد فتح التطبيق قبل تعديلها."));

        var temp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            string cipher = SettingsCrypto.Protect(JsonSerializer.Serialize(next));
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(Encoding.UTF8.GetBytes(Format + cipher));
                stream.Flush(true);
            }
            File.Move(temp, FilePath, true);
            loaded = next;
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal static string Error => Loc.Pick(
        "Windows could not read the saved credentials. The file has been preserved. Use the original Windows account or restore its encrypted backup before saving.",
        "ویندوز نتوانست کلیدهای ذخیره‌شده را بخواند. فایل را دست‌نخورده نگه داشتیم. با همان حساب ویندوز وارد شوید یا نسخهٔ پشتیبان رمزگذاری‌شده را برگردانید.",
        "تعذّرت قراءة المفاتيح المحفوظة. احتُفظ بالملف. استخدم حساب ويندوز الأصلي أو استعد النسخة الاحتياطية المشفّرة قبل الحفظ.");
}
