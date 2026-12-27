using System.Security.Cryptography;
using System.Text;

namespace NetWatch;

/// <summary>Use the same user scope and empty entropy as the original Windows DPAPI format.</summary>
internal static class SettingsCrypto
{
    internal static string Protect(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        byte[] plain = Encoding.UTF8.GetBytes(value);
        try
        {
            return Convert.ToBase64String(ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser));
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal static string Unprotect(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        try
        {
            byte[] plain = ProtectedData.Unprotect(Convert.FromBase64String(value), null, DataProtectionScope.CurrentUser);
            try { return Encoding.UTF8.GetString(plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            // Callers distinguish an absent value from an unreadable nonempty ciphertext.
            return "";
        }
    }
}
