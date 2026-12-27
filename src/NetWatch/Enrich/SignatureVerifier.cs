using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace NetWatch.Enrich;

internal record FileTrust(string Status, string Source, string? Signer = null, string? Thumbprint = null);

// WINTRUST_ACTION_GENERIC_VERIFY_V2, no UI, no network retrieval. A catalog
// lookup identifies a candidate, only WinVerifyTrust can validate membership.
internal static class SignatureVerifier
{
    const string Lib = "wintrust.dll";
    [DllImport(Lib, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool CryptCATAdminAcquireContext2(out nint context, nint subsystem, string algorithm, nint policy, uint flags);
    [DllImport(Lib)] static extern bool CryptCATAdminReleaseContext(nint context, uint flags);
    [DllImport(Lib)] static extern bool CryptCATAdminCalcHashFromFileHandle2(nint ctx, SafeFileHandle file, ref uint size, [Out] byte[]? hash, uint flags);
    [DllImport(Lib)] static extern nint CryptCATAdminEnumCatalogFromHash(nint ctx, byte[] hash, uint size, uint flags, nint previous);
    [DllImport(Lib)] static extern bool CryptCATCatalogInfoFromContext(nint cat, ref CatalogInfo info, uint flags);
    [DllImport(Lib)] static extern bool CryptCATAdminReleaseCatalogContext(nint ctx, nint cat, uint flags);
    [DllImport(Lib, ExactSpelling = true)] static extern int WinVerifyTrust(nint window, ref Guid action, ref TrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CatalogInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CatalogMember
    {
        public uint Size, Version;
        [MarshalAs(UnmanagedType.LPWStr)] public string Catalog;
        [MarshalAs(UnmanagedType.LPWStr)] public string Tag;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public nint File, Hash;
        public uint HashSize;
        public nint CatalogContext, Admin;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Subject
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public nint File, KnownSubject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        public uint Size;
        public nint Policy, Sip;
        public uint UI, Revocation, Choice;
        public nint Subject;
        public uint State;
        public nint StateData, Url;
        public uint Flags, UiContext;
        public nint SignatureSettings;
    }

    private static FileTrust Verify<T>(T subject, string certificateFile, bool catalog, bool revocation) where T : struct
    {
        var guid = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(subject, ptr, false);
        try
        {
            var data = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(),
                UI = 2,
                Choice = catalog ? 2u : 1u,
                Subject = ptr,
                Revocation = revocation ? 1u : 0u,
                Flags = 0x1000u | (revocation ? 0x80u : 0x10u)
            };
            uint result = unchecked((uint)WinVerifyTrust(-1, ref guid, ref data));
            string status = result switch
            {
                0 => "Valid",
                0x800B0100 => "Unsigned",
                0x800B0101 => "Expired",
                0x800B010C or 0x80092010 => "Revoked",
                0x80092013 or 0x800B010E => "Unknown",
                _ => "Invalid"
            };
            string source = catalog ? "catalog" : "embedded";
            if (status == "Unsigned") return new(status, source);
            try
            {
                // X509CertificateLoader does not extract the Authenticode signer from a PE or signed catalog.
#pragma warning disable SYSLIB0057
                using var cert = X509Certificate.CreateFromSignedFile(certificateFile);
#pragma warning restore SYSLIB0057
                return new(status, source, cert.Subject, cert.GetCertHashString());
            }
            catch (CryptographicException) { return new(status, source); }
        }
        finally { Marshal.DestroyStructure<T>(ptr); Marshal.FreeHGlobal(ptr); }
    }

    public static FileTrust Check(string path, bool revocation = false)
    {
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            bool searched = false;
            foreach (string algo in new[] { "SHA256", "SHA1" })
            {
                if (!CryptCATAdminAcquireContext2(out var ctx, 0, algo, 0, 0)) continue;
                nint cat = 0;
                try
                {
                    uint n = 0;
                    if (!CryptCATAdminCalcHashFromFileHandle2(ctx, file, ref n, null, 0) || n == 0 || n > 128) continue;
                    byte[] hash = new byte[n];
                    if (!CryptCATAdminCalcHashFromFileHandle2(ctx, file, ref n, hash, 0)) continue;
                    searched = true;
                    cat = CryptCATAdminEnumCatalogFromHash(ctx, hash, n, 0, 0);
                    if (cat == 0) continue;
                    var info = new CatalogInfo { Size = (uint)Marshal.SizeOf<CatalogInfo>(), Path = "" };
                    if (!CryptCATCatalogInfoFromContext(cat, ref info, 0)) return new("Unknown", "catalog");
                    return Verify(new CatalogMember
                    {
                        Size = (uint)Marshal.SizeOf<CatalogMember>(),
                        Catalog = info.Path,
                        Tag = Convert.ToHexString(hash),
                        Path = path,
                        File = file.DangerousGetHandle(),
                        Admin = ctx
                    }, info.Path, true, revocation);
                }
                finally
                {
                    if (cat != 0) CryptCATAdminReleaseCatalogContext(ctx, cat, 0);
                    CryptCATAdminReleaseContext(ctx, 0);
                }
            }
            var trust = Verify(new Subject { Size = (uint)Marshal.SizeOf<Subject>(), Path = path, File = file.DangerousGetHandle() }, path, false, revocation);
            return !searched && trust.Status == "Unsigned" ? new("Unknown", "unavailable") : trust;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or EntryPointNotFoundException or CryptographicException)
        { return new("Unknown", "unavailable"); }
    }
}
