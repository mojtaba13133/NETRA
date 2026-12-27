using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using NetWatch.Detect;

namespace NetWatch.Enrich;

// All process and file I/O runs on the event worker. The ETW snapshot survives
// process exit. Never attach a live handle to an older generation of the PID.
internal sealed class ProcessContextEnricher(Func<DetectorSettings> settings)
{
    private readonly Dictionary<int, ProcessContext> _running = [];
    private readonly Dictionary<int, (ProcessContext process, long stop)> _exited = [];
    private readonly Dictionary<(int, long), ProcessContext> _instances = [];
    private readonly Dictionary<(string, long, long), ProcessContext> _files = [];
    private readonly ConcurrentDictionary<string, FileTrust> _trust = new();
    [DllImport("kernel32.dll")] static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(SafeProcessHandle h, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(SafeProcessHandle h, int flags, StringBuilder name, ref int length);
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(SafeProcessHandle h, int info, nint buffer, int size, out int returned);

    public static string? Sanitize(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        return Regex.Replace(value[..Math.Min(value.Length, 8192)], @"(?i)((?:password|passwd|secret|bearer|token|api[_-]?key)\s*[=: ]\s*)(""[^""]*""|\S+)", "$1[redacted]");
    }

    private static string? Command(SafeProcessHandle handle)
    {
        // ProcessCommandLineInformation is optional. Validate the returned UNICODE_STRING.
        NtQueryInformationProcess(handle, 60, 0, 0, out int size);
        if (size is < 16 or > 131072) return null;
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            if (NtQueryInformationProcess(handle, 60, ptr, size, out _) != 0) return null;
            int len = (ushort)Marshal.ReadInt16(ptr);
            var p = Marshal.ReadIntPtr(ptr, 8);
            return p >= ptr && p <= ptr + size - len ? Sanitize(Marshal.PtrToStringUni(p, len / 2)) : null;
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    public void Start(ProcessContext p)
    {
        if (p.Pid <= 0) return;
        if (_running.Count > 12000) _running.Clear();
        _running[p.Pid] = p;
        _instances.Remove((p.Pid, p.CreatedMs));
    }
    public void Stop(int pid, long? at = null)
    {
        if (_exited.Count > 2048) _exited.Clear();
        if (_running.Remove(pid, out var p) && at is long stop && stop >= p.CreatedMs)
            _exited[pid] = (p, stop);
    }

    internal static ProcessContext Link(ProcessContext child, ProcessContext? parent)
        => parent != null && child.ParentPid == parent.Pid && parent.CreatedMs > 0 && parent.CreatedMs < child.CreatedMs
            ? child with { Parent = parent.Path, ParentCreatedMs = parent.CreatedMs, ParentUnverified = false }
            : child with { Parent = null, ParentCreatedMs = 0, ParentUnverified = child.ParentPid > 0 };

    internal ProcessContext Snapshot(ProcessContext raw, long at)
    {
        if (raw.Pid <= 4) return raw;
        try
        {
            using var handle = OpenProcess(0x1000, false, raw.Pid);
            if (handle.IsInvalid || !GetProcessTimes(handle, out long ft, out _, out _, out _)) return raw;
            long created = DateTimeOffset.FromFileTime(ft).ToUnixTimeMilliseconds();
            if (created > at || (raw.CreatedMs > 0 && created > raw.CreatedMs)) return raw;
            int length = 32768;
            var name = new StringBuilder(length);
            var path = QueryFullProcessImageName(handle, 0, name, ref length) ? name.ToString() : raw.Path;
            string? user = raw.User;
            if (user == null && OpenProcessToken(handle, 8, out var tok))
            {
                using (tok)
                using (var identity = new WindowsIdentity(tok.DangerousGetHandle()))
                    user = identity.Name;
            }
            int parent = raw.ParentPid;
            if (parent == 0)
            {
                var info = Marshal.AllocHGlobal(48);
                try { if (NtQueryInformationProcess(handle, 0, info, 48, out int len) == 0 && len >= 48) parent = Marshal.ReadInt32(info, 40); }
                finally { Marshal.FreeHGlobal(info); }
            }
            return raw with
            {
                Path = path,
                CreatedMs = created,
                ParentPid = parent,
                User = user,
                CommandLine = settings().CaptureCommandLine ? raw.CommandLine ?? Command(handle) : null
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return raw; }
    }

    private readonly Dictionary<(int, long), ProcessContext> _parents = [];
    internal ProcessContext[] TakeParents() { var rows = _parents.Values.ToArray(); _parents.Clear(); return rows; }

    public ProcessContext Resolve(ProcessContext raw, long at, int level = 0)
    {
        var o = settings();
        if (!o.ProcessContext) return new(raw.Path, raw.Pid);
        var p = _running.GetValueOrDefault(raw.Pid) ?? raw;
        // A transfer can be dequeued after the stop. Use the original event
        // timestamp and the closed lifetime only. Never reuse that PID blindly.
        if ((p.CreatedMs == 0 || p.CreatedMs > at) && _exited.TryGetValue(raw.Pid, out var old)
            && old.process.CreatedMs <= at && at <= old.stop)
        {
            if (_instances.TryGetValue((old.process.Pid, old.process.CreatedMs), out var prior)) return Updated(prior);
            return Updated(WithFile(Link(old.process, null)));
        }
        if (p.CreatedMs > at) p = raw;
        if (p.CreatedMs > 0 && _instances.TryGetValue((p.Pid, p.CreatedMs), out var cached))
            return Updated(cached);
        p = Snapshot(p, at);
        if (p.ParentPid > 0 && level < 5)
        {
            var parent = Snapshot(_running.GetValueOrDefault(p.ParentPid) ?? new("", p.ParentPid), at);
            if (parent.CreatedMs > 0 && parent.CreatedMs < p.CreatedMs && parent.Path.Length > 0)
            {
                _running[parent.Pid] = parent;
                parent = Resolve(parent, at, level + 1);
                _parents[(parent.Pid, parent.CreatedMs)] = parent;
            }
            p = Link(p, parent);
        }
        if (!o.CaptureCommandLine) p = p with { CommandLine = null };
        if (p.CreatedMs > 0)
        {
            if (_instances.Count > 5000) _instances.Clear();
            _running[p.Pid] = p;
        }
        var result = WithFile(p);
        if (p.CreatedMs > 0) _instances[(p.Pid, p.CreatedMs)] = result;
        return Updated(result);
    }

    private ProcessContext Updated(ProcessContext p)
    {
        if (p.Sha256 != null && _trust.TryGetValue(p.Sha256, out var t))
            p = p with { Signature = t.Status, Signer = t.Signer, Thumbprint = t.Thumbprint, SignatureSource = t.Source };
        return settings().CaptureCommandLine ? p : p with { CommandLine = null };
    }

    private ProcessContext WithFile(ProcessContext p)
    {
        try
        {
            if (!Path.IsPathFullyQualified(p.Path) || p.Path.StartsWith(@"\\") ||
                new DriveInfo(Path.GetPathRoot(p.Path)!).DriveType != DriveType.Fixed) return p;
            var file = new FileInfo(p.Path);
            if (!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint)) return p;
            var key = (file.FullName.ToLowerInvariant(), file.Length, file.LastWriteTimeUtc.Ticks);
            if (!_files.TryGetValue(key, out var f))
            {
                using var stream = File.Open(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
                var sha = Convert.ToHexString(SHA256.HashData(stream));
                var version = FileVersionInfo.GetVersionInfo(file.FullName);
                int? zone = null;
                try
                {
                    var value = File.ReadLines(file.FullName + ":Zone.Identifier").Take(32)
                        .FirstOrDefault(s => s.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase));
                    if (value != null && int.TryParse(value[7..], out int z)) zone = z;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { }
                if (_trust.Count > 4096) _trust.Clear();
                if (!_trust.ContainsKey(sha) && _trust.TryAdd(sha, SignatureVerifier.Check(file.FullName)) && settings().CheckCachedRevocation && _trust[sha].Status == "Valid")
                    _ = Task.Run(() =>
                    {
                        var checkedTrust = SignatureVerifier.Check(file.FullName, true);
                        if (checkedTrust.Status is "Revoked" or "Expired" && File.GetLastWriteTimeUtc(file.FullName).Ticks == key.Ticks)
                            _trust[sha] = checkedTrust;
                    });
                f = new(file.FullName, Sha256: sha, Zone: zone, Size: file.Length, OriginalFilename: version.OriginalFilename,
                    InternalName: version.InternalName, ProductName: version.ProductName,
                    FileCreatedMs: new DateTimeOffset(file.CreationTimeUtc).ToUnixTimeMilliseconds(),
                    FileModifiedMs: new DateTimeOffset(file.LastWriteTimeUtc).ToUnixTimeMilliseconds());
                if (_files.Count > 4096) _files.Clear();
                _files[key] = f;
            }
            return p with
            {
                Sha256 = f.Sha256,
                Zone = f.Zone,
                Size = f.Size,
                OriginalFilename = f.OriginalFilename,
                InternalName = f.InternalName,
                ProductName = f.ProductName,
                FileCreatedMs = f.FileCreatedMs,
                FileModifiedMs = f.FileModifiedMs
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return p; }
    }
}
