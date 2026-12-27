using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Diagnostics.Tracing.Session;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Response;

namespace NetWatch.Monitoring;

// The session is checked independently of the ETW processing loop. No attempt
// to restart an intentionally stopped or never-started collector.
internal sealed class CollectorHealth : IDisposable, ISourcedDetector
{
    readonly Database db;
    readonly EtwCollector collector;
    readonly SettingsStore settings;
    readonly TimedBlocks blocks;
    readonly System.Threading.Timer timer;
    readonly object gate = new();
    bool disposed, started, expected;
    long nextBeat, nextSweep, previousCount, previousLost, previousNic, lastTransfer, previousTick;
    internal double Rate { get; private set; }
    internal long Lost { get; private set; }
    internal long? BufferLoss { get; private set; }
    internal string? Warning { get; private set; }
    public string[] AttackIds => ["T1562.001"];
    public string[] References => ["https://attack.mitre.org/techniques/T1562/001/",
        "https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties"];

    internal CollectorHealth(Database database, EtwCollector source, SettingsStore store, bool wasStarted)
    {
        db = database; collector = source; settings = store; expected = wasStarted;
        blocks = new(db, new WindowsRules());
        previousTick = lastTransfer = Environment.TickCount64;
        previousNic = NicBytes();
        timer = new System.Threading.Timer(_ => Tick(), null, 0, 1000);
    }
    void Tick()
    {
        if (!System.Threading.Monitor.TryEnter(gate)) return;
        try
        {
            if (disposed) return;
            var o = settings.Current.Detectors;
            long time = Environment.TickCount64;
            // Keep cleanup alive for previously confirmed rules even if new blocks are disabled.
            if (time >= nextSweep)
            {
                nextSweep = time + Math.Max(1, o.JanitorSeconds) * 1000L;
                blocks.Sweep(Database.Now, TimedBlocks.Boot);
            }
            if (!o.HealthMonitoring) return;
            if (!started) { started = true; Integrity(); }
            if (time < nextBeat || !expected) return;
            nextBeat = time + Math.Max(1, o.HeartbeatSeconds) * 1000L;
            bool exists = TraceEventSession.GetActiveSessionNames().Contains(EtwCollector.SessionName, StringComparer.OrdinalIgnoreCase);
            if (RequiresRestart(exists, collector.IsRunning))
            {
                Report("session_stopped", "Collector was stopped/tampered", 0);
                collector.Stop();
                collector.Start();
                previousLost = 0;
                previousTick = lastTransfer = time;
                return;
            }
            long count = Interlocked.Read(ref collector.Transfers), nic = NicBytes();
            long delta = count - previousCount;
            Rate = delta * 1000d / Math.Max(1, time - previousTick);
            if (delta > 0 || nic <= previousNic) lastTransfer = time;
            var stats = TraceStats.Query();
            BufferLoss = stats?.RealTimeBuffersLost;
            Lost = stats?.EventsLost ?? collector.Lost;
            long dropped = Math.Max(0, Lost - previousLost);
            double percent = dropped * 100d / Math.Max(1, dropped + delta);
            if (LossWarning(o, percent))
            {
                Report("lost", "ETW loss exceeded threshold", percent);
                if (stats is { } p && p.Grow()) db.Health("info", "Raised ETW maximum buffer count");
            }
            if (SilenceWarning(o, time - lastTransfer, nic - previousNic))
                Report("silence", "Network adapter active without ETW transfers", time - lastTransfer);
            previousCount = count; previousTick = time; previousLost = Lost; previousNic = nic;
        }
        catch (Exception ex)
        {
            Warning = "Health check · " + ex.GetType().Name;
            try { db.Health("warning", Warning); } catch (Exception) { }
        }
        finally { System.Threading.Monitor.Exit(gate); }
    }
    internal static bool RequiresRestart(bool session, bool liveThread) => !session || !liveThread;
    internal static bool LossWarning(DetectorSettings o, double percent) => percent > o.LossPercent;
    internal static bool SilenceWarning(DetectorSettings o, long quietMs, long bytes) => quietMs >= o.SilenceSeconds * 1000L && bytes > 0;
    internal static Signal Finding(DetectorSettings o, string key, string title, double value) =>
        new("health_" + key, o.Weight(key), title, [title], new() { ["reading"] = value, ["session"] = EtwCollector.SessionName },
            Database.Now, new("NETRA.exe"));
    void Report(string key, string title, double value)
    {
        Warning = title;
        var s = Finding(settings.Current.Detectors, key, title, value).WithSources(AttackIds, References);
        if (collector.Engine.Submit(s) != null) db.Health("warning", title);
    }
    static long NicBytes()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
                n.NetworkInterfaceType != NetworkInterfaceType.Loopback).Sum(n =>
                {
                    var s = n.GetIPStatistics(); return s.BytesReceived + s.BytesSent;
                });
        }
        catch (Exception) { return 0; }
    }
    void Integrity()
    {
        string exe = Environment.ProcessPath!;
        var warnings = new List<string>();
        using (var stream = File.OpenRead(exe)) db.Health("SHA-256", Convert.ToHexString(SHA256.HashData(stream)));
        if (!new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Any(dir => dir.Length > 0 && exe.StartsWith(dir + @"\", StringComparison.OrdinalIgnoreCase)))
            warnings.Add("Portable location outside Program Files");
        try
        {
            var acl = new DirectoryInfo(Path.GetDirectoryName(exe)!).GetAccessControl();
            var write = FileSystemRights.WriteData | FileSystemRights.CreateDirectories | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
                .Any(r => r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & write) != 0 &&
                    r.IdentityReference.Value is not ("S-1-5-18" or "S-1-5-32-544" or
                    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")))
                warnings.Add("Review folder write permissions");
        }
        catch (Exception) { warnings.Add("Could not verify folder ACL"); }
        try
        {
            if (Autostart.IsEnabled())
            {
                dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)!)!;
                service.Connect();
                dynamic actions = service.GetFolder(@"\").GetTask("NetWatch").Definition.Actions;
                if (actions.Count != 1 || !exe.Equals(((string)actions.Item(1).Path).Trim('"'), StringComparison.OrdinalIgnoreCase))
                    warnings.Add("Scheduled task action differs from running application");
            }
        }
        catch (Exception) { warnings.Add("Could not verify scheduled task"); }
        if (warnings.Count == 0) return;
        Warning = string.Join(" · ", warnings);
        db.Health("warning", Warning);
    }
    public void Dispose()
    {
        lock (gate) { disposed = true; timer.Dispose(); }
    }

    // EVENT_TRACE_PROPERTIES followed by space for both 1024-character names.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TraceStats
    {
        uint size, provider;
        ulong context, timestamp;
        Guid guid;
        uint client, flags, buffer, min, max, fileSize, mode, flush, enable, age, count, free;
        internal uint EventsLost;
        uint written, logLost;
        internal uint RealTimeBuffersLost;
        nint thread;
        uint fileOffset, nameOffset;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 2050)] string names;
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        static extern uint ControlTraceW(ulong handle, string session, ref TraceStats properties, uint command);
        internal static TraceStats? Query()
        {
            var p = new TraceStats
            {
                size = (uint)Marshal.SizeOf<TraceStats>(),
                names = "",
                nameOffset = (uint)Marshal.OffsetOf<TraceStats>(nameof(names))
            };
            p.fileOffset = p.nameOffset + 2050;
            return ControlTraceW(0, EtwCollector.SessionName, ref p, 0) == 0 ? p : null;
        }
        internal bool Grow()
        {
            if (max == 0 || buffer == 0 || max * buffer >= 65536) return false;
            max = Math.Min(max * 2, 65536 / buffer);
            fileOffset = 0;
            flags = 0x20000; // WNODE_FLAG_TRACED_GUID
            return ControlTraceW(0, EtwCollector.SessionName, ref this, 2) == 0;
        }
    }
}
