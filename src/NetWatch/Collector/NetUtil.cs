using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace NetWatch.Collector;

internal static class NetUtil
{
    // Cache of this machine's own IP addresses, refreshed periodically (networks can change).
    private static readonly object _localLock = new();
    private static HashSet<string> _localIps = new(StringComparer.OrdinalIgnoreCase);
    private static volatile HashSet<string> _broadcast = new();
    private static DateTime _localBuilt = DateTime.MinValue;

    private static HashSet<string> LocalIps()
    {
        lock (_localLock)
        {
            if ((DateTime.UtcNow - _localBuilt) < TimeSpan.FromMinutes(2) && _localIps.Count > 0)
                return _localIps;

            var broadcast = new HashSet<string>();
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "127.0.0.1", "::1" };
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        set.Add(Norm(ua.Address));
                        if(ua.Address.AddressFamily!=AddressFamily.InterNetwork || ua.PrefixLength>=31)continue;
                        var bytes=ua.Address.GetAddressBytes();
                        var mask=ua.IPv4Mask.GetAddressBytes();
                        for(int i=0;i<4;i++)bytes[i]|=(byte)~mask[i];
                        broadcast.Add(new IPAddress(bytes).ToString());
                    }
                }
            }
            catch { /* keep whatever we have */ }
            _broadcast=broadcast;
            _localIps = set;
            _localBuilt = DateTime.UtcNow;
            return set;
        }
    }

    internal static void RefreshLocalAddresses()
    {
        lock(_localLock)_localBuilt=DateTime.MinValue;
        LocalIps();
    }

    private static string Norm(IPAddress ip)
    {
        var a = ip;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return a.ToString();
    }

    /// <summary>True if the address belongs to this machine (so it's the LOCAL side of a connection).</summary>
    public static bool IsLocalMachineAddress(IPAddress? ip)
    {
        if (ip is null) return false;
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return true;
        return LocalIps().Contains(Norm(ip));
    }

    /// <summary>True for addresses worth recording as a remote destination.</summary>
    internal static bool IsSupportedPeer(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        if(IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6Multicast)return false;
        return ip.AddressFamily!=AddressFamily.InterNetwork || ip.GetAddressBytes()[0] is >0 and <224 && !_broadcast.Contains(ip.ToString());
    }
    public static bool IsRecordableRemote(IPAddress? ip, bool includeLoopback = false)
    {
        if (ip is null) return false;
        if (IPAddress.IsLoopback(ip)) return includeLoopback;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
        if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast) return false;
        return true;
    }

    /// <summary>True for RFC1918 / loopback / link-local ranges we should not reverse-resolve.</summary>
    public static bool IsPrivate(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.IsIPv6UniqueLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Any)) return true;
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] >= 224) return true;
            if (b[0] == 10) return true;                          // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true; // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return true;          // 192.168.0.0/16
            if (b[0] == 169 && b[1] == 254) return true;          // 169.254.0.0/16
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // CGNAT 100.64/10
        }
        return false;
    }
}
