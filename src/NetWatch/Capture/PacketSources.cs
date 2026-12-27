using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using NetWatch.Data;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetWatch.Capture;

internal interface IPacketSource
{
    Task Run(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel);
}

internal sealed class NpcapSource(PacketOptions options):IPacketSource
{
    internal static readonly string Driver=Path.Combine(Environment.SystemDirectory,"Npcap","wpcap.dll");
    // Include payload-bearing segments for TLS reassembly and protocol checks.
    // The tcp[...] primitive alone does not work on IPv6.
    internal const string Filter="(tcp[((tcp[12] & 0xf0) >> 2)] = 0x16) or udp port 53 or tcp port 53 or icmp or icmp6 or udp port 443 or "+
        "(ip and tcp and (ip[2:2] > ((ip[0] & 15) << 2) + ((tcp[12] & 0xf0) >> 2))) or (ip6 and tcp) or (tcp[tcpflags] & tcp-syn != 0) or (udp[8] = 22 and udp[9] = 254)";
    internal static bool Available()
    {
        if(!File.Exists(Driver))return false;
        try{return LibPcapLiveDeviceList.New().Any(d=>!d.Loopback);}
        catch(Exception){return false;}
    }
    private static void Close(LibPcapLiveDevice d)
    {
        try{if(d.Started)d.StopCapture();}catch(Exception){}
        try{d.Close();}catch(Exception){}
    }
    public async Task Run(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel)
    {
        Dictionary<string,LibPcapLiveDevice> devices=[];
        try
        {
            while(!cancel.IsCancellationRequested)
            {
                if(!File.Exists(Driver)){metrics.State="Npcap unavailable · install separately or select pktmon";return;}
                Collector.NetUtil.RefreshLocalAddresses();
                var adapters=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up &&
                    n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
                var candidates=LibPcapLiveDeviceList.New().Where(d=>!d.Loopback &&
                    adapters.Any(n=>d.Name.Contains(n.Id.Trim('{','}'),StringComparison.OrdinalIgnoreCase))).ToArray();
                foreach(var name in devices.Keys.ToArray())
                    if(!devices[name].Started || !candidates.Any(d=>d.Name==name))
                    {Close(devices[name]);devices.Remove(name);}
                foreach(var d in candidates)
                {
                    if(devices.ContainsKey(d.Name))continue;
                    try
                    {
                        d.Open(new DeviceConfiguration{Mode=(DeviceModes)0,Snaplen=options.SnapLength,
                            BufferSize=8388608,KernelBufferSize=8388608,ReadTimeout=100});
                        d.Filter=Filter;
                        d.OnPacketArrival+=(_,packet)=>{
                            if(cancel.IsCancellationRequested)return;
                            try
                            {
                                using var sample=metrics.Work.Measure();
                                var raw=packet.GetPacket();
                                var tv=raw.Timeval;
                                receive(new((long)(tv.Seconds*1000+tv.MicroSeconds/1000),(int)raw.LinkLayerType,
                                    raw.Data,raw.PacketLength));
                            }
                            catch(Exception){Interlocked.Increment(ref metrics.Invalid);}
                        };
                        d.StartCapture();
                        devices[d.Name]=d;
                    }
                    catch(Exception){Close(d);}
                }
                metrics.Adapters=devices.Count;
                metrics.State=devices.Count==0?"No active Npcap adapter · check driver and permissions":
                    $"Npcap · monitoring {devices.Count} of {candidates.Length} interfaces";
                foreach(var d in devices.Values)
                    try{var stats=d.Statistics;metrics.DriverDrops=Math.Max(metrics.DriverDrops,stats.DroppedPackets+stats.InterfaceDroppedPackets);}
                    catch(Exception){}
                await Task.Delay(TimeSpan.FromSeconds(30),cancel);
            }
        }
        finally{foreach(var d in devices.Values)Close(d);metrics.Adapters=0;}
    }
}

// Use only our own randomly named files and never change persistent system
// filters. A failed start must never stop someone else's pktmon session.
internal sealed class PktmonSource(PacketOptions options,string directory,
    Func<string[],Task<bool>>? runner=null):IPacketSource
{
    internal static readonly string Exe=Path.Combine(Environment.SystemDirectory,"pktmon.exe");
    private static async Task<bool> Execute(string[] args)
    {
        var info=new ProcessStartInfo(Exe){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
        foreach(var a in args)info.ArgumentList.Add(a);
        using var p=Process.Start(info)??throw new IOException();
        using var timeout=new CancellationTokenSource(15000);
        var stdout=p.StandardOutput.ReadToEndAsync();var stderr=p.StandardError.ReadToEndAsync();
        try{await p.WaitForExitAsync(timeout.Token);}
        catch(OperationCanceledException){if(!p.HasExited)p.Kill();return false;}
        await Task.WhenAll(stdout,stderr);
        return p.ExitCode==0;
    }
    internal async Task<bool> Rotate(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel,int duration=5000)
    {
        Func<string[],Task<bool>> run=runner??Execute;
        var folder=Directory.CreateDirectory(directory);
        if(folder.Attributes.HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        var stem=Path.Combine(folder.FullName,"slice-"+Guid.NewGuid().ToString("N"));
        var etl=stem+".etl";var path=stem+".pcapng";
        try
        {
            cancel.ThrowIfCancellationRequested();
            string[] components=options.PktmonComponents.Select(n=>n.ToString(System.Globalization.CultureInfo.InvariantCulture)).ToArray();
            string[] selection=components.Length==0?["nics"]:components;
            if(!await run(["start","--capture","--comp",..selection,"--type","flow","--pkt-size",options.SnapLength.ToString(),
                "--log-mode","memory","--file-size","8","--file-name",etl]))
            {metrics.State="pktmon unavailable · driver, permission or session conflict";return false;}
            metrics.State="pktmon · rotating 5 s slices";metrics.Adapters=selection.Length;
            bool stopped;
            try{await Task.Delay(duration,cancel);}
            finally{stopped=await run(["stop"]);metrics.Adapters=0;}
            if(!stopped){metrics.State="Unable to stop pktmon · check Windows session";return false;}
            // pktmon can flatten component IDs during conversion. Explicit IDs
            // are converted separately so the original ID survives into dedup.
            var filter=new ComponentFilter();
            List<Frame> pending=[];
            long budget=8388608;
            foreach(string component in selection)
            {
                cancel.ThrowIfCancellationRequested();
                string[] scope=component=="nics"?[]:["--component-id",component];
                if(!await run(["etl2pcap",etl,"--out",path,..scope]) || !File.Exists(path) || new FileInfo(path).Length>32*1048576)
                {metrics.State="pktmon conversion unavailable";return false;}
                using(var input=File.OpenRead(path))
                {
                    using var sample=metrics.Work.Measure();
                    foreach(var raw in CaptureFile.Read(input))
                    {
                        cancel.ThrowIfCancellationRequested();
                        if(component=="nics")
                        {
                            if(filter.Duplicate(raw))metrics.Duplicates++;else receive(raw);
                            continue;
                        }
                        if((budget-=raw.Bytes.Length+128)<0){metrics.Dropped++;continue;}
                        pending.Add(raw with{Component=int.Parse(component,System.Globalization.CultureInfo.InvariantCulture)});
                    }
                }
                File.Delete(path);
            }
            foreach(var frame in pending.OrderBy(x=>x.Time))
            {
                if(filter.Duplicate(frame))metrics.Duplicates++;else receive(frame);
            }
            return true;
        }
        finally
        {
            try{File.Delete(path);}finally{File.Delete(etl);}
        }
    }
    public async Task Run(Action<Frame> receive,PacketMetrics metrics,CancellationToken cancel)
    {
        while(!cancel.IsCancellationRequested && await Rotate(receive,metrics,cancel)){}
    }
}
