using System.IO;
using NetWatch.Capture;

namespace NetWatch.Smoke;

internal static class HandshakeEvaluation
{
    internal static void Run(string path)
    {
        var clients=new Dictionary<string,string>();
        foreach(var f in Directory.GetFiles(path,"*.hello").Order())
        {
            var name=Path.GetFileNameWithoutExtension(f).TrimEnd('0','1');
            var hello=new HandshakeStream().Push(File.ReadAllBytes(f),0,false).OfType<Hello>().Single();
            if(clients.TryGetValue(name,out var expected) && expected!=hello.Ja4)throw new InvalidDataException("Unstable JA4 · "+name);
            clients[name]=hello.Ja4!;
            Console.WriteLine($"{name} · {hello.Ja3}   {hello.Ja4}");
        }
        if(clients.Values.Distinct().Count()!=clients.Count)throw new InvalidDataException("Duplicate JA4");
        var reference=false;
        foreach(var file in Directory.EnumerateFiles(path).Where(p=>p.EndsWith(".pcap") || p.EndsWith(".pcapng")))
        {
            using var input=File.OpenRead(file);
            var results=new HashSet<string>();
            int servers=0,certs=0;
            Dictionary<SocketKey,HandshakeStream> streams=[];
            Dictionary<SocketKey,InitialHello> initials=[];
            foreach(var frame in CaptureFile.Read(input))
            {
                System.Net.IPAddress? first=null;
                var packet=PacketReader.Decode(frame,a=>(first??=a).Equals(a));
                if(packet==null || packet.Length==0)continue;
                var key=packet.Socket;
                var bytes=frame.Bytes.AsSpan(packet.Offset,packet.Length);
                if(key.Protocol=="UDP")
                {
                    if(!initials.TryGetValue(key,out var initial))initials[key]=initial=new();
                    try{if(initial.Read(bytes)?.Ja4 is {} value)results.Add(value);}
                    catch(System.Security.Cryptography.CryptographicException){}
                    continue;
                }
                if(key.Protocol!="TCP")continue;
                if(!streams.TryGetValue(key,out var stream) || stream.Done && bytes[0]==22)streams[key]=stream=new();
                foreach(var message in stream.Push(bytes,packet.Sequence,packet.Length<packet.WireLength))
                {
                    if(message is Hello{Ja4:{} ja4})results.Add(ja4);
                    if(message is Hello{Ja3S:not null})servers++;
                    if(message is CertificateInfo)certs++;
                }
            }
            if(Path.GetFileName(file)=="browsers-x509.pcapng")
            {
                if(!results.Contains("t13d1516h2_8daaf6152771_e5627efa2ab1") || certs==0 || servers==0)
                    throw new InvalidDataException("Worked JA4 vector or server records missing.");
                reference=true;
            }
            if(Path.GetFileName(file).StartsWith("quic-") && !results.Any(x=>x.StartsWith("q13")))
                throw new InvalidDataException("Missing QUIC client handshake.");
            Console.WriteLine($"{Path.GetFileName(file)}  · {results.Count} clients / {servers} servers / {certs} certificates  "+string.Join(" ",results.Take(5)));
        }
        if(reference)Console.WriteLine("OK  FoxIO worked vector from capture, server replies and clear certificates");
    }
}
