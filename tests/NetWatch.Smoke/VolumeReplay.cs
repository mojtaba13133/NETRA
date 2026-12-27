using System.Diagnostics;
using System.IO;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Smoke;

// A local, repeatable 24-hour capacity fixture. No sockets or ETW session.
// Every connection closes explicitly. Consecutive tuples must remain distinct.
internal static class VolumeReplay
{
    internal static void Run(string folder)
    {
        const int count=100000;
        long day=Database.Now/Database.Day*Database.Day-Database.Day;
        string file=Path.Combine(folder,"volume.jsonl");
        const string app=@"C:\Apps\chrome.exe";
        using(var writer=new StreamWriter(file))
        {
            for(int i=0;i<count;i++)
            {
                long t=day+i*Database.Day/count;
                int port=49152+i%16000;
                string prefix=$$"""{"flow":{"process":{"path":"C:\\Apps\\chrome.exe","pid":211,"createdMs":{{day-100}},"signature":"Valid"},"protocol":"TCP","localIp":"10.0.0.4","localPort":{{port}},"remoteIp":"192.0.2.1","port":443,"timeMs":""";
                writer.WriteLine(prefix+t+",\"kind\":\"Connect\"}}");
                writer.WriteLine(prefix+(t+10)+",\"sent\":64,\"received\":1024}}");
                writer.WriteLine(prefix+(t+20)+",\"kind\":\"Disconnect\"}}");
            }
        }
        var watch=Stopwatch.StartNew();
        var output=Replay.Run(file).GetAwaiter().GetResult();
        var path=Path.Combine(output,"replay.db");
        var db=new Database(path);
        using var c=db.Open();
        c.Exec("PRAGMA wal_checkpoint(TRUNCATE)");
        var bytes=new FileInfo(path).Length;
        var rows=c.Number("SELECT COUNT(*) FROM flow_events WHERE closed=1 AND bytes_sent=64 AND bytes_recv=1024");
        if(rows!=count)throw new Exception("Invalid lifetime counts "+rows);
        foreach(var table in new[]{"connections","samples","flow_events"})
        {
            string received=table=="flow_events"?"bytes_recv":"bytes_received";
            if(c.Number($"SELECT SUM(bytes_sent) FROM {table}")!=count*64L ||
                c.Number($"SELECT SUM({received}) FROM {table}")!=count*1024L)
                throw new Exception("Byte totals differ in "+table);
        }
        if(c.Number("SELECT COUNT(*) FROM alerts WHERE learning=0")!=0)throw new Exception("Unexpected browser alert");
        if(c.Number("SELECT COUNT(*) FROM alerts WHERE learning=1 AND json_type(evidence_json,'$.beacon') IS NOT NULL")==0)
            throw new Exception("Regular timing did not reach learning findings");
        if(c.Number("SELECT sum(sent) FROM traffic_minutes")!=count*64L || c.Number("SELECT sum(recv) FROM traffic_minutes")!=count*1024L)
            throw new Exception("Minute-level transfer deltas disagree");
        using var q=c.Query("SELECT ts_start_ms FROM flow_events WHERE image_key=$p0 AND dest_key=$p1 ORDER BY ts_start_ms",
            app.ToLowerInvariant()+"#","192.0.2.1");
        int seen=0;
        using(var r=q.ExecuteReader())
            while(r.Read())
                if(r.GetInt64(0)!=day+seen++*Database.Day/count)throw new Exception("Unordered starts");
        if(seen!=count)throw new Exception("Missing indexed rows");
        if(c.Number("SELECT COUNT(*) FROM pragma_module_list WHERE name='dbstat'")>0)
        {
            using var parts=c.Query("SELECT name,SUM(pgsize) FROM dbstat GROUP BY name ORDER BY 2 DESC LIMIT 8");
            using var reader=parts.ExecuteReader();
            while(reader.Read())Console.WriteLine($"{reader.GetString(0)} {reader.GetInt64(1)} bytes");
        }
        var analysis=Stopwatch.StartNew();
        var filter=new ExploreFilter(day,day+Database.Day,"proc:chrome port:443 sent:>=64");
        var first=db.Investigate(filter);
        var second=db.Investigate(filter,page:1);
        if(first.Count!=Database.ExploreLimit+1 || second[0].Id!=first[^1].Id)
            throw new Exception("Pagination missed or repeated a boundary");
        var edges=db.Connections(filter,false,false,0);
        if(edges.Sum(e=>e.Bytes)!=count*1088L || edges.Sum(e=>e.Count)!=count)
            throw new Exception("Graph lost events outside the first page");
        if(db.Tree(filter).Single().External!=count)throw new Exception("Invalid tree totals");
        Console.WriteLine($"ANALYSIS · two search pages, graph and tree · {analysis.Elapsed.TotalSeconds:N2}s");
        Console.WriteLine($"VOLUME 24 h · {rows} connections / {3*count} events · {bytes} bytes ({bytes/1048576d:N2} MiB) · {watch.Elapsed.TotalSeconds:N1}s · {count*64L} sent, {count*1024L} received in all three tables · ordered · periodic learning observation · no active alerts");
    }
}
