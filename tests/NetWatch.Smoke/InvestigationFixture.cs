using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Smoke;

internal static class InvestigationFixture
{
    internal static void Seed(Database db,long now)
    {
        (string Name,string Country,double Lat,double Lon)[] places=[
            ("news","Canada",45,-75), ("media","Australia",-34,151), ("assets","Japan",35,139),
            ("archive","United Kingdom",51,0), ("sync","France",47,2), ("api","Singapore",1,104),
            ("mail","South Africa",-34,18), ("updates","United States",37,-122),
            ("relay","Brazil",-23,-46), ("storage","Germany",50,8),
            ("status","India",19,73), ("office","Finland",60,25)];
        var shell=new ProcessContext(@"C:\Windows\explorer.exe",102,now-17000000,Signature:"Valid");
        var apps=new[]{"browser","notes","updater","sync","meet","mail"}.Select((name,i)=>
            new ProcessContext($@"C:\Apps\{name}.exe",421+i,now-16000000+i,Signature:"Valid",Signer:"Example Software",
                ParentPid:shell.Pid,ParentCreatedMs:shell.CreatedMs,Parent:shell.Path,CommandLine:name+".exe")).ToArray();
        List<FlowEvent> rows=[];
        List<DnsEvent> queries=[];
        for(int i=0;i<places.Length;i++)
        {
            var p=places[i];
            string ip="192.0.2."+(i+1),host=p.Name+".example";
            db.UpsertGeo(ip,"",p.Country,"Sample",64496+i%4,p.Lat,p.Lon);
            for(int j=0;j<2;j++)
            {
                var app=apps[(i+j*2)%apps.Length];
                long t=now-12000-i*5000-j*1700;
                queries.Add(new(t-140,app,host,1,"NOERROR",[ip]));
                rows.Add(new(t,app,ip,443,Domain:host,Sent:(i+2)*(2100+j*300),Received:19000*(i+1)*(j+1)));
            }
        }
        db.StoreEvents(rows,queries,[shell]);
    }
}
