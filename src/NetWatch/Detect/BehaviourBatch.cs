using NetWatch.Data;
using NetWatch.Enrich;
using static NetWatch.Detect.BehaviourPolicy;

namespace NetWatch.Detect;

// One pass through each relevant time window, shared between DNS analyses.
// Per-detector watermarks prevent repeat findings when traffic stops.
internal sealed class BehaviourBatch(BehaviourPolicy policy) : IBatchDetector
{
    readonly BeaconDetector beacon=new(policy);
    readonly UploadDetector upload=new(policy);
    readonly LongFlowDetector duration=new(policy);
    readonly TunnelDetector tunnel=new(policy);
    readonly DgaDetector dga=new(policy);
    readonly FluxDetector flux=new(policy);
    long last=-1,beaconLast=-1;
    public string Id=>"behaviour";
    public TimeSpan Interval=>TimeSpan.FromMinutes(1);
    IEnumerable<ISourcedDetector> Detectors=>[beacon,upload,duration,tunnel,dga,flux];
    public string[] AttackIds=>Detectors.SelectMany(d=>d.AttackIds).Distinct().ToArray();
    public string[] References=>Detectors.SelectMany(d=>d.References).Distinct().ToArray();
    public Task<IEnumerable<Signal>> RunAsync(long now,IDataWindow data)=>Task.FromResult<IEnumerable<Signal>>(Run(now,data));
    internal List<Signal> Run(long now,IDataWindow data,bool final=false)
    {
        if(!policy.Enabled || policy.Disabled(Id))return [];
        var o=policy.O;
        List<Signal> result=[];
        long since=last<0?now-Hour:last+1;
        bool periodic=o.Beacon.Enabled && (final || beaconLast<0 || now>=beaconLast+o.Beacon.IntervalMinutes*Minute);
        long from=now-o.Beacon.LongHours*Hour;
        long recent=Math.Max(from,beaconLast+1);
        bool hasFlows=true,hasDns=true,hasStarts=true,hasQueries=true;
        if(data is Database db)
        {
            using var c=db.Open();
            hasFlows=c.Number("SELECT EXISTS(SELECT 1 FROM traffic_minutes WHERE minute_ms >= $p0 AND last_ms BETWEEN $p1 AND $p2)",
                since-Minute,since,now)!=0;
            hasDns=c.Number("SELECT EXISTS(SELECT 1 FROM dns_events WHERE ts_ms BETWEEN $p0 AND $p1)",since,now)!=0;
            hasStarts=periodic && c.Number("SELECT EXISTS(SELECT 1 FROM flow_events WHERE ts_start_ms BETWEEN $p0 AND $p1)",recent,now)!=0;
            hasQueries=periodic && (hasDns || c.Number("SELECT EXISTS(SELECT 1 FROM dns_events WHERE ts_ms BETWEEN $p0 AND $p1)",recent,now)!=0);
        }
        if(periodic && hasStarts)result.AddRange(beacon.Detect(data.Flows(from,now),now,false,recent));
        if(hasFlows)result.AddRange(upload.Detect(data,now,since));
        if(hasFlows || last<0 || final || !o.Upload.Enabled)result.AddRange(duration.Detect(data,now,since));
        if(hasDns || periodic && hasQueries)
        {
            long start=periodic && o.Beacon.Dns && hasQueries?from:now-2*Hour;
            var queries=data.Dns(start,now).Where(d=>d.TimeMs>=start && d.TimeMs<=now)
                .Select(d=>d.RegisteredDomain!=null?d:d with{RegisteredDomain=PublicSuffixList.Current.Registered(d.QName)})
                .Where(policy.Query).ToArray();
            if(periodic && o.Beacon.Dns && hasQueries)
                result.AddRange(beacon.Detect(queries.Select(ForDns),now,true,recent));
            if(hasDns)
            {
                var current=queries.Where(d=>d.TimeMs>=now-2*Hour).ToArray();
                result.AddRange(tunnel.Detect(current,data,now,since));
                result.AddRange(dga.Detect(current,data,now,since));
                result.AddRange(flux.Detect(current,now,since,result));
            }
        }
        if(periodic)beaconLast=now;
        last=now;
        return result.Where(s=>s.Weight>0 && !policy.Disabled(s.Detector)).ToList();
    }
}
