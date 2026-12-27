using NetWatch.Data;
using static NetWatch.Detect.BehaviourPolicy;

namespace NetWatch.Detect;

internal readonly record struct Pulse(long Time,long Sent,long Received);
internal record Timing(double Median,double Mad,double Bowley,double Regularity);
internal record Pattern(Timing Timing,double Size,double Duration,double Histogram,int Hours,int Score,int Weight,int[] Buckets);

internal sealed class BeaconDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    public override string[] AttackIds=>["T1071"];
    public override string[] References=>[Mitre("DET0444")+"#AN1226","https://activecm.github.io/threat-hunting-labs/beacons/"];
    internal static Timing Dispersion(double[] values,double limit)
    {
        Array.Sort(values);
        double median=Quantile(values,.5),q1=Quantile(values,.25),q3=Quantile(values,.75);
        double mad=Median(values.Select(x=>Math.Abs(x-median)));
        double bowley=q3==q1?0:Math.Clamp((q3+q1-2*median)/(q3-q1),-1,1);
        double spread=median>0?Math.Max(0,1-mad/median/limit):values.All(x=>x==0)?1:0;
        return new(median,mad,bowley,(1-Math.Abs(bowley)+spread)/2);
    }

    // Same scorer is used by post-learning admission, offline replay and live batches.
    internal static Pattern? Score(Pulse[] samples,long end,int hours,BeaconOptions o,int modifiers=0,bool dns=false)
    {
        if(samples.Length<Math.Min(o.Minimum,o.SlowMinimum))return null;
        var gaps=new double[samples.Length-1];
        for(int i=1;i<samples.Length;i++)gaps[i-1]=(samples[i].Time-samples[i-1].Time)/1000d;
        var timing=Dispersion(gaps,o.MadLimit);
        if(timing.Median<=0 || timing.Regularity<o.GateFraction)return null;
        if(timing.Median>o.SlowSeconds ? hours!=o.LongHours || samples.Length<o.SlowMinimum : samples.Length<o.Minimum)return null;
        int active=samples.Select(x=>x.Time/Hour).Distinct().Count();
        double duration=Math.Min(1,active/(double)Math.Min(hours,o.ActiveHours));
        var bins=Bins(samples.Select(x=>x.Time),end-hours*Hour,end,o.Buckets);
        double mean=bins.Average();
        double cv=Math.Sqrt(bins.Average(x=>(x-mean)*(x-mean)))/mean;
        double hist=bins.Count(x=>x>0)/(double)o.Buckets*Math.Max(0,1-cv);
        // DNS client telemetry has no wire lengths. Redistribute that component
        // over the three measured components rather than inventing packet sizes.
        double size=(timing.Regularity+duration+hist)/3;
        if(!dns)
        {
            double sent=Dispersion(samples.Select(x=>(double)x.Sent).ToArray(),o.MadLimit).Regularity;
            double recv=Dispersion(samples.Select(x=>(double)x.Received).ToArray(),o.MadLimit).Regularity;
            var mode=samples.GroupBy(x=>x.Sent).OrderByDescending(x=>x.Count()).ThenBy(x=>x.Key).First().Key;
            size=Math.Min(1,(sent+recv)/2+(mode<o.SmallBytes?o.SmallBonusFraction:0));
        }
        int score=Math.Clamp((int)Math.Round(25*(timing.Regularity+duration+hist+size)+modifiers),0,100);
        int weight=score>=o.HighScore?o.HighWeight:score>=o.MediumScore?o.MediumWeight:score>=o.LowScore?o.LowWeight:0;
        return new(timing,size,duration,hist,active,score,weight,bins);
    }

    internal IEnumerable<Signal> Detect(IEnumerable<FlowEvent> input,long now,bool dns,long since)
    {
        var o=P.O.Beacon;
        string id=dns?"dns_beacon":"beacon";
        if(!o.Enabled || P.Disabled(id) || dns && !o.Dns)yield break;
        var groups=input.Where(f=>f.TimeMs<=now && f.TimeMs>=now-o.LongHours*Hour && (dns || P.Flow(f)))
            .GroupBy(f=>(f.Process.ImageKey,f.Destination)).ToArray();
        var popularity=groups.GroupBy(g=>g.Key.Destination).ToDictionary(g=>g.Key,g=>g.Count());
        foreach(var group in groups)
        {
            if(group.Count()<Math.Min(o.Minimum,o.SlowMinimum))continue;
            var last=group.MaxBy(f=>f.TimeMs)!;
            if(last.TimeMs<since)continue;
            string dest=group.Key.Destination,image=group.Key.ImageKey;
            long first=group.Min(x=>x.TimeMs),established=0;
            long images=popularity[dest];
            if(P.Store!=null)
            {
                using var c=P.Store.Open();
                first=Math.Min(first,c.Number(dns?
                    "SELECT coalesce(min(ts_ms),$p1) FROM dns_events WHERE registered_domain=$p0":
                    "SELECT coalesce((SELECT first_seen_ms FROM seen_host_dest WHERE dest_key=$p0),$p1)",dest,first));
                images=Math.Max(images,c.Number(dns?
                    "SELECT count(DISTINCT image_key) FROM dns_events WHERE registered_domain=$p0 AND ts_ms<=$p1":
                    "SELECT count(*) FROM seen_pairs WHERE dest_key=$p0 AND first_seen_ms<=$p1",dest,now));
                established=c.Number("SELECT first_ms FROM periodic_pairs WHERE image_key=$p0 AND dest_key=$p1 AND kind=$p2",image,dest,id);
            }
            int modifiers=(now-first<o.FreshDays*DayMs?o.FreshBonus:0)+
                (!dns && string.IsNullOrEmpty(last.Domain)?o.BareBonus:0)-(images>=o.CommonImages?o.CommonPenalty:0)-
                (established>0 && now-established>o.EstablishedDays*DayMs && last.Process.Signature=="Valid"?o.EstablishedPenalty:0);
            var all=group.OrderBy(f=>f.TimeMs).Select(f=>new Pulse(f.TimeMs,f.Sent,f.Received)).ToArray();
            Pattern? best=null;
            int window=0;
            Pulse[] selected=[];
            foreach(int hours in new[]{o.ShortHours,o.LongHours})
            {
                var samples=hours==o.LongHours?all:all.Where(x=>x.Time>=now-hours*Hour).ToArray();
                var result=Score(samples,now,hours,o,modifiers,dns);
                if(result==null || result.Weight==0 || best!=null && best.Score>=result.Score)continue;
                best=result;window=hours;selected=samples;
            }
            if(best==null)continue;
            if(P.Store!=null)
            {
                using var c=P.Store.Open();
                c.Exec("""
                    INSERT INTO periodic_pairs VALUES($p0,$p1,$p2,$p3,$p4) ON CONFLICT DO UPDATE SET
                    first_ms=CASE WHEN excluded.first_ms>last_ms+$p5 THEN excluded.first_ms ELSE first_ms END,
                    last_ms=max(last_ms,excluded.last_ms)
                    """,image,dest,id,selected[0].Time,now,o.LongHours*Hour);
            }
            var t=best.Timing;
            var intervals=selected.Zip(selected.Skip(1),(a,b)=>(b.Time-a.Time)/1000d).ToArray();
            var max=intervals.Max();
            var hist=new int[20];
            foreach(double interval in intervals)hist[Math.Min(hist.Length-1,(int)(interval*hist.Length/max))]++;
            var ev=new{count=selected.Length,window_start=now-window*Hour,window_end=now,median_interval_s=t.Median,
                mad=t.Mad,bowley=t.Bowley,relative_mad=t.Mad/t.Median,ts_score=t.Regularity,size_score=dns?(double?)null:best.Size,
                dur_score=best.Duration,hist_score=best.Histogram,score=best.Score,active_hours=best.Hours,
                avg_bytes_sent=dns?(double?)null:selected.Average(x=>x.Sent),avg_bytes_recv=dns?(double?)null:selected.Average(x=>x.Received),
                modifiers,first_seen_ms=first,distinct_images=images,interval_bins=hist,max_interval_s=max,
                buckets=best.Buckets,ticks=selected.Take(2048).Select(x=>x.Time).ToArray(),dns};
            string reason=$"{selected.Length:N0} {(dns?"DNS queries":"connections")} in {window} h · every {t.Median:N1} s · relative MAD {t.Mad/t.Median:N2} · active {best.Hours} h";
            var signal=Emit(last,now,id,best.Weight,reason,ev,true);
            if(dns)signal=signal.WithSources(["T1071.004"],[..References,Mitre("DET0400")]);
            yield return signal;
        }
    }
}
