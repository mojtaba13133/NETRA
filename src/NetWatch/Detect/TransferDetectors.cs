using NetWatch.Data;
using static NetWatch.Detect.BehaviourPolicy;

namespace NetWatch.Detect;

internal sealed class UploadDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    const long MiB=1024*1024;
    public override string[] AttackIds=>["T1048","T1041"];
    public override string[] References=>[Mitre("DET0131"),Mitre("DET0348"),Mitre("DET0512"),Mitre("DET0149")];

    internal static string? Staging(ProcessContext p,UploadOptions o)
    {
        string name=ProcessRules.Stem(p.Path);
        if(o.Tools.Contains(name,StringComparer.OrdinalIgnoreCase))return name;
        if(name is "powershell" or "pwsh" && o.Tools.Contains("compress-archive",StringComparer.OrdinalIgnoreCase) &&
           p.CommandLine?.Contains("Compress-Archive",StringComparison.OrdinalIgnoreCase)==true)return "Compress-Archive";
        return null;
    }
    internal IEnumerable<Signal> Detect(IDataWindow data,long now,long since)
    {
        var o=P.O.Upload;
        if(!o.Enabled || P.Disabled("upload"))yield break;
        long from=now-Hour;
        var store=data as Database;
        var recent=(store?.Transfers(from,now)??data.Flows(from,now)).Where(f=>P.Flow(f) && f.TimeMs<=now && f.LastMs>=from).ToArray();
        var singles=(store?.Overlapping(since,now,false,0,o.SingleMiB*MiB)??recent)
            .Where(f=>f.Sent>=o.SingleMiB*MiB && P.Flow(f) && f.LastMs>=since).ToLookup(f=>f.Process.ImageKey);
        var candidates=recent.GroupBy(f=>f.Process.ImageKey).Where(g=>g.Max(x=>x.LastMs)>=since &&
            (singles.Contains(g.Key) || g.Sum(x=>x.Sent)>=MiB*Math.Min(o.QuietMiB,Math.Min(o.SpikeMiB,o.RatioMiB)))).ToArray();
        if(candidates.Length==0)yield break;
        var images=candidates.Select(g=>g.Key).ToHashSet();
        long start=from-o.HistoryDays*DayMs;
        var history=(store?.Transfers(start,from-1,images)??data.Flows(start,from-1))
            .Where(x=>images.Contains(x.Process.ImageKey) && x.LastMs<from && x.TimeMs>=start && P.Flow(x)).ToLookup(x=>x.Process.ImageKey);
        foreach(var process in candidates)
        {
            var prior=history[process.Key].ToArray();
            var active=process.ToArray();
            var days=prior.GroupBy(x=>x.TimeMs/DayMs).Select(g=>(double)g.Sum(f=>f.Sent)).ToArray();
            bool quiet=P.Quiet.Contains(ProcessRules.Stem(active[0].Process.Path)) || days.Length>0 && Median(days)<o.QuietKiB*1024L;
            var burst=active.Where(f=>f.LastMs>=now-o.BurstMinutes*Minute).ToArray();
            if(quiet && burst.Sum(x=>x.Sent)>=o.QuietMiB*MiB && burst.Any(x=>x.LastMs>=since))
                yield return Report("upload_burst","Normally quiet process sent a burst",o.QuietWeight,burst,prior,now,now-o.BurstMinutes*Minute,true);
            if(Spike(active,prior))
                yield return Report("upload_process","Hourly upload spike across destinations",o.ProcessWeight,active,prior,now,from,true);
            foreach(var pair in active.GroupBy(f=>f.Destination))
            {
                if(!pair.Any(x=>x.LastMs>=since))continue;
                var values=pair.ToArray();
                var past=prior.Where(f=>f.Destination==pair.Key).ToArray();
                if(Spike(values,past))
                    yield return Report("upload_pair","Hourly upload spike to one destination",o.PairWeight,values,past,now,from);
                if(values.Sum(f=>f.Sent)>=o.RatioMiB*MiB && values.Sum(f=>f.Sent)>=o.Ratio*Math.Max(1L,values.Sum(f=>f.Received)))
                    yield return Report("upload_ratio","Outbound traffic dominates replies",o.RatioWeight,values,past,now,from);
                var single=singles[process.Key].Where(x=>x.Destination==pair.Key).MaxBy(x=>x.Sent);
                if(single==null)continue;
                long first=past.Select(x=>x.TimeMs).DefaultIfEmpty(single.TimeMs).Min();
                if(store!=null)
                {
                    using var c=store.Open();
                    first=c.Number("SELECT coalesce((SELECT first_seen_ms FROM seen_host_dest WHERE dest_key=$p0),$p1)",pair.Key,first);
                }
                else first=data.Flows(now-o.HistoryDays*DayMs,now).Where(f=>f.Destination==pair.Key).Min(x=>x.TimeMs);
                if(now-first<o.FreshDays*DayMs)
                    yield return Report("upload_single","Large connection to a recently observed destination",o.SingleWeight,
                        [single],past,now,single.TimeMs);
            }
        }
        bool Spike(FlowEvent[] samples,FlowEvent[] prior)
        {
            long sent=samples.Sum(f=>f.Sent);
            if(sent<o.SpikeMiB*MiB || prior.Select(x=>x.TimeMs/DayMs).Distinct().Count()<o.MinDays)return false;
            var stats=Stats(prior,sent);
            return stats.Z>=o.ZScore || stats.Mad==0 && sent>stats.Median;
        }
    }
    static (double Median,double P95,double Mad,double? Z) Stats(FlowEvent[] past,long sent)
    {
        var values=past.GroupBy(f=>f.TimeMs/Hour).Select(g=>(double)g.Sum(x=>x.Sent)).Order().ToArray();
        double median=Quantile(values,.5),mad=Median(values.Select(x=>Math.Abs(x-median)));
        return (median,Quantile(values,.95),mad,mad>0?(sent-median)/(1.4826*mad):null);
    }
    Signal Report(string id,string title,int weight,FlowEvent[] samples,FlowEvent[] past,long now,long from,bool process=false)
    {
        var o=P.O.Upload;
        var last=samples.MaxBy(f=>f.LastMs)!;
        long sent=samples.Sum(f=>f.Sent),recv=samples.Sum(f=>f.Received);
        var stats=Stats(past,sent);
        long transfer=last.LastMs;
        int local=DateTimeOffset.FromUnixTimeMilliseconds(transfer).LocalDateTime.Hour;
        bool off=o.StartHourOfDay<o.EndHourOfDay ? local<o.StartHourOfDay || local>=o.EndHourOfDay :
            local<o.StartHourOfDay && local>=o.EndHourOfDay;
        string? country=last.Country??P.Geo(last.RemoteIp).Country;
        bool foreign=!string.IsNullOrEmpty(country) && !past.Any(x=>x.Country==country);
        string? staging=null;
        if(P.Store!=null)
        {
            using var c=P.Store.Open();
            using var q=c.Query("SELECT tool FROM staging_events WHERE ts_ms BETWEEN $p0 AND $p1 ORDER BY ts_ms DESC LIMIT 1",
                transfer-o.StagingMinutes*Minute,transfer);
            staging=q.ExecuteScalar() as string;
            foreign=foreign && c.Number("SELECT count(*) FROM seen_pairs WHERE country=$p0 AND first_seen_ms<$p1",country,from)==0;
        }
        int total=weight+(off?o.OffHoursBonus:0)+(foreign?o.CountryBonus:0)+(staging==null?0:o.StagingBonus);
        var hours=new long[24];
        foreach(var f in past.Concat(samples))
        {
            int bin=23-(int)((now-f.LastMs)/Hour);
            if(bin is >=0 and <24)hours[bin]+=f.Sent;
        }
        var ev=new{window_start=from,window_end=now,bytes_sent=sent,bytes_recv=recv,ratio=sent/(double)Math.Max(1L,recv),
            baseline_median=stats.Median,baseline_p95=stats.P95,mad=stats.Mad,z_score=stats.Z,zero_dispersion=stats.Mad==0,
            off_hours=off,new_country=foreign,country,staging_process=staging,hourly_bytes=hours,
            destinations=samples.Select(f=>f.Destination).Distinct().Count(),
            targets=samples.GroupBy(f=>f.RemoteIp).OrderByDescending(g=>g.Sum(x=>x.Sent)).Take(20)
                .Select(g=>new{ip=g.Key,host=g.First().Domain,sent=g.Sum(x=>x.Sent),received=g.Sum(x=>x.Received)}).ToArray()};
        return Emit(last with{Country=country},now,id,Math.Min(100,total),$"{title} · {sent/(double)MiB:N1} MiB sent"+
            (staging==null?"":" · recent "+staging),ev,true,process);
    }
}

internal sealed class LongFlowDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    public override string[] AttackIds=>["T1048","T1041"];
    public override string[] References=>[Mitre("DET0131")+"#AN0370",Mitre("DET0348")+"#AN0989"];
    internal IEnumerable<Signal> Detect(IDataWindow data,long now,long since)
    {
        var o=P.O.Duration;
        if(!o.Enabled || P.Disabled("long_flow"))yield break;
        var rows=data is Database db?db.Overlapping(since,now,true,o.Hours*Hour):data.Flows(0,now);
        foreach(var f in rows)
        {
            long elapsed=Math.Min(now,f.LastMs)-f.TimeMs;
            if(elapsed<o.Hours*Hour || !P.Flow(f) || f.LastMs<since)continue;
            double rate=(f.Sent+f.Received)*1000d/elapsed;
            if(rate>=o.MaxBytesPerSecond)continue;
            bool interactive=f.SmallTurns>=o.Turns;
            int weight=(elapsed>=o.ExtendedHours*Hour?o.ExtendedWeight:o.BaseWeight)+(interactive?o.InteractiveBonus:0);
            yield return Emit(f,now,"long_flow",weight,$"Long low-rate connection · {elapsed/(double)Hour:N1} h at {rate:N1} B/s",
                new{start=f.TimeMs,window_start=f.TimeMs,window_end=f.LastMs,duration_hours=elapsed/(double)Hour,
                    extended_hours=o.ExtendedHours,bytes_sent=f.Sent,bytes_recv=f.Received,bytes_per_second=rate,
                    turns=f.SmallTurns,interactive,closed=f.Closed,flow_id=f.FlowId});
        }
    }
}
