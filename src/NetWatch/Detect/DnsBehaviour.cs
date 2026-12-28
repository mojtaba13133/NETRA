using System.Text.RegularExpressions;
using NetWatch.Data;
using static NetWatch.Detect.BehaviourPolicy;

namespace NetWatch.Detect;

internal static class DnsStats
{
    internal static double Entropy(string value)=>value.Length==0?0:
        value.GroupBy(c=>c).Sum(g=>{double p=g.Count()/(double)value.Length;return -p*Math.Log2(p);});
    internal static string Label(DnsEvent d)=>d.RegisteredDomain!.Split('.')[0];
    internal static bool Failed(DnsEvent d)=>d.Rcode=="NXDOMAIN" || d.QueryStatus==9003;
    internal static bool Compound(string label,HashSet<string> words)
    {
        if(words.Count==0)return false;
        // Dynamic programming bounds work even with many ambiguous prefixes.
        HashSet<int> starts=[0];
        for(int count=1;count<=4 && starts.Count>0;count++)
        {
            HashSet<int> next=[];
            foreach(int i in starts)
                for(int j=i+1;j<=label.Length;j++)
                    if(words.Contains(label[i..j]))
                    {
                        if(j==label.Length && count>=2)return true;
                        next.Add(j);
                    }
            starts=next;
        }
        return false;
    }
}

internal sealed class TunnelDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    public override string[] AttackIds=>["T1071.004","T1048"];
    public override string[] References=>[Mitre("DET0400")+"#AN1121",Mitre("T1048")];

    internal IEnumerable<Signal> Detect(IEnumerable<DnsEvent> events,IDataWindow data,long now,long since)
    {
        var o=P.O.Tunnel;
        if(!o.Enabled || P.Disabled("dns_tunnel"))yield break;
        foreach(var g in events.GroupBy(d=>(image:d.Process!.ImageKey,host:d.RegisteredDomain!,start:d.TimeMs/Hour*Hour)))
        {
            var last=g.MaxBy(d=>d.TimeMs)!;
            if(last.TimeMs<since)continue;
            var (image,host,start)=g.Key;
            var sub=g.Where(d=>d.QName.Length>host.Length+1).Select(d=>d.QName[..^(host.Length+1)]).ToArray();
            int unique=sub.Distinct().Count(),total=g.Count();
            var labels=sub.SelectMany(x=>x.Split('.')).Where(x=>x.Length>0).ToArray();
            double avg=sub.Select(x=>x.Split('.')[0].Length).DefaultIfEmpty().Average();
            int max=labels.Select(x=>x.Length).DefaultIfEmpty().Max();
            double entropy=labels.Select(DnsStats.Entropy).DefaultIfEmpty().Average();
            double encoded=labels.Count(l=>l.Length>=o.EncodedLength &&
                (Regex.IsMatch(l,"^[0-9a-f]+$") || Regex.IsMatch(l,"^[a-z2-7]+$") ||
                  Regex.IsMatch(l,"^[a-z0-9_-]+$") && l.Any(char.IsDigit) && l.Any(char.IsLetter)))/(double)Math.Max(1,labels.Length);
            double types=g.Count(d=>d.QType is 16 or 10 or 5 or 255)/(double)total;
            double baseline=0;
            if(total>=o.BaselineMultiple && total<o.Volume)
            {
                if(data is Database db)
                {
                    using var c=db.Open();
                    using var q=c.Query("""
                        SELECT count(*) FROM dns_events WHERE image_key=$p0 AND registered_domain=$p1 AND ts_ms>=$p2 AND ts_ms<$p3
                        GROUP BY ts_ms/3600000
                        """,image,host,start-o.HistoryDays*DayMs,start);
                    using var r=q.ExecuteReader();
                    List<double> volumes=[];
                    while(r.Read())volumes.Add(r.GetInt64(0));
                    baseline=Median(volumes);
                }
                else baseline=Median(data.Dns(start-o.HistoryDays*DayMs,start-1)
                    .Where(d=>d.TimeMs<start && d.Process?.ImageKey==image && d.RegisteredDomain==host)
                    .GroupBy(d=>d.TimeMs/Hour).Select(x=>(double)x.Count()));
            }
            List<string> flags=[];
            if(unique>=o.UniqueNames || total>=o.FractionMinimum && unique>=total*o.UniqueFraction)flags.Add("unique names");
            if(avg>=o.MeanLength || max>=o.MaxLength)flags.Add("long labels");
            if(entropy>=o.Entropy || encoded>=o.EncodedFraction)flags.Add("entropy / encoding");
            if(total>=o.Volume || baseline>0 && total>=baseline*o.BaselineMultiple)flags.Add("query volume");
            if(flags.Count>=2 && types>=o.TypeFraction)flags.Add("supporting record types");
            // Retries of one ordinary name can easily exceed a tiny historical median.
            if(flags.Count==0 || flags is ["query volume"] && unique<=1 && total<o.Volume)continue;
            int? rank=P.O.UsePopularityList?P.Ranking?.Rank(host):null;
            if(rank<=10000 && !P.Restricted(host) && flags.Count<o.PopularMinimum)continue;
            int baseWeight=flags.Count switch{1=>o.OneWeight,2=>o.TwoWeight,3=>o.ThreeWeight,_=>o.FourWeight};
            double multiplier=P.Browser(last.Process!) || Named(last.Process!,o.DnsServices)?o.BrowserFraction:1;
            var ev=new{window_start=start,window_end=Math.Min(now,start+Hour-1),count=total,unique,unique_fraction=unique/(double)total,
                mean_length=avg,max_length=max,entropy,encoded_fraction=encoded,type_fraction=types,baseline_median=baseline,
                rank,suspicion_score=flags.Count,indicators=flags,process_multiplier=multiplier,
                samples=g.Take(10).Select(d=>new{time=d.TimeMs,query=d.QName[..Math.Min(80,d.QName.Length)],type=d.QType}).ToArray(),
                per_minute=Bins(g.Select(d=>d.TimeMs),start,start+Hour,60)};
            yield return Emit(ForDns(last),now,"dns_tunnel",(int)Math.Round(baseWeight*multiplier),
                $"{total} DNS queries · {unique} subdomains · {string.Join(", ",flags)}",ev);
        }
    }
}

internal sealed class DgaDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    public override string[] AttackIds=>["T1568.002"];
    public override string[] References=>[Mitre("DET0419")];
    long modelHour=long.MinValue;
    (long Generation,bool Enabled,double Fraction,int History) key;
    BigramModel model=new();
    BigramModel Language(IDataWindow data,long before,DgaOptions o)
    {
        long hour=before/Hour;
        var current=(P.Ranking?.Generation??0,P.O.UsePopularityList,o.LowerTailFraction,o.HistoryDays);
        if(modelHour==hour && key==current)return model;
        model=new();
        if(P.O.UsePopularityList)
        {
            foreach(string name in P.Popular)model.Add(name.Split('.')[0]);
            if(P.Ranking!=null)foreach(string label in P.Ranking.Labels())model.Add(label);
        }
        if(data is Database db)
        {
            using var c=db.Open();
            using var q=c.Query("""
                SELECT DISTINCT d.registered_domain FROM dns_events d JOIN seen_pairs s ON
                s.image_key=d.image_key AND s.dest_key=d.registered_domain
                WHERE s.needs_review=0 AND s.first_seen_ms<$p1 AND d.ts_ms BETWEEN $p0 AND $p1
                AND d.rcode IN ('NOERROR','0') AND s.days_seen>1 LIMIT 20000
                """,hour*Hour-o.HistoryDays*DayMs,hour*Hour-1);
            using var r=q.ExecuteReader();
            while(r.Read())model.Add(r.GetString(0).Split('.')[0]);
        }
        else foreach(var g in data.Dns(before-o.HistoryDays*DayMs,before-1)
            .Where(d=>d.TimeMs<before && d.RegisteredDomain!=null && d.Rcode is "NOERROR" or "0")
            .GroupBy(d=>d.RegisteredDomain).Where(g=>g.Select(d=>d.TimeMs/DayMs).Distinct().Count()>1))
            model.Add(g.Key!.Split('.')[0]);
        model.Fit(o.LowerTailFraction);
        modelHour=hour;key=current;
        return model;
    }

    internal IEnumerable<Signal> Detect(IEnumerable<DnsEvent> events,IDataWindow data,long now,long since)
    {
        var o=P.O.Dga;
        if(!o.Enabled || P.Disabled("dns_dga"))yield break;
        long from=now-o.Minutes*Minute;
        foreach(var g in events.Where(d=>d.TimeMs>=from).GroupBy(d=>d.Process!.ImageKey))
        {
            int n=g.Count();
            if(n<Math.Min(o.Failures,o.Distinct) || g.Max(x=>x.TimeMs)<since)continue;
            var last=g.MaxBy(x=>x.TimeMs)!;
            var language=Language(data,from,o);
            var prior=new HashSet<string>();
            if(data is Database db)
            {
                using var c=db.Open();
                using var q=c.Query("""
                    SELECT dest_key FROM seen_pairs WHERE image_key=$p0 AND first_seen_ms<$p1 AND needs_review=0
                    UNION SELECT DISTINCT registered_domain FROM dns_events WHERE image_key=$p0 AND ts_ms BETWEEN $p2 AND $p1-1
                      AND registered_domain IS NOT NULL AND rcode IN ('NOERROR','0')
                    """,g.Key,from,from-o.HistoryDays*DayMs);
                using var r=q.ExecuteReader();
                while(r.Read())prior.Add(r.GetString(0));
            }
            else foreach(var d in data.Dns(from-o.HistoryDays*DayMs,from-1))
                if(d.Process?.ImageKey==g.Key && d.TimeMs<from && d.RegisteredDomain!=null && !DnsStats.Failed(d))prior.Add(d.RegisteredDomain);
            int failures=g.Count(DnsStats.Failed);
            var domains=g.GroupBy(d=>d.RegisteredDomain!).Select(x=>
            {
                var d=x.Last();
                string label=DnsStats.Label(d);
                double? likelihood=language.Names>=o.TrainingNames?language.Likelihood(label):null;
                double entropy=DnsStats.Entropy(label);
                return new {domain=x.Key,label,entropy,bigram_log2=likelihood,rcode=d.Rcode,time=d.TimeMs,
                    novel=!prior.Contains(x.Key),failed= x.Any(DnsStats.Failed),
                    random=label.Length>=o.LabelLength && (entropy>=o.Entropy || likelihood<language.Cutoff),
                    compound=label.Length>=o.CompoundLength && DnsStats.Compound(label,P.Words)};
            }).ToArray();
            int random=domains.Where(x=>x.random).Select(x=>x.label).Distinct().Count();
            var compound=domains.Where(x=>x.compound).DistinctBy(x=>x.label).ToArray();
            bool novelty=!P.Browser(last.Process!) && domains.All(x=>x.novel);
            var totals=Bins(g.Select(x=>x.TimeMs),from,now,o.Minutes);
            var failed=Bins(g.Where(DnsStats.Failed).Select(x=>x.TimeMs),from,now,o.Minutes);
            var ev=new{count=n,window_start=from,window_end=now,nxdomain=failures,failure_fraction=failures/(double)n,
                random_count=random,compound_count=compound.Length,novelty,model_names=language.Names,bigram_threshold=language.Names>=o.TrainingNames?(double?)language.Cutoff:null,
                domains=domains.Take(100).ToArray(),failure_rates=totals.Select((t,i)=>failed[i]/(double)Math.Max(1,t)).ToArray()};
            Signal Report(string id,int weight,string reason)=>Emit(ForDns(last),now,id,weight+(novelty?o.NovelBonus:0),
                reason,ev,true,true);
            if(failures>=o.Failures && failures>=o.FailureFraction*n)
                yield return Report("dns_nxdomain",o.FailedWeight,$"{failures} of {n} queries returned NXDOMAIN in {o.Minutes} minutes");
            if(random>=o.Distinct)yield return Report("dns_random",o.RandomWeight,$"{random} uncommon, high-entropy or low-likelihood labels");
            if(compound.Length>=o.Distinct && compound.Count(x=>x.novel||x.failed)>=o.NovelFraction*compound.Length)
                yield return Report("dns_words",o.CompoundWeight,$"{compound.Length} dictionary compounds with failures or new names");
        }
    }
}

internal sealed class FluxDetector(BehaviourPolicy policy) : BehaviourDetector(policy)
{
    public override string[] AttackIds=>["T1568.001"];
    public override string[] References=>[Mitre("DET0485"),"https://www.cyber.gov.au/advisory/fast-flux-national-security-threat"];
    internal IEnumerable<Signal> Detect(IEnumerable<DnsEvent> events,long now,long since,IReadOnlyCollection<Signal> related)
    {
        var o=P.O.Flux;
        if(!o.Enabled || P.Disabled("dns_flux"))yield break;
        // A zone can contain thousands of unrelated services. Count address rotation
        // for the same requesting image and DNS name, not across the entire zone.
        foreach(var domain in events.Where(d=>d.TimeMs>=now-Hour && !DnsStats.Failed(d) && d.Process!=null)
            .GroupBy(d=>(Image:d.Process!.ImageKey,Host:d.QName.TrimEnd('.').ToLowerInvariant())))
        {
            var last=domain.MaxBy(d=>d.TimeMs)!;
            if(last.TimeMs<since)continue;
            var answers=domain.SelectMany(d=>d.Answers.Where(a=>!Private(a)).Select(ip=>(ip,d.TimeMs))).GroupBy(x=>x.ip).ToArray();
            if(answers.Length<o.HourlyAddresses)continue;
            var addresses=answers.Select(g=>new{ip=g.Key,first=g.Min(x=>x.TimeMs),last=g.Max(x=>x.TimeMs),info=P.Geo(g.Key)}).ToArray();
            var recent=addresses.Where(x=>x.last>=now-o.Minutes*Minute).ToArray();
            int networks=recent.Select(x=>x.info.Asn).OfType<int>().Distinct().Count();
            int countries=recent.Select(x=>x.info.Country).Where(x=>!string.IsNullOrEmpty(x)).Distinct().Count();
            if(recent.Length<o.Addresses || Math.Max(networks,countries)<o.Networks)continue;
            long created=0;
            bool corroborated=related.Any(s=>s.Detector!="dns_flux" && s.Weight>=o.CorroborationWeight &&
                s.Process.ImageKey==domain.Key.Image && string.Equals(s.ObservedDomain??s.Destination,domain.Key.Host,StringComparison.OrdinalIgnoreCase));
            if(P.Store!=null)
            {
                using var c=P.Store.Open();
                created=c.Number("SELECT max(value)*1000 FROM observations WHERE provider='RDAP' AND subject IN ($p0,$p1)",last.RegisteredDomain,domain.Key.Host);
                corroborated|=c.Number("""
                    SELECT EXISTS(SELECT 1 FROM alerts WHERE dest_domain=$p0 COLLATE NOCASE AND process_image=$p1 AND tier>=2
                        AND learning=0 AND updated_ms BETWEEN $p2 AND $p3 AND status IN ('New','Updated')
                        AND json_extract(process_json,'$.ImageKey')=$p4
                        AND EXISTS(SELECT 1 FROM json_each(alerts.evidence_json) e WHERE e.key<>'dns_flux'
                            AND json_extract(e.value,'$.weight')>=$p5))
                    """,domain.Key.Host,last.Process!.Path,now-Hour,now,domain.Key.Image,o.CorroborationWeight)>0;
            }
            bool young=created>0 && created<=now && now-created<o.YoungDays*DayMs;
            bool cdn=recent.Any(x=>x.info.Asn is int asn && o.CdnAsns.Contains(asn));
            int? ttl=domain.Min(x=>x.TtlSeconds);
            int weight=o.BaseWeight+(young||!P.Browser(last.Process!)?o.RiskBonus:0)-(cdn?o.CdnPenalty:0)+(ttl<o.TtlSeconds?o.TtlBonus:0);
            if(!corroborated)weight=Math.Min(weight,o.AloneWeight);
            var ev=new{window_start=now-Hour,window_end=now,count=recent.Length,hourly_addresses=answers.Length,
                asns=networks,countries,young,cdn,minimum_ttl=ttl,corroborated,
                addresses=addresses.OrderBy(x=>x.first).Take(200).Select(x=>new{x.ip,x.first,x.last,
                    owner=x.info.Owner,asn=x.info.Asn,country=x.info.Country}).ToArray()};
            yield return Emit(ForDns(last),now,"dns_flux",Math.Max(1,weight),
                $"{domain.Key.Host} · {recent.Length} addresses in {o.Minutes} min across {networks} networks and {countries} countries",ev,true);
        }
    }
}
