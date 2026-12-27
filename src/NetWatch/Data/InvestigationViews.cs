namespace NetWatch.Data;

internal record TimelineBucket(long Sent,long Received,int Count);
internal record TimelineSeries(TimelineBucket[] Bins,int[] Intervals,double MaxSeconds)
{
    internal static TimelineSeries From(IEnumerable<ExploreRow> items,long from,long to,int columns=96)
    {
        if(from>=to || columns is <1 or >1000)throw new ArgumentOutOfRangeException();
        var rows=items.Where(x=>x.Time>=from && x.Time<=to).OrderBy(x=>x.Time).ToArray();
        var bins=Enumerable.Range(0,columns).Select(_=>new TimelineBucket(0,0,0)).ToArray();
        foreach(var row in rows)
        {
            int k=Math.Min(columns-1,(int)((row.Time-from)/(double)(to-from)*columns));
            var b=bins[k];
            bins[k]=new(b.Sent+(row.Sent??0),b.Received+(row.Received??0),b.Count+1);
        }
        var diffs=rows.Zip(rows.Skip(1),(a,b)=>(b.Time-a.Time)/1000d).ToArray();
        var max=diffs.DefaultIfEmpty().Max();
        var intervals=new int[20];
        foreach(var gap in diffs)intervals[max==0?0:Math.Min(19,(int)(gap/max*20))]++;
        return new(bins,intervals,max);
    }
}

internal static class GraphLayout
{
    // Weighted bipartite graph. Each expansion prioritizes an endpoint and
    // adjacent vertices before filling the remaining budget with busy peers.
    internal static List<LinkStat> Top(IReadOnlyList<LinkStat> edges,int maximum,string? focus=null)
    {
        maximum=Math.Clamp(maximum,2,300);
        var sorted=edges.OrderByDescending(e=>e.Bytes).ToArray();
        var vertices=new HashSet<string>();
        var neighbours=sorted.Where(e=>focus!=null && (e.Image==focus || e.Destination==focus))
            .SelectMany(e=>new[]{e.Image,e.Destination}).ToHashSet();
        foreach(var edge in sorted.OrderBy(e=>focus==null?0:e.Image==focus || e.Destination==focus?0:
            neighbours.Contains(e.Image)||neighbours.Contains(e.Destination)?1:2))
        {
            int required=(vertices.Contains(edge.Image)?0:1)+(vertices.Contains(edge.Destination)?0:1);
            if(vertices.Count+required>maximum)continue;
            vertices.Add(edge.Image);vertices.Add(edge.Destination);
            if(vertices.Count==maximum)break;
        }
        return sorted.Where(x=>vertices.Contains(x.Image) && vertices.Contains(x.Destination)).ToList();
    }
}
