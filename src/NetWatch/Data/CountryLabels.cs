using System.Text.Json;

namespace NetWatch.Data;

// Natural Earth country label positions. These are never written back to ip_info.
internal static class CountryLabels
{
    internal record Label(double Lat,double Lon,string En,string Fa,string Ar);
    static readonly Lazy<Dictionary<string,Label>> Lookup=new(Load);
    static Dictionary<string,Label> Load()
    {
        using var stream=typeof(CountryLabels).Assembly.GetManifestResourceStream("NetWatch.countries")!;
        using var doc=JsonDocument.Parse(stream);
        Dictionary<string,Label> values=new(StringComparer.OrdinalIgnoreCase);
        foreach(var p in doc.RootElement.EnumerateObject())
        {
            var a=p.Value;
            var en=a[2].GetString()??p.Name;
            var item=new Label(a[0].GetDouble(),a[1].GetDouble(),en,a[3].GetString()??en,a[4].GetString()??en);
            values[p.Name]=values[en]=item;
        }
        foreach(var (alias,code) in new[]{("United States","US"),("USA","US"),("UK","GB"),("Czech Republic","CZ"),("Türkiye","TR")})
            if(values.TryGetValue(code,out var label))values[alias]=label;
        return values;
    }
    internal static Label? Get(string? name)=>name==null?null:Lookup.Value.GetValueOrDefault(name);
    internal static LinkStat Position(LinkStat row,string? code)
    {
        if(row.Lat is >=-90 and <=90 && row.Lon is >=-180 and <=180)return row;
        var pos=Get(code)??Get(row.Country);
        return pos==null?row with{Lat=null,Lon=null}:row with{Lat=pos.Lat,Lon=pos.Lon,Approximate=true};
    }
}
