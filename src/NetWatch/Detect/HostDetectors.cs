using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetWatch.Detect;

internal static class Sources
{
    internal const string Masq="https://attack.mitre.org/detectionstrategies/DET0347/";
    internal const string Car="https://car.mitre.org/analytics/CAR-2021-04-001/";
    internal const string Rarity="https://research.splunk.com/removed/2820f032-19eb-497e-8642-25b04a880359/";
    internal const string Network="https://attack.mitre.org/detectionstrategies/DET0444/";
    internal static Signal WithSources(this Signal s,string[] attack,string[] references)
    {
        s.Evidence["attack_ids"]=JsonSerializer.SerializeToNode(attack);
        s.Evidence["references"]=JsonSerializer.SerializeToNode(references);
        return s;
    }
}

internal sealed class ProcessRules : IStreamingDetector
{
    public string Id=>"process_rules";
    public string[] AttackIds=>_rules.SelectMany(x=>x.attack_ids).Distinct().ToArray();
    public string[] References=>[Sources.Car,Sources.Masq,Sources.Rarity,Sources.Network];
    internal record Rule(string id,string condition,int weight,string description,string[] attack_ids);
    private readonly Rule[] _rules;
    internal IEnumerable<string> DefaultWeights=>_rules.Select(r=>$"{r.id} {r.weight}");
    private readonly string[] _never;
    private readonly Dictionary<string,string[]> _core,_tiers;
    private readonly Func<DetectorSettings> _settings;
    public ProcessRules(Func<DetectorSettings> settings)
    {
        _settings=settings;
        static T Load<T>(string name)=>JsonSerializer.Deserialize<T>(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory,"rules",name+".json"))) ?? throw new InvalidDataException(name);
        _rules=Load<Rule[]>("process_rules");
        _never=Load<string[]>("never_network");
        _core=Load<Dictionary<string,string[]>>("core_paths");
        _tiers=Load<Dictionary<string,string[]>>("lolbins");
        if(_rules.Any(r=>r==null || string.IsNullOrEmpty(r.id) || r.attack_ids==null || r.weight is <0 or >100)
            || _core.Values.Any(d=>d==null) || _tiers.Values.Any(t=>t==null))
            throw new InvalidDataException("Invalid process rule configuration.");
    }

    internal static bool Writable(string path)
    {
        string p=path.ToLowerInvariant();
        var temp=Path.GetTempPath();
        return p.StartsWith(temp,StringComparison.OrdinalIgnoreCase) || new[]{@"\temp\",@"\downloads\",@"\appdata\roaming\",@"\users\public\",@"\$recycle.bin\",@"\windows\tasks\"}
            .Any(p.Contains) || (p.Contains(@"\programdata\") && !p.Contains(@"\programdata\microsoft\"));
    }
    internal static bool NewFile(FlowEvent f,DetectorSettings o)
    {
        long written=Math.Max(f.Process.FileCreatedMs,f.Process.FileModifiedMs);
        return written>0 && written<=f.TimeMs && f.TimeMs-written<o.NewFileHours*3600000L;
    }
    private static bool Near(string a,string b,int distance)
    {
        if(a.Length==0 || Math.Abs(a.Length-b.Length)>distance || a.Length>64 || b.Length>64)return false;
        int[] row=Enumerable.Range(0,b.Length+1).ToArray();
        for(int i=1;i<=a.Length;i++)
        {
            int old=row[0];row[0]=i;
            for(int j=1;j<=b.Length;j++)
            {
                int prev=row[j];
                row[j]=Math.Min(old+(a[i-1]==b[j-1]?0:1),Math.Min(row[j-1],prev)+1);
                old=prev;
            }
        }
        return row[^1]<=distance;
    }
    private bool Masquerade(ProcessContext p,string name,int distance)
    {
        if(!_core.TryGetValue(name,out var dirs))return _core.Keys.Any(k=>Near(name,k,distance));
        string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if(Path.IsPathFullyQualified(p.Path) && !dirs.Any(d=>Path.Combine(win,d,name+".exe").Equals(p.Path,StringComparison.OrdinalIgnoreCase)))return true;
        return name=="svchost" && ((p.Parent!=null && !p.ParentUnverified && Stem(p.Parent)!="services") ||
            (!string.IsNullOrWhiteSpace(p.CommandLine) && !Regex.IsMatch(p.CommandLine,@"(?i)(^|\s)-k(\s|$)")));
    }
    internal static string Stem(string? path)=>Path.GetFileNameWithoutExtension(path??"").ToLowerInvariant();
    public IEnumerable<Signal> Evaluate(FlowEvent f)
    {
        var o=_settings();
        if(f.ClosureOnly || !o.ProcessRules || f.Internal || f.Process.Path.Length==0)yield break;
        var p=f.Process;
        string name=Stem(p.Path),cmd=p.CommandLine??"";
        var tier=_tiers.FirstOrDefault(x=>x.Value.Contains(name)).Key;
        if(name=="dllhost" && (cmd.Length==0 || Regex.IsMatch(cmd.Trim(),@"\.exe""?\s+\S",RegexOptions.IgnoreCase)))tier=null;
        bool renamed=new[]{p.OriginalFilename,p.InternalName}.Select(Stem).Any(n=>n!=name &&
            (_core.ContainsKey(n) || _tiers.Values.Any(t=>t.Contains(n)) || _never.Contains(n)));
        bool invalid=p.Signature is "Invalid" or "Revoked" or "Expired";
        bool vendor=p.Signature=="Valid" && p.Signer!=null && !p.Signer.Contains("Microsoft",StringComparison.OrdinalIgnoreCase)
            && p.Path.Contains(@"\Program Files\",StringComparison.OrdinalIgnoreCase);
        foreach(var rule in _rules)
        {
            if(rule.weight<=0 || o.DisabledRules.Contains(rule.id))continue;
            int w=o.Weights.GetValueOrDefault(rule.id,rule.weight);
            bool match=rule.condition switch
            {
                "PATH"=>Writable(p.Path),
                "UNSIGNED"=>p.Signature=="Unsigned" || invalid,
                "MASQ"=>Masquerade(p,name,o.NameDistance),
                "ORIGNAME"=>renamed,
                "LOLBIN-A"=>tier=="A",
                "LOLBIN-B"=>tier=="B",
                "LOLBIN-C"=>tier=="C",
                "LOLBIN-CMD"=>tier!=null && new[]{"http","-enc","-nop","-w hidden","urlcache","-decode","FromBase64String","DownloadString","/i:http"}
                    .Any(x=>cmd.Contains(x,StringComparison.OrdinalIgnoreCase)),
                "PARENT"=>!p.ParentUnverified && Stem(p.Parent) is ("winword" or "excel" or "outlook" or "powerpnt" or "acrord32" or "acrobat" or "chrome" or "msedge" or "firefox")
                    && name is ("cmd" or "powershell" or "wscript" or "mshta"),
                "NEVERNET"=>_never.Contains(name),
                "NEWFILE"=>f.Facts.FirstImage && NewFile(f,o),
                "MOTW"=>p.Zone is 3 or 4 && p.Signature=="Unsigned",
                _=>false
            };
            if(!match)continue;
            if(rule.condition=="UNSIGNED" && invalid)w=o.Weight("invalid");
            if(rule.condition=="MASQ" && vendor)w=o.Weight("vendor");
            if(rule.condition is "LOLBIN-B" or "LOLBIN-C" && (f.Facts.NewPair || f.Facts.Days<o.RareDays))
                w+=o.Weight("rare_bonus");
            if(w<=0)continue;
            yield return Signal.From(f,rule.id,w,$"{rule.description} ({rule.id})",new(){
                ["path"]=p.Path,["signature"]=p.Signature,["parent"]=p.Parent,["original"]=p.OriginalFilename,
                ["verified_masquerade"]=rule.condition=="MASQ" && _core.TryGetValue(name,out var expected) &&
                    Path.IsPathFullyQualified(p.Path) && !expected.Any(d=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),d,name+".exe")
                        .Equals(p.Path,StringComparison.OrdinalIgnoreCase)) &&
                    (p.Signature is "Unsigned" or "Invalid" or "Revoked" ||
                     p.Signature=="Valid" && !string.IsNullOrEmpty(p.Signer) && !Alerts.CatalogEntry.CommonName(p.Signer).StartsWith("Microsoft ",StringComparison.OrdinalIgnoreCase)),
                ["prior_days"]=f.Facts.Days,["zone"]=p.Zone},baseline:rule.condition=="ORIGNAME")
                .WithSources(rule.attack_ids,References);
        }
    }
}

internal sealed class FirstSeenDetector(Func<DetectorSettings> settings) : IStreamingDetector
{
    public string Id=>"first_seen";
    public string[] AttackIds=>["T1071"];
    public string[] References=>[Sources.Network+"#AN1227"];
    public IEnumerable<Signal> Evaluate(FlowEvent f)
    {
        var o=settings();
        if(f.ClosureOnly || !o.Baseline || f.Internal)yield break;
        var p=f.Process;
        var facts=f.Facts;
        Signal Emit(string id,int weight,string reason,JsonObject evidence)=>Signal.From(f,id,weight,reason,evidence,true)
            .WithSources(AttackIds,References);
        if(facts.Changed || facts.LostSignature)
            yield return Emit("binary_changed",o.Weight(facts.LostSignature?"lost_signature":"changed"),
                facts.LostSignature?"Previously signed image is unsigned":"Image identity at this path changed",new(){["hash"]=p.Sha256});
        if(facts.FirstImage && p.Signature=="Unsigned")
            yield return Emit("unsigned_first",o.Weight("unsigned_first"),"First network activity by unsigned image",new(){["path"]=p.Path});
        if(!facts.NewPair || o.FrequentApps.Contains(ProcessRules.Stem(p.Path),StringComparer.OrdinalIgnoreCase))yield break;
        List<string> factors=["first_seen"];
        // Do not reward the same fact twice when the process rules already emit it.
        bool Separate(string id)=>o.ProcessRules && !o.DisabledRules.Contains(id,StringComparer.OrdinalIgnoreCase);
        if(p.Signature=="Unsigned" && !Separate("R-UNSIGNED"))factors.Add("unsigned");
        if(ProcessRules.Writable(p.Path) && !Separate("R-PATH"))factors.Add("writable");
        if(string.IsNullOrEmpty(f.Domain))factors.Add("bare_ip");
        if(facts.NewHost)factors.Add("first_host");
        if(facts.NewCountry)factors.Add("country");
        if(Regex.IsMatch(f.Owner??"","hosting|vps|cloud",RegexOptions.IgnoreCase))factors.Add("hosting");
        if(ProcessRules.NewFile(f,o) && !(facts.FirstImage && Separate("R-NEWFILE")))factors.Add("new_image");
        yield return Emit(Id,factors.Sum(o.Weight),"New application and destination pair",new(){
            ["factors"]=JsonSerializer.SerializeToNode(factors),["destination"]=f.Destination});
    }
}


internal sealed class SharedService : ISourcedDetector
{
    public string[] AttackIds=>["T1102","T1567"];
    public string[] References=>["https://attack.mitre.org/techniques/T1102/","https://attack.mitre.org/detectionstrategies/DET0425/"];
    internal static Signal SignalFor(FlowEvent flow,DetectorSettings o)
    {
        var source=new SharedService();
        return Signal.From(flow,"abused_service",o.AbusedServiceWeight,"Shared service outside the expected signed program",
            new(){["signature"]=flow.Process.Signature,["path"]=flow.Process.Path}).WithSources(source.AttackIds,source.References);
    }
}
