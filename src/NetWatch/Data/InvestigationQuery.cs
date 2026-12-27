using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

namespace NetWatch.Data;

// Parsing is independent of the database. Only identifiers and operators from
// the grammar can enter the SQL. Every user value is bound, including patterns.
internal sealed record SearchTerm(string Field,string Op,object Value);
internal sealed record InvestigationQuery(List<SearchTerm> Terms)
{
    internal static string Quote(string value)=>"\""+value.Replace("\"","\"\"")+"\"";
    internal static InvestigationQuery Parse(string input)
    {
        if(input.Length>2000)throw new FormatException("Search is limited to 2,000 characters.");
        var terms=new List<SearchTerm>();
        foreach(string word in Split(input))
        {
            if(terms.Count>=24)throw new FormatException("Use at most 24 filters.");
            int colon=word.IndexOf(':');
            string field=colon<0?"text":word[..colon].ToLowerInvariant();
            string value=word[(colon+1)..];
            if(value.Length==0)throw new FormatException($"Enter a value for {field}.");
            switch(field)
            {
                case "type":case "text":case "proc":case "dest":case "domain":case "signer":
                case "ja3":case "ja3s":case "ja4":case "sni":case "server":case "detected":
                case "hash":case "ip":case "proto":case "country":case "image":case "key":case "asn":
                    terms.Add(new(field,"match",value));break;
                case "internal":
                    if(!bool.TryParse(value,out bool local))throw new FormatException("Use internal:true or internal:false.");
                    terms.Add(new(field,"=",local?1:0));break;
                case "dns":
                    if(!value.StartsWith("qname~",StringComparison.OrdinalIgnoreCase) || value.Length is <7 or >262)
                        throw new FormatException("Use dns:qname~\"pattern\" with a maximum of 256 characters.");
                    try
                    {
                        var pattern=new Regex(value[6..],RegexOptions.IgnoreCase|RegexOptions.CultureInvariant|
                            RegexOptions.NonBacktracking,TimeSpan.FromMilliseconds(50));
                        terms.Add(new(field,"regex",pattern));
                    }
                    catch(Exception ex) when(ex is ArgumentException or NotSupportedException)
                    {throw new FormatException("Invalid or unsupported DNS pattern.");}
                    break;
                case "sent":case "received":case "recv":case "port":case "score":case "pid":case "created":
                    var m=Regex.Match(value,@"^(>=|<=|>|<|=)?(\d+(?:\.\d+)?)([kmg]i?b|b)?$",RegexOptions.IgnoreCase);
                    if(!m.Success || !decimal.TryParse(m.Groups[2].Value,NumberStyles.AllowDecimalPoint,CultureInfo.InvariantCulture,out var number))
                        throw new FormatException($"Invalid number for {field}.");
                    var unit=m.Groups[3].Value.ToLowerInvariant();
                    if(unit!="" && field is not ("sent" or "received" or "recv"))throw new FormatException("Units apply only to byte counts.");
                    long factor=unit.FirstOrDefault() switch{'k'=>1024,'m'=>1048576,'g'=>1073741824,_=>1};
                    if(number>long.MaxValue/(decimal)factor || number*factor%1!=0 && unit=="")throw new FormatException("Invalid number.");
                    terms.Add(new(field,m.Groups[1].Success?m.Groups[1].Value:"=",(long)(number*factor)));break;
                default:throw new FormatException($"Unknown filter {field}.");
            }
        }
        return new(terms);
    }
    static IEnumerable<string> Split(string input)
    {
        bool quoted=false;
        var word=new StringBuilder();
        for(int i=0;i<input.Length;i++)
        {
            char ch=input[i];
            if(ch=='"')
            {
                if(quoted && i+1<input.Length && input[i+1]=='"'){word.Append('"');i++;}
                else quoted=!quoted;
            }
            else if(char.IsWhiteSpace(ch) && !quoted)
            {
                if(word.Length>0){yield return word.ToString();word.Clear();}
            }
            else word.Append(ch);
        }
        if(quoted)throw new FormatException("Close the quoted string.");
        if(word.Length>0)yield return word.ToString();
    }

    internal string Bind(SqliteConnection c,List<object?> parameters,bool flows)
    {
        string Add(object value)
        {
            string key="$p"+parameters.Count;
            parameters.Add(value);
            return key;
        }
        bool mixed=Terms.Any(t=>t.Field is "sent" or "received" or "recv" or "port") ||
            Terms.Any(t=>t.Field=="type" && string.Equals(t.Value.ToString(),"flow",StringComparison.OrdinalIgnoreCase));
        List<string> predicates=[];
        var patterns=new List<Regex>();
        foreach(var term in Terms)
        {
            if(term.Op=="regex")
            {
                patterns.Add((Regex)term.Value);
                var index=Add(patterns.Count-1);
                predicates.Add(flows||mixed?$"""
                    (kind='Flow' AND EXISTS(SELECT 1 FROM dns_events z WHERE z.image_key=e.image AND z.registered_domain=e.destination
                    AND z.ts_ms BETWEEN $p0 AND $p1 AND nw_regex({index},z.qname)))
                    """:$"(kind='DNS' AND nw_regex({index},host))");
                continue;
            }
            if(term.Op!="match")
            {
                string column=term.Field switch{"port"=>"port","score"=>"risk","internal"=>"local","sent"=>"sent",
                    "pid"=>"pid","created"=>"created",_=>"received"};
                predicates.Add(column+term.Op+Add(term.Value));
                continue;
            }
            string text=(string)term.Value;
            if(term.Field=="country" && text.Equals("unknown",StringComparison.OrdinalIgnoreCase))
            {
                predicates.Add("(country IS NULL OR country='Unknown' COLLATE NOCASE)");
                continue;
            }
            bool fuzzy=term.Field is "proc" or "signer" or "text" or "country";
            if(fuzzy && !text.Contains('*'))text="*"+text+"*";
            string pattern=text.Replace("\\","\\\\").Replace("%","\\%").Replace("_","\\_").Replace("*","%");
            var p=Add(pattern);
            string Like(string column)=>column+" LIKE "+p+" ESCAPE '\\'";
            string[] columns=term.Field switch
            {
                "ja3"=>["ja3"],"ja3s"=>["ja3s"],"ja4"=>["ja4"],"sni"=>["sni"],"server"=>["server_hash"],
                "detected"=>["sniffed"],"proc"=>["path"],"image"=>["image"],"hash"=>["sha"],"key"=>["destination"],
                "dest"=>["ip","host","destination"],"domain"=>["host"],"ip"=>["ip"],
                "signer"=>["signer","signature"],"type"=>["kind"],"proto"=>["protocol"],
                "country"=>["country"],"asn"=>["CAST(asn AS TEXT)"],
                _=>["path","host","ip","details","sha","signer","country","protocol","ja3","ja3s","ja4","sni","sniffed"]
            };
            predicates.Add("("+string.Join(" OR ",columns.Select(Like))+")");
        }
        if(patterns.Count>0)c.CreateFunction<int,string?,bool>("nw_regex",(i,name)=>
            name!=null && patterns[i].IsMatch(name),isDeterministic:true);
        return predicates.Count==0?"1":string.Join(" AND ",predicates);
    }
}
