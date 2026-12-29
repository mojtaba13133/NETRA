using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Alerts;

internal record TrustDecision(string Image,string Destination,string Decision,string? Entry=null,
    string? Hash=null,long? Expires=null,string Note="",long Id=0,string? Detector=null)
{
    internal static string VendorScope(string image,string host) => "vendor|" + image + "|" + host;
    public string Scope=>Entry == VendorServices.Switch ? VendorScope(Image,Destination) : (Hash!=null?"sha256:"+Hash.ToUpperInvariant():Image)+"|"+Destination;
    public string Summary=>$"{Decision}  ·  {Destination}  ·  {Hash??Image}  ·  "+
        (Expires.HasValue?DateTimeOffset.FromUnixTimeMilliseconds(Expires.Value).LocalDateTime.ToShortDateString():"No expiry");
    internal void Validate()
    {
        bool vendor = Entry == VendorServices.Switch;
        if(string.IsNullOrWhiteSpace(Image) || !(Image.Contains('#') || vendor && Image == VendorServices.AllApps) ||
           string.IsNullOrWhiteSpace(Destination) ||
           vendor && (Hash != null || Detector != null || Decision == "blocked" ||
               Uri.CheckHostName(Destination) != UriHostNameType.Dns || VendorServices.Host(Destination) != Destination) ||
           Decision is not ("trusted" or "investigate" or "blocked") ||
           Hash!=null && (Hash.Length!=64 || !Hash.All(Uri.IsHexDigit)) || Expires is <0 or >253402300799999)
            throw new InvalidDataException("Invalid trust decision. A specific image and destination are required.");
    }
}
internal record TrustResult(string Action="None",string DecisionId="",double Factor=1,CatalogEntry? Entry=null,bool Abused=false);

internal sealed class TrustService(Database db,Func<DetectorSettings> settings)
{
    readonly Lazy<Catalog> bundled=new(()=>Catalog.Load(db));
    Catalog? imported;
    internal Catalog Active=>imported??bundled.Value;
    internal void ImportCatalog(string folder)=>imported=Catalog.FromFolder(folder,db);
    internal static readonly JsonSerializerOptions Format=new(){WriteIndented=true,PropertyNameCaseInsensitive=true};
    internal static void Save(SqliteConnection c,TrustDecision d,long now,string source)
    {
        d.Validate();
        if (d.Entry == VendorServices.Switch)
            c.Exec("UPDATE trust_decisions SET revoked_ms=$p0 WHERE scope=$p1 AND revoked_ms IS NULL",now,d.Scope);
        c.Exec("""
            INSERT INTO trust_decisions(ts_ms,source,catalog_entry_id,process_constraint_json,dest_match_json,decision,expires_ms,note,scope)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8)
            """,now,source,d.Entry,JsonSerializer.Serialize(new{d.Image,d.Hash,d.Detector}),JsonSerializer.Serialize(new{d.Destination}),
            d.Decision,d.Expires,d.Note,d.Scope);
        Database.Audit(c,"trust · "+source,null,d);
    }
    internal void SaveAll(IEnumerable<TrustDecision> choices,string source,long now)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        foreach(var d in choices)Save(c,d,now,source);
        tx.Commit();
    }
    internal void Revoke(long id,long now)
    {
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        if(c.Exec("UPDATE trust_decisions SET revoked_ms=$p0 WHERE id=$p1 AND revoked_ms IS NULL",now,id)>0)
            Database.Audit(c,"revoke trust decision",id,null);
        tx.Commit();
    }
    internal TrustDecision[] Profile(long now)
    {
        using var c=db.Open();
        using var q=c.Query("""
            SELECT id,json_extract(process_constraint_json,'$.Image'),json_extract(dest_match_json,'$.Destination'),
              decision,catalog_entry_id,json_extract(process_constraint_json,'$.Hash'),expires_ms,note,
              json_extract(process_constraint_json,'$.Detector')
            FROM trust_decisions WHERE revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>$p0) ORDER BY id
            """,now);
        using var r=q.ExecuteReader();
        var result=new List<TrustDecision>();
        while(r.Read()) result.Add(new(r.GetString(1),r.GetString(2),r.GetString(3),r[4] as string,r[5] as string,
            r.IsDBNull(6)?null:r.GetInt64(6),r.GetString(7),r.GetInt64(0),r[8] as string));
        return result.ToArray();
    }
    internal TrustResult Evaluate(SqliteConnection c,Signal s,TrustDecision? preview=null)
    {
        var o=settings();
        if(s.Destination==null)return new();
        var observation=s.Evidence["observation_ms"]?.GetValue<long>()??s.TimeMs;
        var e=o.TrustCatalog?Active.Match(c,s with{TimeMs=observation},o.DnsProofMinutes):null;
        bool valid=e is {Tenancy:not "dual_use"} && e.Accepts(s.Process);
        string host = VendorServices.Host(s.ObservedDomain ?? "");
        bool official = e != null && VendorServices.Official(e, host);
        bool abused=e?.Tenancy=="multi_tenant" && !valid && !official;
        var none=new TrustResult(Entry:e,Abused:abused);
        if(s.Ioc || s.Detector is "R-MASQ" or "DROP" || EvidencePolicy.External(s,o))return none;
        string? selected=preview?.Decision,entry=preview?.Entry;
        string id="preview";
        if(preview==null && o.ApplyDecisions)
        {
            using var q=c.Query("""
                SELECT id,decision,catalog_entry_id FROM trust_decisions
                WHERE scope IN ($p0,$p1,$p2) AND ts_ms<=$p3 AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>$p3)
                AND (json_extract(process_constraint_json,'$.Detector') IS NULL OR json_extract(process_constraint_json,'$.Detector')=$p4)
                ORDER BY ts_ms DESC,id DESC LIMIT 1
                """,s.Process.ImageKey+"|"+s.Destination,s.Process.ImageKey+"|"+s.ObservedDomain,
                "sha256:"+s.Process.Sha256?.ToUpperInvariant()+"|"+(s.ObservedDomain??s.Destination),s.TimeMs,s.Detector);
            using var r=q.ExecuteReader();
            if(r.Read()){id=r.GetInt64(0).ToString();selected=r.GetString(1);entry=r[2] as string;}
        }
        if(selected is "investigate" or "blocked")return none;
        if (e != null && VendorServices.Matches(e.Match, host))
        {
            string image = official ? VendorServices.AllApps : s.Process.ImageKey;
            string scope = TrustDecision.VendorScope(image,host);
            bool quiet = official;
            string preference = "host:" + host;
            if (o.ApplyDecisions)
            {
                using var query = c.Query("""
                    SELECT id,decision FROM trust_decisions WHERE scope=$p0 AND ts_ms<=$p1
                      AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>$p1)
                    ORDER BY ts_ms DESC,id DESC LIMIT 1
                    """,scope,s.TimeMs);
                using var reader = query.ExecuteReader();
                if (reader.Read())
                {
                    if (reader.GetString(1) != "trusted") return none;
                    quiet = true;
                    preference = reader.GetInt64(0).ToString();
                }
            }
            if (quiet && (VendorServices.Weak(s) || s.Detector == "abused_service"))
                return new("Skip",preference,0,e,abused);
        }
        if(selected=="trusted" && entry==null)return new("Skip",id,0,e);
        if(!valid || entry!=null && e!.Id!=entry)return none;
        if(c.Number("SELECT needs_review FROM seen_pairs WHERE image_key=$p0 AND dest_key=$p1",s.Process.ImageKey,s.Destination)>0)
            return none;
        if(selected==null)id="catalog:"+e!.Id;
        if(VendorServices.Weak(s))
            return new("Skip",id,0,e);
        return e!.Tenancy=="single_vendor" && s.Family=="behaviour"
            ? new("Scale",id,Math.Clamp(o.TrustBehaviourPercent,1,100)/100d,e):none;
    }
    internal static void Count(SqliteConnection c,Signal signal,string decision)
        =>c.Exec("""
            INSERT INTO suppressed_log VALUES($p0,$p1,$p2,1) ON CONFLICT(day,detector,decision_id)
            DO UPDATE SET count=count+1
            """,EvidencePolicy.Day(signal.TimeMs),signal.Detector,decision);
}
