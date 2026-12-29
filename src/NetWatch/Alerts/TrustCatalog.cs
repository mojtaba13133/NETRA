using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Net;
using Microsoft.Data.Sqlite;
using NetWatch.Detect;
using NetWatch.Data;

namespace NetWatch.Alerts;

internal record Endpoint(string[] Domains,string[] Suffixes,string[] Cidrs,int[] Ports);
internal record Identity(string[] Signers,string[] PathPrefixes,string[] Names);
internal record CatalogEntry(string Id,string Vendor,string Category,string Tenancy,string AbuseRisk,
    Endpoint Match,Identity Process,string Source,string Checked)
{
    internal static string CommonName(string? signer)
    {
        if(string.IsNullOrEmpty(signer))return "";
        // Only accept the leading CN. Never search free text inside the subject.
        if(!signer.StartsWith("CN=",StringComparison.OrdinalIgnoreCase))return signer;
        var cn=signer[3..];
        if(!cn.StartsWith('"'))return cn.Split(',')[0].Trim();
        int end=cn.IndexOf('"',1);
        return end>0?cn[1..end]:"";
    }
    internal bool Accepts(ProcessContext p)
    {
        if(p.Signature!="Valid" || string.IsNullOrWhiteSpace(p.Signer) || ProcessRules.Writable(p.Path) ||
           !Path.IsPathFullyQualified(p.Path) || p.Path.Contains("..") || p.Path.Contains('/') ||
           !Process.Signers.Contains(CommonName(p.Signer),StringComparer.OrdinalIgnoreCase) ||
           !Process.Names.Contains(p.Name,StringComparer.OrdinalIgnoreCase))return false;
        return Process.PathPrefixes.Any(x=>p.Path.StartsWith(x,StringComparison.OrdinalIgnoreCase));
    }
}

internal record Catalog(int Version,CatalogEntry[] Entries)
{
    const string PublicKey="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIpLVRJAsmi3t2jTqe2nIAOOJ5KJugUNt38BUTKqLCxWe2ubPdVD3Bz73cnDL18junGskbJqd5xM73CybGUO+3w==";
    public static Catalog Verify(byte[] data,byte[] manifest,byte[] signature)
    {
        using var key=ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PublicKey),out _);
        if(!key.VerifyData(manifest,signature,HashAlgorithmName.SHA256))throw new InvalidDataException("Invalid catalog signature.");
        using var doc=JsonDocument.Parse(manifest);
        if(doc.RootElement.GetProperty("sha256").GetString()!=Convert.ToHexString(SHA256.HashData(data)))
            throw new InvalidDataException("Catalog checksum mismatch.");
        var catalog=JsonSerializer.Deserialize<Catalog>(data,new JsonSerializerOptions{PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower})!;
        if(catalog.Version!=doc.RootElement.GetProperty("version").GetInt32() || catalog.Version<1 ||
           catalog.Entries.Any(e=>!Uri.TryCreate(e.Source,UriKind.Absolute,out var uri) || uri.Scheme!="https" ||
             !DateOnly.TryParse(e.Checked,out _) || e.Tenancy is not ("single_vendor" or "multi_tenant" or "dual_use") ||
             e.Match.Cidrs.Length>0 && (e.Tenancy!="single_vendor" || e.Id!="ms-entra")))
            throw new InvalidDataException("Invalid catalog metadata.");
        return catalog;
    }
    internal static Catalog FromFolder(string dir,Database? update=null)
    {
        byte[] Read(string name)
        {
            var path=Path.Combine(dir,name);
            if(new FileInfo(path).Length>4_194_304)throw new InvalidDataException("Catalog file too large.");
            return File.ReadAllBytes(path);
        }
        var body=Read("catalog.json");
        var manifest=Read("manifest.json");
        var signature=Convert.FromBase64String(System.Text.Encoding.UTF8.GetString(Read("manifest.sig")));
        var valid=Verify(body,manifest,signature);
        if(update!=null)
        {
            using var c=update.Open();
            using var tx=c.BeginTransaction();
            if(valid.Version<c.Number("SELECT max(version) FROM trust_catalog") ||
               valid.Version<FromFolder(Path.Combine(AppContext.BaseDirectory,"trust")).Version)
                throw new InvalidDataException("Cannot roll back catalog.");
            c.Exec("INSERT OR REPLACE INTO trust_catalog VALUES($p0,$p1,$p2,$p3)",valid.Version,body,manifest,signature);
            Database.Audit(c,"import signed catalog",null,valid.Version);
            tx.Commit();
        }
        return valid;
    }
    internal static Catalog Load(Database db)
    {
        try
        {
            var builtin=FromFolder(Path.Combine(AppContext.BaseDirectory,"trust"));
            using var c=db.Open();
            using var q=c.Query("SELECT body,manifest,signature FROM trust_catalog WHERE version>$p0 ORDER BY version DESC LIMIT 1",builtin.Version);
            using var r=q.ExecuteReader();
            return r.Read()?Verify((byte[])r[0],(byte[])r[1],(byte[])r[2]):builtin;
        }
        catch(Exception ex)
        {
            db.Health("warning","Catalog unavailable · "+ex.GetType().Name);
            return new(0,[]);
        }
    }

    // A tenant or a child of a dual-use host must never inherit a rank discount.
    internal bool Restricted(string domain)=>VendorServices.Find(domain)?.Tenancy=="multi_tenant" || Entries.Any(e=>e.Tenancy is "multi_tenant" or "dual_use" &&
        e.Match.Domains.Concat(e.Match.Suffixes).Any(x=>domain.Equals(x,StringComparison.OrdinalIgnoreCase) ||
            domain.EndsWith("."+x,StringComparison.OrdinalIgnoreCase) || x.EndsWith("."+domain,StringComparison.OrdinalIgnoreCase)));

    internal bool SharedHost(string host)=>VendorServices.Find(host)?.Tenancy=="multi_tenant" || Entries.Any(e=>e.Tenancy=="multi_tenant" &&
        e.Match.Domains.Concat(e.Match.Suffixes).Any(x=>host.Equals(x,StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith("."+x,StringComparison.OrdinalIgnoreCase)));

    internal CatalogEntry? FindHost(string host) => Version == 0 ? null :
        Entries.FirstOrDefault(e => VendorServices.Matches(e.Match, host)) ?? VendorServices.Find(host);

    internal bool IsShared(string? domain)
    {
        if (Version == 0 || domain == null) return false;
        string host = VendorServices.Host(domain);
        return FindHost(host)
            is { Tenancy: "multi_tenant" } entry && !VendorServices.Official(entry, host);
    }

    // A cached IP→name mapping alone never establishes trust. Require the exact
    // process generation, an earlier successful query and this address in its answers.
    internal CatalogEntry? Match(SqliteConnection c,Signal s,int minutes)
    {
        if(Version==0 || s.Port==null || s.Ip==null)return null;
        var host=s.ObservedDomain?.TrimEnd('.').ToLowerInvariant();
        var entry = string.IsNullOrEmpty(host) ? null : FindHost(host);
        if (entry == null)
        {
            // An IP-only match may qualify a signed process under the original
            // catalog policy. It never grants destination-wide trust.
            if (!IPAddress.TryParse(s.Ip, out var ip)) return null;
            return Entries.FirstOrDefault(e => e.Match.Ports.Contains(s.Port.Value) &&
                e.Match.Cidrs.Any(n => IPNetwork.TryParse(n, out var range) && range.Contains(ip)));
        }
        if (!entry.Match.Ports.Contains(s.Port.Value)) return null;
        var p=s.Process;
        if(p.Pid<=0 || p.CreatedMs<=0 || p.CreatedMs>s.TimeMs)return null;
        return c.Number("""
            SELECT EXISTS(SELECT 1 FROM process_instances p JOIN dns_events d ON d.process_instance_id=p.id
              JOIN json_each(d.answers) a WHERE p.pid=$p0 AND p.create_time_ms=$p1 AND p.image_path=$p2
              AND d.qname=$p3 COLLATE NOCASE AND d.ts_ms BETWEEN $p4 AND $p5
              AND coalesce(d.query_status,0)=0 AND coalesce(d.rcode,'') IN ('NOERROR','0','') AND a.value=$p6)
            """,p.Pid,p.CreatedMs,p.Path,host,Math.Max(p.CreatedMs,s.TimeMs-minutes*60000L),s.TimeMs,s.Ip)>0?entry:null;
    }
}
