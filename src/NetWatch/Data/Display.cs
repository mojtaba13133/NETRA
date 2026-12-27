using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace NetWatch.Data;

public sealed partial class Database
{
    internal volatile bool HideIran;
    // Private to this connection. Collection, analysis and rule expiry always
    // use the base tables, so toggling the display filter is lossless.
    internal SqliteConnection Display()
    {
        if(!HideIran)return Open();
        var c=Connect(true);
        try
        {
            var ranges=RegionRanges.Current;
            var cf=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using(var q=c.Query("""
                SELECT ip FROM ip_network WHERE asn=13335
                UNION SELECT ip FROM ip_info WHERE instr(lower(org),'cloudflare')>0 OR instr(lower(whois_org),'cloudflare')>0
                """))
            using(var r=q.ExecuteReader())while(r.Read())cf.Add(r.GetString(0));
            bool Hidden(string? ip)=>ranges.Hidden(ip) && !cf.Contains(ip!) &&
                !(IPAddress.TryParse(ip,out var mapped) && mapped.IsIPv4MappedToIPv6 && cf.Contains(mapped.MapToIPv4().ToString()));
            c.CreateFunction<string?,bool>("nw_ir",Hidden,true);
            c.CreateFunction<string?,string?>("nw_answers",json=>{
                if(string.IsNullOrEmpty(json) || json=="[]")return "[]";
                try
                {
                    var all=JsonSerializer.Deserialize<string[]>(json)??[];
                    if(!all.Any(Hidden))return json;
                    var visible=all.Where(x=>!Hidden(x)).ToArray();
                    return visible.Any(x=>IPAddress.TryParse(x,out _))?JsonSerializer.Serialize(visible):null;
                }
                catch(JsonException){return "[]";}
            },true);
            // Without a direct address, hide a name only if all known
            // destinations for that name are hidden. Never infer from a TLD.
            string Visible(string name)=>$"""
                nw_ir({name})=0 AND CASE
                    WHEN EXISTS(SELECT 1 FROM main.samples z WHERE z.domain=rtrim({name},'.') COLLATE NOCASE)
                    THEN EXISTS(SELECT 1 FROM main.samples z WHERE z.domain=rtrim({name},'.') COLLATE NOCASE AND nw_ir(z.remote_ip)=0)
                    ELSE rtrim({name},'.') COLLATE NOCASE NOT IN (SELECT host FROM hidden_dns_names) END
                """;
            c.Exec($"""
                PRAGMA temp_store=MEMORY;
                -- Resolve each distinct answer set once. A correlated lookup here
                -- rescans a busy hostname thousands of times on the search page.
                CREATE TEMP VIEW hidden_dns_names AS
                    SELECT host FROM (
                        SELECT DISTINCT rtrim(qname,'.') COLLATE NOCASE host,answers
                        FROM main.dns_events WHERE qname IS NOT NULL AND answers<>'[]' AND answers<>''
                    ) GROUP BY host COLLATE NOCASE HAVING max(nw_answers(answers) IS NOT NULL)=0;
                CREATE TEMP VIEW samples AS SELECT * FROM main.samples WHERE nw_ir(remote_ip)=0;
                CREATE TEMP VIEW connections AS SELECT * FROM main.connections WHERE nw_ir(remote_ip)=0;
                CREATE TEMP VIEW flow_events AS SELECT * FROM main.flow_events WHERE nw_ir(remote_ip)=0;
                CREATE TEMP VIEW traffic_minutes AS SELECT * FROM main.traffic_minutes WHERE nw_ir(ip)=0;
                CREATE TEMP VIEW tls_fingerprints AS SELECT * FROM main.tls_fingerprints WHERE nw_ir(remote_ip)=0;
                CREATE TEMP VIEW image_fingerprints AS
                    WITH observations AS MATERIALIZED (
                        SELECT image_key,observed_ms,ja3,ja3s,ja4,server_hash,
                            CASE WHEN json_valid(certificate_json) THEN json_extract(certificate_json,'$.Sha256') END cert
                        FROM tls_fingerprints
                    ), values_by_type AS (
                        SELECT image_key,observed_ms,'JA3' kind,ja3 value FROM observations WHERE ja3 IS NOT NULL
                        UNION ALL SELECT image_key,observed_ms,'JA4',ja4 FROM observations WHERE ja4 IS NOT NULL
                        UNION ALL SELECT image_key,observed_ms,'JA3S',ja3s FROM observations WHERE ja3s IS NOT NULL
                        UNION ALL SELECT image_key,observed_ms,'Server',server_hash FROM observations WHERE server_hash IS NOT NULL
                        UNION ALL SELECT image_key,observed_ms,'Certificate',cert FROM observations WHERE cert IS NOT NULL
                    )
                    SELECT image_key,kind,value,min(observed_ms) first_ms,max(observed_ms) last_ms,count(*) observations
                    FROM values_by_type GROUP BY image_key,kind,value;
                CREATE TEMP VIEW dns_events AS SELECT id,ts_ms,image_key,qname,qtype,rcode,nw_answers(answers) answers,
                    ttl,body,process_instance_id,registered_domain,query_status,query_options,source_event FROM main.dns_events d
                    WHERE nw_answers(answers) IS NOT NULL AND (coalesce(answers,'[]')<>'[]' OR ({Visible("d.qname")}));
                CREATE TEMP VIEW alerts AS SELECT * FROM main.alerts a
                    WHERE CASE WHEN coalesce(dest_ip,'')<>'' THEN nw_ir(dest_ip)=0
                    WHEN coalesce(dest_domain,dest_key,'')='' THEN 1 ELSE ({Visible("coalesce(a.dest_domain,a.dest_key)")}) END;
                CREATE TEMP VIEW malicious_log AS SELECT * FROM main.malicious_log m WHERE {Visible("m.dest")};
                CREATE TEMP VIEW vt_whitelist AS SELECT * FROM main.vt_whitelist w WHERE {Visible("w.dest")};
                CREATE TEMP VIEW vt_info AS SELECT * FROM main.vt_info v WHERE {Visible("v.item")};
                PRAGMA query_only=ON;
                """);
            return c;
        }
        catch{c.Dispose();throw;}
    }

    internal bool Visible(Alerts.AlertRecord alert)
    {
        if(!HideIran)return true;
        if(!string.IsNullOrWhiteSpace(alert.Ip) && !RegionRanges.Current.Hidden(alert.Ip))return true;
        using var c=Display();
        return c.Number("SELECT EXISTS(SELECT 1 FROM alerts WHERE id=$p0)",alert.Id)!=0;
    }
}
