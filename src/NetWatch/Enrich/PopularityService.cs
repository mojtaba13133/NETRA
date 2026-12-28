using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using NetWatch.Data;

namespace NetWatch.Enrich;

internal record PopularityMeta(long Checked,string Id,int Rows,string? Modified,int Limit);
internal sealed class PopularityService(Database db)
{
    const int Cap=50_000_000;
    const string Url="https://tranco-list.eu/top-1m.csv.zip";
    static readonly HttpClient Client=new();
    readonly SemaphoreSlim writer=new(1);
    long generation, next;
    internal long Generation=>Interlocked.Read(ref generation);

    internal PopularityMeta? Metadata()
    {
        using var c=db.Open();
        using var q=c.Query("SELECT downloaded_ms,list_id,rows,modified,requested FROM popularity_meta LIMIT 1");
        using var r=q.ExecuteReader();
        return r.Read()?new(r.GetInt64(0),r.GetString(1),r.GetInt32(2),r[3] as string,r.GetInt32(4)):null;
    }

    public int? Rank(string? registeredDomain)
    {
        if(PublicSuffixList.Current.Registered(registeredDomain) is not {} domain)return null;
        try
        {
            using var c=db.Open();
            long n=c.Number("SELECT rank FROM popular_domains WHERE domain=$p0",domain);
            return n is >0 and <=1000000?(int)n:null;
        }
        catch(SqliteException){return null;}
    }

    internal IEnumerable<string> Labels()
    {
        using var c=db.Open();
        using var q=c.Query("SELECT domain FROM popular_domains WHERE rank<=100000 ORDER BY rank");
        using var r=q.ExecuteReader();
        while(r.Read())yield return r.GetString(0).Split('.')[0];
    }

    internal async Task CheckMonthly(Settings s,CancellationToken ct)
    {
        if(!s.RefreshTranco || !s.Detectors.Behaviour.UsePopularityList || Database.Now<Interlocked.Read(ref next))return;
        Interlocked.Exchange(ref next,Database.Now+6*Database.Hour);
        try
        {
            var meta=Metadata();
            if(meta==null || meta.Limit!=s.TrancoLimit ||
               DateTimeOffset.FromUnixTimeMilliseconds(meta.Checked).AddMonths(1)<=DateTimeOffset.UtcNow)
                await Refresh(s.TrancoLimit,ct);
        }
        catch(Exception ex) when(!ct.IsCancellationRequested)
        {db.Health("warning","Tranco refresh deferred · "+ex.GetType().Name);}
        catch(OperationCanceledException){}
    }

    internal async Task Refresh(int limit,CancellationToken ct,HttpClient? transport=null)
    {
        if(limit is <1 or >1000000)throw new ArgumentOutOfRangeException(nameof(limit));
        await writer.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var token=timeout.Token;
            var old=Metadata();
            using var request=new HttpRequestMessage(HttpMethod.Get,Url);
            request.Headers.UserAgent.ParseAdd("NETRA/2.1.2");
            if(old?.Limit==limit && DateTimeOffset.TryParse(old.Modified,out var stamp))
                request.Headers.IfModifiedSince=stamp;
            using var response=await (transport??Client).SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token).ConfigureAwait(false);
            if(response.StatusCode==HttpStatusCode.NotModified && request.Headers.IfModifiedSince!=null)
            {
                using var c=db.Open();
                c.Exec("UPDATE popularity_meta SET downloaded_ms=$p0",Database.Now);
                return;
            }
            if(response.StatusCode!=HttpStatusCode.OK || response.Content.Headers.ContentLength>Cap)
                throw new InvalidDataException("Unavailable or oversized ranking.");
            using var zip=new MemoryStream();
            using var source=await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            byte[] buf=new byte[65536];
            int read;
            while((read=await source.ReadAsync(buf,token).ConfigureAwait(false))>0)
            {
                if(zip.Length+read>Cap)throw new InvalidDataException("Ranking exceeds 50 MB.");
                zip.Write(buf,0,read);
            }
            await Task.Run(()=>Import(zip,limit,response.Content.Headers.LastModified,token),token).ConfigureAwait(false);
        }
        finally {writer.Release();}
    }

    // Validate before taking the SQLite writer lock. No file is ever extracted.
    internal void Import(MemoryStream zip,int limit,DateTimeOffset? modified,CancellationToken token)
    {
        if(limit is <1 or >1000000 || zip.Length>Cap || !PublicSuffixList.Current.Available)
            throw new InvalidDataException("Invalid import or suffix data unavailable.");
        zip.Position=0;
        string digest=Convert.ToHexString(SHA256.HashData(zip))[..16];
        string id=modified?.UtcDateTime.ToString("yyyy-MM-dd") ?? "SHA256-"+digest;
        zip.Position=0;
        using var archive=new ZipArchive(zip,ZipArchiveMode.Read,true);
        if(archive.Entries.Count!=1 || archive.Entries[0] is not {Length:>0 and <=80000000} entry ||
            !entry.Name.EndsWith(".csv",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Expected a ranked CSV.");
        using var stream=entry.Open();
        using var reader=new StreamReader(stream,new UTF8Encoding(false,true));
        var domains=new List<(string Domain,int Rank)>(limit);
        for(int n=1;n<=limit;n++)
        {
            token.ThrowIfCancellationRequested();
            string? line=reader.ReadLine();
            if(line==null || line.Length>512 || line.IndexOf(',') is not >0 ||
                !int.TryParse(line.AsSpan(0,line.IndexOf(',')),out int rank) || rank!=n)
                throw new InvalidDataException("Incomplete or unordered ranking.");
            string name=line[(line.IndexOf(',')+1)..];
            if(name.Contains(','))throw new InvalidDataException("Unexpected CSV columns.");
            if(PublicSuffixList.Current.Registered(name) is {} registered)domains.Add((registered,n));
        }
        if(domains.Count<limit*.95)throw new InvalidDataException("Invalid domain coverage.");
        using var c=db.Open();
        using var tx=c.BeginTransaction();
        c.Exec("DELETE FROM popular_domains; DELETE FROM popularity_meta");
        using var q=c.CreateCommand();
        q.CommandText="INSERT OR IGNORE INTO popular_domains VALUES($domain,$rank)";
        var domain=q.Parameters.Add("$domain",SqliteType.Text);
        var number=q.Parameters.Add("$rank",SqliteType.Integer);
        q.Prepare();
        int rows=0;
        foreach(var item in domains)
        {
            token.ThrowIfCancellationRequested();
            domain.Value=item.Domain;
            number.Value=item.Rank;
            rows+=q.ExecuteNonQuery();
        }
        if(rows<limit*.9)throw new InvalidDataException("Duplicate domain coverage.");
        c.Exec("INSERT INTO popularity_meta VALUES($p0,$p1,$p2,$p3,$p4)",Database.Now,id,rows,modified?.ToString("R"),limit);
        tx.Commit();
        Interlocked.Increment(ref generation);
    }

    internal async Task Clear(CancellationToken ct)
    {
        await writer.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var c=db.Open();
            using var tx=c.BeginTransaction();
            c.Exec("DELETE FROM popular_domains; DELETE FROM popularity_meta");
            tx.Commit();
            Interlocked.Increment(ref generation);
        }
        finally {writer.Release();}
    }
}
