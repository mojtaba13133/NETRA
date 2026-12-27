using System.IO;
using NetWatch.Data;
using NetWatch.Detect;

namespace NetWatch.Smoke;

// Optional local validation. Only aggregate counts go to stdout.
internal static class RankingEvaluation
{
    internal static void Run(string folder,string path)
    {
        var db=new Database(Path.Combine(folder,"model.db"));
        db.Initialize();
        var p=db.Popularity;
        using var buffer=new MemoryStream(File.ReadAllBytes(path));
        p.Import(buffer,100000,null,CancellationToken.None);
        if(p.Rank("www.google.com") is not (>=1 and <=100) ||
           p.Rank("pqzvxnmkwzajlhufdqki.xyz")!=null)throw new Exception("Rank sanity check failed.");
        var labels=p.Labels().Distinct().ToArray();
        var random=new Random(731);
        random.Shuffle(labels);
        var model=new BigramModel();
        foreach(var label in labels.Skip(1000))model.Add(label);
        model.Fit();
        int benign=labels.Take(1000).Count(label=>model.Likelihood(label)>=model.Cutoff);
        int suspicious=0;
        for(int i=0;i<1000;i++)
        {
            string label=new(Enumerable.Range(0,20).Select(_=>(char)('a'+random.Next(26))).ToArray());
            if(model.Likelihood(label)<model.Cutoff)suspicious++;
        }
        Console.WriteLine($"Tranco {p.Metadata()} · Google rank {p.Rank("google.com")} · training {model.Names} · cutoff {model.Cutoff:F5} · benign {benign}/1000 · random {suspicious}/1000 · {(benign+suspicious)/20d:F2}%");
        if(benign+suspicious<1800)throw new Exception("Below 90% on the test split.");
    }
}
