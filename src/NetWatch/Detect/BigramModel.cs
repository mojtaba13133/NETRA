namespace NetWatch.Detect;

// Mean log2 P(next | current) with additive smoothing. Threshold is fit only
// to the training set. Start/end markers account for the shape of short names.
internal sealed class BigramModel
{
    const int Alphabet=40;
    readonly int[] pairs=new int[Alphabet*Alphabet],counts=new int[Alphabet];
    readonly HashSet<string> labels=new(StringComparer.Ordinal);
    internal int Names=>labels.Count;
    internal double Cutoff {get;private set;}
    static int Index(char c)=>c switch
    {
        >= 'a' and <= 'z'=>c-'a', >= '0' and <= '9'=>26+c-'0',
        '-'=>36, '^'=>37, '$'=>38, _=>39
    };
    public void Add(string name)
    {
        if(name.Length==0 || !labels.Add(name))return;
        int a=Index('^');
        for(int i=0;i<=name.Length;i++)
        {
            int b=Index(i==name.Length?'$':name[i]);
            pairs[a*Alphabet+b]++;counts[a]++;a=b;
        }
    }
    public double Likelihood(string name)
    {
        double score=0;
        int a=Index('^');
        for(int i=0;i<=name.Length;i++)
        {
            int b=Index(i==name.Length?'$':name[i]);
            score+=Math.Log2((pairs[a*Alphabet+b]+.1)/(counts[a]+.1*Alphabet));
            a=b;
        }
        return score/(name.Length+1);
    }
    internal void Fit(double percentile=.05)=>Cutoff=BehaviourPolicy.Quantile(labels.Select(Likelihood).Order().ToArray(),percentile);
}
