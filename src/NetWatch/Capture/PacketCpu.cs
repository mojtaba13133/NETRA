using System.Runtime.InteropServices;

namespace NetWatch.Capture;

// Count kernel and user time only across synchronous work on a single thread.
// Taking a sample across await would charge a different thread-pool worker.
internal sealed class PacketCpu
{
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll")] static extern bool GetThreadTimes(IntPtr handle,
        out long created,out long exited,out long kernel,out long user);
    long ticks;
    volatile bool unavailable;

    static long Now()=>GetThreadTimes(GetCurrentThread(),out _,out _,out var kernel,out var user)?kernel+user:-1;

    internal readonly struct Sample(PacketCpu counter,long begin):IDisposable
    {
        public void Dispose()
        {
            long end=Now();
            if(begin<0 || end<begin)counter.unavailable=true;
            else if(end>begin)Interlocked.Add(ref counter.ticks,end-begin);
        }
    }

    internal Sample Measure()=>new(this,Now());
    internal double Take(TimeSpan elapsed,double process)
    {
        long spent=Interlocked.Exchange(ref ticks,0);
        if(unavailable || elapsed.Ticks<=0)return process;
        return Math.Clamp(100d*spent/elapsed.Ticks/Environment.ProcessorCount,0,100);
    }
}
