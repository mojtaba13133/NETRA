using NetWatch.Response;
internal sealed class PreviewProfiles:IProfiles
{
    public Profile Read(int id)=>new(id,0,1,true);
    public void Set(int profile,bool inbound,int action)=>throw new InvalidOperationException();
    public void Remove(string name)=>throw new InvalidOperationException();
    public void Allow(string name,Permit permit)=>throw new InvalidOperationException();
}
