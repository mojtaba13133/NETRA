using System.Diagnostics;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using NetWatch.Controls;
using NetWatch.Data;
using NetWatch.Detect;
using NetWatch.Models;
using NetWatch.Response;
using MessageBox = System.Windows.MessageBox;
using Brush = System.Windows.Media.Brush;

namespace NetWatch;

public partial class MainWindow
{
    private void Process_Click(object sender, RoutedEventArgs args)
    {
        if (AppsGrid.SelectedItem is AppUsage app && app.ProcessPath != AllAppsPath) ShowProcess(app.ProcessPath);
        else StatusText.Text = "Select one application first.";
    }
    private async void ShowProcess(string path, ProcessContext? subject = null)
    {
        try
        {
            var chain = await Task.Run(() => _db.Ancestry(path, subject?.Pid ?? 0, subject?.CreatedMs ?? 0));
            var p = subject ?? chain.FirstOrDefault();
            if (p == null) { MessageBox.Show(this, "No process snapshot for this application yet."); return; }
            ProcessDialog(p, chain).ShowDialog();
        }
        catch (Exception ex) { StatusText.Text = ex.Message; }
    }
    internal FormWindow ProcessDialog(ProcessContext p, List<ProcessContext> chain)
    {
        string Stamp(long ms) => ms > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime.ToString("g") : "Unknown";
        var form = new FormWindow("Process details  ·  " + p.Name, this, "Close") { Width = 660, Height = Math.Min(790, SystemParameters.WorkArea.Height) };
        form.Label(p.Path, "Title");
        if(_store.Current.AnalystTools)
        {
            string query="image:"+InvestigationQuery.Quote(p.ImageKey);
            form.ActionButton("Explore timeline",()=>OpenExplorer(query,1,form));
            form.ActionButton("Fingerprints seen",()=>new Controls.FingerprintsWindow(form,_db,p.ImageKey,
                term=>OpenExplorer(query+" "+term,0,form)).ShowDialog());
            form.ActionButton("Show process tree",()=>OpenExplorer(query,2,form));
        }
        form.Label($"PID {p.Pid}    ·    Started {Stamp(p.CreatedMs)}    ·    {p.User ?? "Unknown user"}");
        if (Path.IsPathFullyQualified(p.Path) && !p.Path.StartsWith(@"\\") && File.Exists(p.Path))
            form.ActionButton("Show in Explorer", () =>
            {
                try
                {
                    Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"))
                    { UseShellExecute = false, Arguments = "/select,\"" + p.Path + "\"" });
                }
                catch (Exception e) { MessageBox.Show(form, e.Message); }
            });
        var color = p.Signature switch { "Valid" => "Accent", "Unsigned" or "Unknown" => "Muted", _ => "Rose" };
        form.Fields.Children.Add(new TextBlock
        {
            Text = $"●  {p.Signature}   ·   {p.SignatureSource ?? "No trust data"}",
            Foreground = (Brush)FindResource(color),
            Margin = new Thickness(0, 14, 0, 4),
            FontWeight = FontWeights.SemiBold
        });
        form.Label(p.Signer ?? "Signer unavailable");
        if (p.Thumbprint != null) form.Label("Thumbprint  " + p.Thumbprint);
        if (p.Sha256 != null)
        {
            form.Input("SHA-256", p.Sha256).IsReadOnly = true;
            form.ActionButton("Copy SHA-256", () => { try { System.Windows.Clipboard.SetText(p.Sha256); } catch (Exception ex) { MessageBox.Show(ex.Message); } });
            if (p.Signature == "Unsigned") form.ActionButton("Check SHA-256 on VirusTotal…", async () =>
            {
                if (MessageBox.Show(form, "Send only this hash to VirusTotal?", "Online lookup", MessageBoxButton.YesNo,
                    MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
                try { MessageBox.Show(await _vt.HashReport(p)); } catch (Exception e) { MessageBox.Show(e.Message); }
            });
        }
        var cmd = form.Input("Command line", p.CommandLine ?? "Unavailable");
        cmd.IsReadOnly = true; cmd.TextWrapping = TextWrapping.Wrap; cmd.FontFamily = new System.Windows.Media.FontFamily("Consolas");
        cmd.Height = 76; cmd.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        form.Label("Parent chain", "Title");
        if (p.ParentUnverified) form.Label($"PID {p.ParentPid} · unverified");
        else if (p.Parent == null) form.Label("No verified parent");
        else
        {
            form.Label($"↳  {p.Parent}   ·   PID {p.ParentPid}", "Section");
            foreach (var parent in chain.Skip(1))
                if (parent.ParentPid > 0) form.Label(parent.ParentUnverified ? $"PID {parent.ParentPid} · unverified" :
                    $"↳  {parent.Parent}   ·   PID {parent.ParentPid}");
        }
        form.Label($"{p.ProductName}    {p.OriginalFilename}    {p.InternalName}");
        form.Label($"Created {Stamp(p.FileCreatedMs)}    ·    Modified {Stamp(p.FileModifiedMs)}");
        form.Label($"{p.Size:N0} bytes    ·    Internet zone {p.Zone?.ToString() ?? "unavailable"}");
        return form;
    }

    private void DomainBlock_Click(object sender, RoutedEventArgs e)
    {
        if (DestGrid.SelectedItem is DestinationUsage d && d.Domain.Length > 0) OfferBlock(null, null, d.Domain);
        else StatusText.Text = "Select a domain with recent external traffic.";
    }
    private async void OfferBlock(string? path, string? ip, string? domain, long? alert = null,Detect.FlowEvent? review=null,Window? origin=null)
    {
        if (!_store.Current.Detectors.TimedBlocks) { MessageBox.Show(origin??this, "Scoped blocks are disabled in detector settings."); return; }
        try
        {
            var manager = new TimedBlocks(_db, new WindowsRules());
            List<(string kind, string target)> scopes = [];
            if (IPAddress.TryParse(ip, out var peer) && Collector.NetUtil.IsSupportedPeer(peer)) scopes.Add(("ip", ip));
            if (!string.IsNullOrEmpty(path) && Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\") &&
                path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) scopes.Add(("app", path));
            bool refresh=_store.Current.Response.DomainRefresh;
            string[] ips=[];
            if(Enrich.PublicSuffixList.Normalize(domain) is {} host && host.Contains('.'))
            {
                if(!refresh)ips=await Task.Run(()=>manager.Snapshot(host));
                if(refresh || ips.Length is >0 and <=32)scopes.Add(("domain",host));
            }
            if(scopes.Count==0){MessageBox.Show(origin??this,"No eligible target or recent public address.");return;}
            var form = new FormWindow("Block traffic", origin??this, "Review block") { Width = 590 };
            var type = form.Choose("Target", scopes.Select(s => BlockReview.Kind(s.kind) + "  ·  " + s.target).ToArray());
            var duration = form.Choose("Duration", Enumerable.Range(0,5).Select(BlockReview.Duration).ToArray());
            var reason = form.Input("Reason", alert == null ? "Manual block" : "Review alert #" + alert);
            var impact=new TextBlock{TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,14,0,8),Foreground=(Brush)FindResource("Amber")};
            void Explain()=>impact.Text=BlockReview.ScopeImpact(scopes[Math.Max(0,type.SelectedIndex)].kind);
            type.SelectionChanged+=(_,_)=>Explain();
            Explain();form.Fields.Children.Add(impact);
            if(refresh && scopes.Any(x=>x.kind=="domain"))form.Label("Choosing a domain looks up its public addresses using system DNS. Confirming authorises future address changes. Shared IPs may affect unrelated services.");
            if (ips.Length > 0) form.Label("Domain scope uses these observed addresses only. Shared services can also be affected.\n" + string.Join(", ", ips));
            form.Validate = () => string.IsNullOrWhiteSpace(reason.Text) ? "Enter a reason." : null;
            if (form.ShowDialog() != true) return;
            var selected = scopes[type.SelectedIndex];
            int i = duration.SelectedIndex;
            int? minutes=null;
            bool shared=false;
            bool cached=false;
            if(selected.kind=="domain")
            {
                if(refresh)
                {
                    var resolved=await Task.Run(()=>manager.ResolveDomain(selected.target,Database.Now,Exceptions.Resolve,default));
                    ips=resolved.Addresses;
                    shared=resolved.Shared;
                    minutes=_store.Current.Response.RefreshMinutes;
                    cached=resolved.Cached;
                }
            }
            if(new BlockReview(origin??this,selected.kind,selected.target,i,
                selected.kind=="domain"?ips:null,minutes,shared,cached).ShowDialog()!=true)return;
            string note = reason.Text;
            await Task.Run(() => manager.Create(selected.kind, selected.target, ips, i switch { 0 => 900000L, 1 => 3600000L, 2 => 86400000L, _ => (long?)null },
                i == 3, note, alert, Database.Now, TimedBlocks.Boot,minutes,shared));
            if(review!=null)
            {
                long? durationMs=i switch{0=>900000L,1=>3600000L,2=>86400000L,_=>(long?)null};
                _collector.Engine.Trust.SaveAll([new(review.Process.ImageKey,review.Domain??review.RemoteIp,"blocked",
                    Expires:Database.Now+durationMs,Note:note)],"wizard",Database.Now);
            }
            StatusText.Text = "Blocked · " + selected.target;
        }
        catch (Exception ex) { MessageBox.Show(origin??this, ex.Message, "Firewall"); }
    }
    private async void ShowLinkedAlert(long id)
    {
        var alert = await Task.Run(() => _collector.Engine.Find(id));
        if (alert == null) { StatusText.Text = "Alert no longer available."; return; }
        var form = new FormWindow($"Alert #{id}  ·  {alert.Severity}", this, "Close");
        form.Label(alert.Title, "Title");
        form.Label($"{alert.Time}    ·    {alert.Status}    ·    {alert.Destination}");
        form.Label(alert.Why);
        form.Label(alert.Process.Path);
        form.Label(alert.Mapping);
        form.Label(alert.Details);
        form.ShowDialog();
    }

    private async void Health_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var logs = await Task.Run(() =>
            {
                using var c = _db.Open();
                var list = new List<string>();
                list.Add($"Database {new FileInfo(_db.DbPath).Length / 1048576d:N1} MB   ·   Output queue {c.Number("SELECT COUNT(*) FROM export_queue"):N0} events");
                list.Add("Last delivery   ·   " + (_db.GetMeta("last_export") ?? "None"));
                using var q = c.Query("SELECT ts,kind,message FROM health_log ORDER BY id DESC LIMIT 20");
                using var r = q.ExecuteReader();
                while (r.Read()) list.Add($"{DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)).LocalDateTime:g}   {r.GetString(1)}   {r.GetString(2)}");
                return list;
            });
            var h = _collector.Health;
            var s = _store.Current;
            var form = new FormWindow("Collector health", this, "Close") { Width = 600 };
            var pulse=_db.ServicePulse;
            bool live=_db.ServiceManaged?pulse is {Fresh:true,Active:true}:_collector.IsRunning;
            form.Label(live ? "ETW active" : "ETW inactive", "Title");
            if(pulse!=null)form.Label("NetWatchCollector · "+pulse.Packets().Summary);
            if (!s.Detectors.HealthMonitoring) form.Label("Heartbeat disabled");
            if (h?.Warning != null) form.Label(h.Warning);
            form.Label($"{pulse?.Rate ?? h?.Rate ?? 0:N1} transfers/s    ·    {pulse?.Lost ?? h?.Lost ?? 0} lost events    ·    {h?.BufferLoss?.ToString() ?? "?"} lost buffers");
            form.Label($"Open flows {pulse?.Flows??_collector.Pipeline?.ActiveFlows??0}    ·    Unattributed TCP failures {_collector.Pipeline?.UnattributedFailures??0}");
            form.Label($"Detection queue {pulse?.Pending??_collector.Pipeline?.Pending ?? 0}    ·    {pulse?.Drops??_collector.Pipeline?.Drops ?? 0} dropped");
            form.Label($"VirusTotal {(s.EnableOnlineLookups && s.VirusTotalApiKey.Length > 0 ? "configured" : "off")}    ·    Automatic geo {(s.EnableOnlineLookups && s.AutoGeoLookup ? "enabled" : "off")}");
            foreach (string message in logs) form.Label(message);
            form.ShowDialog();
        }
        catch (Exception ex) { StatusText.Text = ex.Message; }
    }
}
