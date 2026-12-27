using System.Windows;
using System.Windows.Controls;
using NetWatch.Enrich;
using NetWatch.Models;

namespace NetWatch;

public partial class IpIntelligenceWindow : Window
{
    private readonly IpIntelligenceService _service;
    private readonly CancellationTokenSource _stop = new();

    public IpIntelligenceWindow(string ip, IpIntelligenceService service, string domain)
    {
        InitializeComponent();
        Controls.GridCsv.Attach(Domains);
        _service = service;
        Address.Text = ip;
        Loaded += async (_, _) => await LoadAsync(ip, domain);
        Closed += (_, _) => _stop.Cancel();
    }

    private async Task LoadAsync(string ip, string domain)
    {
        Status.Text = "Checking configured providers and passive DNS…";
        try
        {
            var history = await Task.Run(() => _service.LocalHistory(ip));
            if (_stop.IsCancellationRequested) return;
            if (domain.Length > 0)
                history = history.OrderByDescending(x => x.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)).ToList();
            Domains.ItemsSource = history;
            var result = await _service.LookupAsync(ip, _stop.Token);
            if (_stop.IsCancellationRequested) return;
            Providers.ItemsSource = result.Providers.Select(p => new
            {
                p.Provider,
                Score = p.Note.Length > 0 ? "—" : $"{p.AbuseScore}/100",
                Tone = FindResource(p.Note.Length > 0 ? "Muted" : p.AbuseScore >= 75 ? "Rose" : p.AbuseScore >= 25 ? "Amber" : "Sky"),
                Description = p.Note.Length > 0 ? p.Note : $"{p.Verdict} · {p.TotalReports:N0} reports · {p.Country} {p.Organization}"
            }).ToArray();
            var remote = result.Domains.ToDictionary(x => x.Domain, StringComparer.OrdinalIgnoreCase);
            int localCount = history.Count;
            foreach (var local in history)
            {
                if (!remote.Remove(local.Domain.TrimEnd('.'), out var source)) continue;
                local.FirstSeen = source.FirstSeen;
                local.LastSeen = source.LastSeen;
                local.IsCurrent = source.IsCurrent;
                local.IsNewOnIp = source.IsNewOnIp;
                local.Source = "Local + Robtex";
            }
            history.AddRange(remote.Values);
            Domains.Items.Refresh();
            if (Domains.SelectedItem is ReverseDomainRecord selected) History.Text = Timeline(selected);
            Status.Text = $"{localCount:N0} local domains   ·   " + (result.Note.Length > 0
                ? result.Note : $"{result.Domains.Count:N0} associations from Robtex passive DNS");
        }
        catch (Exception ex) { Status.Text = "Lookup failed · " + ex.Message; }
    }

    private async void DomainSelected(object sender, SelectionChangedEventArgs e)
    {
        if (Domains.SelectedItem is not ReverseDomainRecord row) return;
        Heading.Text = row.Domain;
        var rank=_service.Rank(row.Domain);
        RankBadge.Visibility=rank.HasValue?Visibility.Visible:Visibility.Collapsed;
        DomainRank.Text=$"Tranco   ·   {(rank<=10000?"Top 10k   ·   ":"")}#{rank:N0}";
        if(!_service.AgeEnabled){History.Text=Timeline(row)+"\n\nEnable domain age in Settings → Threat feeds to query RDAP.";return;}
        if(_service.SkipAge(row.Domain)){History.Text=Timeline(row)+"\n\nRDAP skipped for this ranked domain.";return;}
        History.Text = Timeline(row) + "\n\nChecking RDAP…";
        try
        {
            if (row.RegistrationDate == null) await _service.CheckAgeAsync(row, _stop.Token);
            if (_stop.IsCancellationRequested || Domains.SelectedItem != row) return;
            History.Text = Timeline(row)+"\n"+_service.AgeLabel(row.Domain);
            Domains.Items.Refresh();
        }
        catch (Exception ex) { Status.Text = "Registration date unavailable · " + ex.Message; }
    }

    private static string Timeline(ReverseDomainRecord row)
    {
        static string Date(DateTimeOffset? t) => t?.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture) ?? "Unknown";
        string local = row.ActiveDays > 0 ? $"On this device · {row.ActiveDays} active day(s)\n{row.LocalFirst}  –  {row.LocalLast}\n\n" : "";
        string remote = row.Source == "Local history" ? "" :
            $"Robtex · first seen\n{Date(row.FirstSeen)}\n\nRobtex · last seen\n{Date(row.LastSeen)}\n\n";
        return $"{row.Tag}   ·   {row.Source}\n\n{local}{remote}Registered\n{Date(row.RegistrationDate)}";
    }
}
