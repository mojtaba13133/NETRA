# NetWatch · Phase 5

This phase extends the existing local Windows collector. The [detector settings](images/detectors.png), [score view](images/score.png), [feed manager](images/feeds.png), [tuning report](images/tuning.png) and [exception manager](images/suppressions.png) use the same evidence as the alerts dashboard.

## F5.1 · Tuning and explanations

In **Settings → Detectors** or **Alerts → Detector settings**, enable individual rules, override weights or reset overrides. Base weights may vary with context. The effective column includes sensitivity and precedes any adjustment for a trusted application. A blank override keeps the rule's own logic. Click **Apply rules** to save. The behaviour and engine threshold editors have separate apply and reset actions. Their group switches, the global detector switch and individual data source switches still apply. Changes affect future observations. Historical evidence retains its recorded values.

The engine takes the strongest recent observation per detector for the process and destination. The score is `round(100 × (1 − product(1 − weight / 100)))`. The time window defaults to 24 hours. **Explain score** shows the inputs, the calibrated and final weights, sensitivity, trust, family and result. Older records can lack some intermediate values. The evidence tier is separate. Two independent families support tier 2. A verified external indicator supplies tier 3. Verified indicators bypass user suppressions and the new sensitivity overrides. A high score from one family alone stays at most Medium. **Skip learning** ends the collection period and follows the configured review and ramp-up path.

**Weekly tuning** counts distinct alert IDs in the last seven days by process path and by detector. Learning observations are excluded. The screen shows seven leaders per group. CSV and standalone HTML include up to 20 per group. CSV quotes cells and neutralises formula prefixes. HTML escapes labels and uses no scripts or external resources. Ten or more alerts with at least 70% marked normal trigger a threshold hint by default.

Repeated pairs with at least two distinct alerts may be suggested for review. The one-click exception is specific to the detector, image identity and destination key, which can include subdomains of a registered name. It defaults to seven days. The report excludes confirmed and tier-3 pairs and existing exceptions from suggestions. **Suppressions** covers existing trusted decisions and explicit exceptions. Expire now, delete or revoke take effect immediately. The latest 50 matching audit events are displayed. These actions change filtering only.

## F5.2 · Offline matching

**Settings → Threat feeds** stores each switch separately. Downloads and imports are independent of RDAP. No account is bundled. Community use of abuse.ch feeds is for personal, non-commercial purposes under the provider's [fair-use terms](https://abuse.ch/terms-of-use/). Commercial use may require a subscription.

| Provider | Documented format and access | Local policy |
| --- | --- | --- |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | [Public IP CSV](https://feodotracker.abuse.ch/downloads/ipblocklist.csv), no credential | IP alone, regardless of the CSV port. Cache freshness limit of 48 hours |
| [ThreatFox](https://threatfox.abuse.ch/export/) | Full CSV ZIP with a personal [Auth-Key](https://auth.abuse.ch/) | Match address and port together, parent or exact domain, or the host of a URL. Expire six calendar months after first listing |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Recent CSV with a personal Auth-Key | Ignore offline records. Keep only the exact host for up to 48 hours after validation |
| [Tor Project](https://blog.torproject.org/changes-tor-exit-list-service/) | [Bulk exit list](https://check.torproject.org/torbulkexitlist), no credential | Cache freshness limit of 24 hours. Weight 30, plus 30 for a non-browser process |
| Local | UTF-8 TXT or CSV up to 8 MiB | User-managed, optional UTC expiry, independent of internet access |

The 24 and 48 hour limits are local stale-data safeguards. Successful replacement removes records absent from the new snapshot. A 304 revalidates the existing list without extending the six-month ThreatFox limit. Explicit warning and false-positive flag columns are excluded. Unknown or unsupported record types provide no evidence. Format and size checks, staged parsing and a transaction keep a failed download from replacing the last good snapshot. Expired entries cannot match even during an outage.

Updates default to every 12 hours. The interval accepts 1–24 hours. **Update now** saves this panel first. **Clear** removes the source's cache. Disable a source and save to prevent automatic repopulation. Source counts show unexpired stored indicators even when matching is off. Downloads use HTTPS, a versioned NetWatch user agent, ETag and Last-Modified when available, a 90-second timeout and a 32 MiB transfer cap. A ZIP must have one CSV entry of at most 128 MiB expanded. The parser caps each source at 600,000 input rows. A failed attempt records one sanitised warning and backs off from five minutes, doubling up to 1,280 minutes. A longer Retry-After wins, including for manual updates.

Windows DPAPI protects the personal key for this Windows user. The two official keyed CSV exports use the Auth-Key header and require the credential in the HTTPS path. Editable templates retain the literal `{key}` placeholder. Keyed requests are confined to the official provider's export path and redirects are disabled. The application never prints the request URL, response body or transport error text in status, audit, exports or health logs. Treat third-party proxy diagnostics as sensitive. The **Open feed record** action accepts only numeric records on the two official public sites. Opening a record launches the browser.

### Air-gapped import

Turn on **Local**, choose **Save feeds**, then use **Import file** or **Add indicator**. One address, IP and port, CIDR network, domain or URL per line works. For CSV, use this column order. Dates use UTC by default. Rows are synthetic.

```csv
type,value,port,tag,listed,expires
ip,192.0.2.123,443,Training,2026-01-15,2030-01-15
domain,sample.example,,Training,2026-01-15,
cidr,2001:db8::/32,,Training,2026-01-15,
url,https://demo.example/item,,Training,2026-01-15,
```

Local imports merge into the local source and replace duplicates. Invalid local rows reject the batch. A local IP, CIDR or domain is treated as an explicit indicator, so curate imports carefully. **Clear** removes all entries for the selected source. No downloaded data is distributed in this repository.

### Interpreting a match

The collector reads an in-memory snapshot. Lookups use an IP/port dictionary, suffix keys for DNS and a bounded set of network prefix lengths for local CIDRs. Matching does not query any feed over the network. A direct IP, tuple or domain match supplies dated source evidence, weight 100 and tier 3. Multi-tenant and dual-use domain indicators supply weak reputation evidence instead. A URL hit is host-only. A connection cannot establish the URL path. Exact URL hosts in the top 10,000 of the enabled Tranco list or on multi-tenant infrastructure are excluded. Other matching hosts carry weight 30 and can gain a separate process-context signal for unsigned or user-writable programs. These observations can reach tier 2 together. Tor alone is contextual. [MITRE DET0444](https://attack.mitre.org/detectionstrategies/DET0444/) provides behavioural context for application-layer connections.

## F5.3 · Registration age

Enable **Allow online lookups** in General and **Check domain age with RDAP** in Threat feeds. Queries disclose registered names to registry servers. The application selects rare or already flagged destinations for automatic checks. An explicit selection in IP intelligence can also request a date. Exclusions, detector switches and the optional top 100,000 Tranco cutoff apply. Missing rank data provides no popularity exemption.

A bounded queue separates enrichment from capture. The worker discovers HTTPS registry services using the [IANA DNS bootstrap](https://data.iana.org/rdap/dns.json) and [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224.html). Only the registered name is placed in the [RDAP domain request](https://www.rfc-editor.org/rfc/rfc9082.html). It reads registration events and registrar entities as described in [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083.html). One registry request can start every two seconds. Failures back off silently. A 30-day cache includes missing dates. Queue saturation, unavailable registries or offline operation can leave age unknown. Redirects are disabled. No registration date is inferred from local observation time.

Weights default to 25 under seven days, 15 under 30 days, five under 90 days and zero thereafter. These are adjustable starting values. [MITRE DET0485](https://attack.mitre.org/detectionstrategies/DET0485/) and [DET0419](https://attack.mitre.org/detectionstrategies/DET0419/) inform the use of age as supporting evidence. During learning the date can be cached but the age rule stays silent. The destination details and supporting alert reason show the age and registrar when available. The separate BABY display threshold remains configurable.

## Storage and validation

The additive v8 upgrade creates `ioc_entries`, `feed_status` and `domain_age`. A pre-upgrade backup is created beside an existing database. Existing decisions, history and alert tables remain intact. No additional runtime dependency is needed.

| Offline check | Result on this Windows workstation |
| --- | --- |
| Release x64 | Built with zero warnings and errors. Self-contained Windows x64 publish succeeded |
| xUnit | 116 passed, 0 failed, 0 skipped. The 23 new cases include migration, calibration, scoped exceptions, source attribution, throttling, cache recovery, consent and registration boundaries |
| WPF smoke | 62 checks passed, including rendering the five new windows with synthetic data |
| Published DLL replay | 482 benign events produced zero active groups. The mixed 1,301-event run produced eight groups, two Medium and six High or Critical |
| 24-hour volume replay | 100,000 TCP connections and 300,000 events in 154.8 seconds. Byte totals agreed in all three tables. No active alerts. Database size 21.80 MiB |
| Idle dashboard | 20,160 observations and samples spanning 14 days. Two short runs measured 1.13% and 3.05% total CPU. The 60.08-second run averaged 0.55% total CPU and ended at 152.3 MiB working set and 79.5 MiB private |

The longer idle test measured 3.16% in the first ten seconds and 0–0.04% in each remaining ten-second interval. The 3% target was met on average, with an initial overshoot. ETW, automatic refresh and live feeds were off. These figures do not represent a full production-size feed index, live traffic or download peaks. All feed and registry tests used synthetic local files or intercepted HTTP responses. The tests do not establish current provider availability, key acceptance or live data quality.

### Reproduce on Windows with .NET 10

```powershell
dotnet build NetWatch.sln -c Release
dotnet test tests/NetWatch.Tests -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase5
dotnet run --project tests/NetWatch.Smoke -c Release -- --profile-long
dotnet run --project tests/NetWatch.Smoke -c Release -- --volume
dotnet publish src/NetWatch/NetWatch.csproj -c Release -r win-x64 --self-contained true -o artifacts/NetWatch-Phase5
./tests/Replay-Phase3.ps1 -DotNet dotnet -Build ./artifacts/NetWatch-Phase5 -Output ./artifacts/phase5
```

[Indicator fixtures](../tests/NetWatch.Tests/IntelligenceTests.cs) and [phase tests](../tests/NetWatch.Tests/PhaseFiveTests.cs) are generated or executed locally. No live indicator file or user key is required.
