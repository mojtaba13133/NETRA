# Phase 3 · Behavioural detection and validation

The [V3.1 Tranco update](tranco.md) supersedes the original lexical model and popularity handling below. This release builds on [V3 learning and trust](phase-1b.md) and [time-series capture](phase-2.md). See [Phase 4](phase-4.md) for the subsequent investigation tools.

## Investigating a finding

1. Open **Alerts → Behaviour rules**. Each of the nine sections has a switch, thresholds and a reset option. Check local working hours, expected internal clients and resolver addresses.
2. Select an entry in the appropriate list. **Learning findings** keeps neutral evidence during learning. Lower tiers remain available in Observations and Review queue after ramp-up. High and Critical need independent evidence under the V3 policy.
3. Choose **Evidence charts** and a detector. Inspect the time span, measured values and examples. **Show timeline** retrieves retained events. **Copy JSON** preserves the evidence for review. Review identifiers and query names before sharing exports.
4. Use **What if** during trust review to replay local history with the proposed choices. The preview uses a temporary database. Retained history and current cached metadata determine coverage.

[Rule settings](images/behaviour.png) · [Periodic connections](images/beacon.png) · [Transfers](images/upload.png) · [DNS](images/dns-behaviour.png)

## Data path and policy

Analysis uses event time. Live batches run sequentially at the configured interval, bounded to 1–60 seconds. Periodic scoring defaults to every five minutes. Replay runs the same rules as time advances, including a final pass. New observation times limit repeated findings. Evidence includes ATT&CK IDs, source links, reasons and weights. Scores prioritize manual review. These rules send no probes, make no web requests, inspect no payloads and take no automatic containment action.

Schema v5 extends `flow_events` with direction and small turns. `traffic_minutes` records external byte increments by process instance and endpoint. Lifetime totals for an open connection cannot locate an upload in time. `staging_events` records the tool name and start time. The existing retention policy ages out these two detailed histories. `internal_peers` and `periodic_pairs` keep learned identities until a baseline reset. `ip_network` preserves numeric ASNs supplied by optional enrichment. A DNS index supports history lookups. The migration is additive. Pre-upgrade rows lack minute-level evidence.

Edit `rules/allowlist.json` in the installation directory and restart. Exclusions match an image key, a domain or its children at a label boundary, or a port. Port 123 is initially excluded. For evidence with an attributable endpoint, a valid signature and a matching signer common name plus a cached ASN in `publisherAsns` reduce positive weight by 30% by default, with a minimum of one. A process-wide aggregate has no single owner. An organization name alone cannot qualify. Internal traffic is limited to enabled internal monitoring and applicable rules.

## Design notes

### F3.1 · Periodic connections and DNS

[DET0444](https://attack.mitre.org/detectionstrategies/DET0444/) and [Active Countermeasures](https://activecm.github.io/threat-hunting-labs/beacons/) inform the timing analysis. For each image and destination, compare four and 24 hours with at least ten starts. A median interval over one hour allows six observations in the long window. Bowley skewness and relative median absolute deviation give a timing gate of 0.5. Measure timing, byte stability, active hours and even distribution across 24 buckets. The strongest window wins after freshness, bare address, prevalence and signed recurring-pattern adjustments. The 50/70/90 bands map to weights 25/45/70. A strong periodic result participates in V3 baseline review.

The DNS variant groups queries by registered domain. DNS client records lack wire sizes. The three measured components share the weight and the size field stays null. Analysis uses all retained samples. The embedded strip previews up to 2,048 timestamps alongside the interval histogram and sub-scores. Missed observations can change periodicity.

### F3.2 · Outbound transfers

[DET0131](https://attack.mitre.org/detectionstrategies/DET0131/), [DET0348](https://attack.mitre.org/detectionstrategies/DET0348/) and [DET0512](https://attack.mitre.org/detectionstrategies/DET0512/) inform five checks. Look for a 1 MiB burst from a quiet process in five minutes, a 50 MiB connection to a recently observed destination, hourly spikes per process and per pair, or an outbound ratio of at least 10 with 20 MiB sent. The chart shows hourly traffic and the highlighted transfer.

Compare the latest hour to active UTC hours over the preceding 14 days with at least three observed days. The spike floor is 10 MiB and the robust z threshold is 6. With zero MAD, report a null z and require volume above the median and at least the floor. Rolling boundaries have up to one minute of uncertainty. Working hours use local time. An unfamiliar country and a tool start within 30 minutes add context. Command-specific matching needs argument collection. A coincident tool start cannot prove file contents or transfer intent.

### F3.3 · Long connections

Compare observed elapsed time and combined byte rate against four hours and 2 KiB/s. At 12 hours the base weight increases. Alternating small transfers add evidence. The duration bar ends at the last observation. Inactivity timeouts can split sessions and idle periods beyond the last event are excluded. Review known persistent applications before suppressing their activity. See [DET0131](https://attack.mitre.org/detectionstrategies/DET0131/) for the broader transfer context. Duration thresholds are local heuristics.

### F3.4 · Ports and hosts

[T1046](https://attack.mitre.org/techniques/T1046/) informs passive rolling counts of unique ports per address and addresses per port. Defaults are 15 ports or 30 hosts in 60 seconds. The external failure check requires 100 hosts in five minutes and at least 70% short failures. Late failure information updates the original attempt. Evidence includes counts per minute and the first 20 distinct targets. Failures without reliable identity cannot be assigned to a process.

### F3.5 · Internal administration

[T1021](https://attack.mitre.org/techniques/T1021/) informs the editable administrative port and expected-client lists. Track the first observed internal peer per image, unexpected clients and unsigned or user-writable images. The first-peer rule respects learning. Internal collection must be enabled. Only observed names are shown alongside peer addresses, ports and protocols.

### F3.6 · DNS tunneling

[DET0400](https://attack.mitre.org/detectionstrategies/DET0400/) informs five indicators per process and registered domain in a UTC clock hour. Count unique names, label length, entropy or encoding, and volume relative to an absolute threshold or the pair's seven-day hourly median. Record type contributes only after two other indicators. Browser and DNS services receive reduced weights. The chart shows counts per minute and up to ten shortened query examples. The separate periodic rule also covers slower query patterns.

### F3.7 · Generated domains and name failures

[DET0419](https://attack.mitre.org/detectionstrategies/DET0419/) informs the ten-minute failure threshold of 20 NXDOMAIN results at a rate of at least 30%. Other signals evaluate ten distinct long random-looking labels or ten novel or failing dictionary compounds. A local trigram model uses successful multi-day history outside the review queue. Low model coverage leaves entropy and a small original English word list in `rules/words.json`. Language and CDN naming conventions affect precision. Inspect the rate plot, domain sample, response codes and likelihood.

Optional popularity data can supplement the model and reduce weak tunneling findings. Supply a properly licensed `rules/popularity.txt` with one domain or `rank,domain` per line, enable **Use popularity list** and restart. At most 100,000 rows are read locally. No third-party ranking ships with the app.

### F3.8 · Fast flux

[DET0485](https://attack.mitre.org/detectionstrategies/DET0485/) and the [joint fast-flux advisory](https://www.cyber.gov.au/advisory/fast-flux-national-security-threat) inform the address timeline. Require five addresses across three ASNs or countries in ten minutes, with ten addresses in an hour. Insufficient cached geographic and ASN diversity leaves the rule silent. Adjust for cached registration age, process class, known CDN networks and TTL when present. The uncorroborated cap is 30. Standard DNS client telemetry does not provide TTL. The address table previews up to 200 rows with first and last observations.

### F3.9 · Resolver use

Compare external DNS connections with [active adapter DNS addresses](https://learn.microsoft.com/en-us/dotnet/api/system.net.networkinformation.ipinterfaceproperties.dnsaddresses?view=net-10.0) plus configured exceptions. Replay uses only explicit resolver settings. Missing configuration leaves the port 53 comparison inactive. TCP 853 and known HTTPS endpoint names or addresses are hints for [T1071.004](https://attack.mitre.org/techniques/T1071/004/). Browser DoH is informational. A port or hostname cannot confirm the encrypted protocol.

## Offline validation

The Windows Release solution built with zero warnings and errors. The test run passed all 81 xUnit cases with zero skips. They include positive and benign inputs, learning and review, feature switches, a normal day with DNS and NTP, and the same day with added anomalies. Synthetic jitter at 20% and 50% passed the timing checks. Variable-size periodic traffic retained evidence. Random browsing and excluded NTP stayed quiet.

| Run | Observed result |
| --- | --- |
| WPF smoke | Six views, all nine detector panels, panel bounds, evidence charts and retained timeline passed |
| Published Windows assembly, benign replay | 482 input events, zero post-learning groups, zero Medium or higher |
| Published Windows assembly, mixed replay | 1,301 input events, eight post-learning groups, two Medium, three High and three Critical |
| Volume replay | 100,000 TCP connections, 300,000 records, 6,400,000 bytes sent and 102,400,000 received, reconciled in four stores with no active alerts |
| Storage | 22,822,912 bytes or 21.77 MiB after checkpoint, above the 15 MB planning estimate. The preceding V3 build used 19.09 MiB |
| Idle UI | 20,160 observations and 20,160 samples across 14 days, 10.01 seconds, 1.13% total CPU, 136.3 MiB working set, 73.0 MiB private |

The published replay had a synthetic learning anchor before the test day. The wrapper verified all ten required signal IDs for the injected fixture. It reads all post-learning tiers, including the review queue. Groups can contain several detector IDs. The result meets the target of at most two Medium groups for the generated benign host-day. It is not a field false-positive estimate.

### Reproduce from the source directory on Windows

Use the .NET 10 SDK and PowerShell 7. The CLI wrapper runs the published DLL through the .NET host and writes synthetic input and output to a fresh path under `artifacts/phase3`.

```powershell
dotnet build NetWatch.sln -c Release
dotnet test tests/NetWatch.Tests -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase3
dotnet run --project tests/NetWatch.Smoke -c Release -- --volume
dotnet run --project tests/NetWatch.Smoke -c Release -- --profile
dotnet publish src/NetWatch/NetWatch.csproj -c Release -r win-x64 --self-contained true -o artifacts/NetWatch-Phase3
./tests/Replay-Phase3.ps1
```

### Scope and remaining assumptions

- The tests used isolated databases and generated events. Live ETW, real provider requests, firewall changes, scheduled startup and the elevated GUI launch were outside these runs. The idle profile disabled collection and automatic refresh. It cannot establish cost for live capture or 1.4 million flow rows.
- Scan thresholds, timing constants, lexical scores, staging context and the listed modifiers are tunable starting values. Backups, persistent chat sessions, CDNs, DNS proxies and browser telemetry may be legitimate. Validate against representative local history.
- Service-mediated DNS can expose a service PID. Unattributed records cannot support a process-specific finding. The mapping in [Phase 2](phase-2.md) treats 9003 as NXDOMAIN. Windows UDP event layouts and PID attribution still require validation on the target build. No new ETW event IDs are assumed.
- Existing VirusTotal tier thresholds of six engines for destinations and three for file hashes, the alert budget and the sourced service catalog retain their [Phase 1B](phase-1b.md) assumptions. No new dependency or third-party popularity list was added. Packet-level TTL, TLS fingerprints and JA3S licensing remain outside this phase.
