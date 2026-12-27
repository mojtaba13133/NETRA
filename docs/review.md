# NetWatch · V3.1 review of phases 1–7

The [offline handbook](guide.html) and the tour in the dashboard use the same local resource. Use **F1** on the dashboard for the searchable reference. English, Persian and Arabic are available in the tour and Settings. Closing the tour records that it has been shown. It can always be restarted. The trust review after learning is a separate workflow.

## Collector update

The phase results below describe the earlier desktop build. The current [service setup](service.md) adds continuous collection, an interactive Npcap installation option, language selection before setup, API guidance and a mandatory review before firewall blocks. The later [Windows verification](windows-check.md) covers the live ETW and Npcap checks that were unavailable during this original review.

## Coverage by phase

| Roadmap | Scope and evidence | Boundaries |
| --- | --- | --- |
| [1 · F1.1–F1.8](phase-1.md) | Process identity, host rules, first-seen logic, reputation scheduling, timed blocks, collector health, exports and internal traffic. EngineTests, PhaseOneTests and ResponseTests. A local Windows run read process and module information. Retained alerts were serialised and parsed in memory with schema and ID checks. | No interruption of an active ETW session, live SIEM delivery, paid or keyed service queries, or changes to firewall policy. |
| [1B · N1–N7](phase-1b.md) | Evidence tiers, quiet learning, signed trust data, review, notification budget, storage and replay. NoiseTests and SimulatedWeekReplay. WPF covers quiet learning, risk review and preview. | A simulated week cannot establish the false-positive rate in a workplace. |
| [2 · F2.1–F2.4](phase-2.md) | Flow and DNS storage, retention, roll-ups and old totals. TimeSeriesTests and the 24-hour volume replay. The upgraded history check included rows that stored process data in JSON. | No privileged live capture. Older database structures were exercised only on a disposable SQLite backup. |
| [3 · F3.1–F3.9](phase-3.md) | Timing, transfers, long flows, scans, lateral movement, DNS tunnelling, DGA, flux and resolver signals. BehaviourTests and ReplayBehaviourTests, plus the published replay and [Tranco check](tranco.md). | Search for additional evidence before acting on a behaviour score. |
| [4 · F4.1–F4.5](phase-4.md) | Timeline and search, tree, graph, map, pivots, query cancellation and table sizing. InvestigationTests, ReviewTests and the WPF harness used all five views. | Charts in Timeline and page CSV use the displayed page. Geography and graph aggregate the filtered range and keep up to 20,000 groups. |
| [5 · F5.1–F5.3](phase-5.md) | Score explanation, tuning, IOC and Tor matching, age and RDAP. PhaseFiveTests and IntelligenceTests, plus the WPF settings and feed screens. | The addendum requires local abuse.ch fixtures. No live credentials, external sample submission or feed cache from a user were used. |
| [6 · F6.1–F6.7](phase-6.md) | PacketTests and PacketServiceTests, handshake replay, protocol, ICMP and ring buffer checks. A local TCP transfer verified Windows IP Helper attribution. | Passive analysis only. F6.4 active JARM probing remains excluded. No JA4+ family members beyond the allowed JA4 client. Npcap was unavailable and PktMon could not supply live capture. |
| [7 · F7.1–F7.4](phase-7.md) | ContainmentTests, IsolationTests and DomainBlockTests cover response choices, restoration, expiry and address rotation. A separate live Windows check read all firewall profiles, prepared unregistered rules and saved evidence for its own process. | Termination, firewall enforcement, quarantine and recovery after loss of connectivity require an isolated machine with console access. These operations were simulated. |

## Investigation fixes

Large unfiltered requests previously sorted fully enriched event rows before paging. The initial query now merges narrow IDs in stable time, kind and ID order before loading context. It fetches up to 501 records to show 500 and enable Next. Filtered searches still evaluate the applicable range. Changes cancel the previous SQLite operation. A single worker per window and a request number prevent stale results from replacing the latest view.

The process tree aggregates counts by instance and resolves legacy embedded identity by PID, creation time and image path. The graph and map use their own aggregate limit. Timeline drawing combines marks in the same lane and pixel. Repeated dashboard refreshes are suppressed when the owner is disabled. App and destination list and detail queries run off the UI thread. Data grid headers expose both native WPF resize handles. The first manual resize converts proportional widths to their current pixel widths so that the divider can move past a neighbour’s minimum. Dragging a frozen header also releases the frozen section so a very wide column can scroll.

A country without coordinates is displayed with a ring at a [Natural Earth label point](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_50m_admin_0_countries.geojson). This is an aggregate, with no change to the stored coordinates. Addresses without usable location stay unpositioned. Click a marker or double-click the country list, including **Unknown**. These actions retain the map query and show the corresponding external flow records. No remote tiles are loaded. See [Natural Earth terms](https://www.naturalearthdata.com/about/terms-of-use/).

## Validation

- Release build and 172 xUnit cases with no skipped cases. The WPF run produced 103 checks, including all six dashboard tabs and all five investigation modes, zoom, query errors, language selection and persistence, all 81 lesson variants, alert filters and both reading directions.
- A separate local run used retained observations from a consistent backup. It opened the dashboard and investigation windows off-screen, exercised both directions of column resizing, followed country and filtered unknown groups, and switched rapidly across views. The local timing and map files stay outside both archives. These measurements depend on hardware, retained data and caching.
- The standalone handbook was exercised in offline Chrome at widths of 375 and 1,366 pixels in each language, including keyword filtering, no results, clearing, chapter links and horizontal overflow.
- The published CLI replay produced zero active groups for 482 benign inputs. The 1,301 mixed events yielded eight groups, two Medium and six High or Critical.
- The 24-hour generated load contained 100,000 TCP connections and 300,000 events. The stored traffic totals agreed at 6,400,000 sent and 102,400,000 received bytes. The database used 21.86 MiB. Two filtered pages, graph and tree took 1.73 s together. A separate 60-second dashboard profile with capture and automatic refresh off used 0.62% total CPU and 151.1 MiB working set. These are isolated samples.
- The separately downloaded Tranco list with SHA-256 prefix `3F5A22C993F2FE04` yielded 99,549 registered domains in the first 100,000 rows. The seed-731 split used 87,097 training labels. The fitted cutoff was −5.24596. Correct classifications were 946 of 1,000 held-out benign labels and 909 of 1,000 generated labels, or 92.75% balanced accuracy on this lexical task. Neither the ranking nor any derived trained model is shipped.
- The TLS check used recorded Chrome, curl and Python handshakes and packet capture examples. Chrome’s two JA3 strings differed while JA4 matched. The three clients had distinct JA4 values. See the [FoxIO licence FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md) and [client licence](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4).

## Reproduce the safe checks

Run in a Windows checkout with the .NET 10 SDK. The first three commands exercise generated data. The fourth reads Windows APIs and writes a temporary self-snapshot. The last rebuilds the optional offline reference from the embedded lessons using Python.

```powershell
dotnet test NetWatch.sln -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/review
dotnet run --project tests/NetWatch.Smoke -c Release -- --volume
dotnet run --project tests/NetWatch.Smoke -c Release -- --response-read
python tools/build_guide.py
```

For the additional private history harness, create a consistent SQLite backup called `copy.db` in its own temporary directory. The harness accepts that filename under TEMP, applies migrations to the copy and writes local map images beside it. Use a history with a populated latest day and country metadata. It creates a loopback socket for attribution and needs no internet connection. Keep that folder private and discard the backup, migration backup and images after review. Use `--local-review <absolute-backup-path>` in place of `--volume`. Never use the active database as a test database.

Protocol strings, file names, query tokens, forensic JSON and source evidence retain their recorded values. Some generated details, diagnostic messages and provider text can appear in English. The language switch affects presentation. It does not translate saved evidence or change scores. No new migration is needed for the guide, language setting or offline country labels.
