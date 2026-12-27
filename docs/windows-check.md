# Historical Windows verification · NetWatch collector and Investigate

These measurements predate the NETRA release build. See the [release checks](validation.md) for the new packages.

## Display update

The new check used a read-only connection to the active service history. With the Iran destination filter on, 216,097 of 250,973 sample rows were visible. The Persian WPF investigation window completed four passes over Search, Timeline, Tree, Graph and Map in 47.6 seconds with 453 map markers. It interrupted 16 in-flight queries. The largest interactive dispatcher gap was 650 ms with no gaps above one second. The collector advanced by 323 flows, 90 DNS records, 7,942 ETW transfers and 5,357 Npcap frames. No new packet losses or pipeline drops were recorded in the interval. The pre-existing cumulative packet drop count was 21,609.

The updated suite passed 203 tests and the WPF run passed 129 checks on isolated examples. The latter includes actual Vazirmatn glyph rendering, extraction of a Windows application icon, MITRE and HTTPS links, cell copy controls, 31 lessons per language, both display modes and filter toggling. The screenshots in this package use examples. They contain no desktop traffic from the live check.

See [display behavior and limitations](display.md). These observations describe one workload.

### Final release verification

A follow-up check exposed a timeout when the same domain had thousands of DNS responses. The filter now groups distinct answer sets and checks membership once per statement. A regression test counts predicate calls for 4,003 events. On a separate retained archive with 814,010 flows and 95,026 DNS events, the read-only one-day query timings were 580 ms for Search, 25 ms for Timeline, 1,477 ms for Tree, 441 ms for Graph and 2,500 ms for Map.

The final build was checked against the live service before applying the update. View numbers 0–4 below correspond to Search, Timeline, Tree, Graph and Map in order. Counts are cumulative within this run. The same application DLL was used by the test and the installed build.

```text
OK  Automatic Windows service is running
OK  ETW heartbeat
Visible samples · 216967 / 251950
Live read-only WPF · 455 map markers · last flow age 7s
Startup · maximum dispatcher gap 377ms including cold WPF initialization
View 0 · 1497ms
View 1 · 283ms
View 2 · 1413ms
View 3 · 451ms
View 4 · 962ms
Round 1 · 140 new flows, 35 new DNS records · 455 markers · max interactive heartbeat gap 411ms
View 0 · 779ms
View 1 · 106ms
View 2 · 1173ms
View 3 · 437ms
View 4 · 1038ms
Round 2 · 202 new flows, 47 new DNS records · 455 markers · max interactive heartbeat gap 411ms
View 0 · 695ms
View 1 · 151ms
View 2 · 1147ms
View 3 · 464ms
View 4 · 967ms
Round 3 · 294 new flows, 63 new DNS records · 455 markers · max interactive heartbeat gap 411ms
View 0 · 707ms
View 1 · 90ms
View 2 · 1145ms
View 3 · 450ms
View 4 · 932ms
Round 4 · 378 new flows, 82 new DNS records · 455 markers · max interactive heartbeat gap 411ms
Live results · 46.4s · 16 interrupted queries · 0 stalls over 1s · 49739ms flow progress
OK  ETW transfers advanced by 7769
OK  Npcap frames advanced by 4462
OK  ETW and Npcap stayed active during investigation
During review · 0 Npcap drops · 0 ETW lost · 0 pipeline drops
Completed
```

## Earlier service baseline

This run used the Windows x64 build in service mode with a locally installed Npcap driver. No traffic samples, API keys, endpoint names, addresses or device identifiers are included here.

### Real activity on the test PC

The elevated WPF check loaded the real Investigate window off-screen in Persian. It used the collector's live database with SQLite read-only mode and query-only enforcement. A dispatcher timer measured input scheduling gaps. These timings do not measure display latency or guarantee responsiveness for every workload. The dashboard host used an isolated database to keep the check from changing the user's settings.

| Observation | Result |
|---|---|
| Search, Timeline, Tree, Graph and Map | Four complete passes over the last day, with live map refresh |
| Switching views mid-query | 16 in-flight queries interrupted |
| Map | 9 markers, with the time range advancing |
| Live history | 127 additional flows and 37 additional DNS records during 44.2 seconds |
| Collector counters during the run | 5,154 additional ETW transfers and 3,477 additional Npcap frames on 8 interfaces |
| Recorded loss | 0 packet drops, 0 lost ETW events and 0 pipeline drops reported at the end of the run |
| Dispatcher | 603 ms maximum during cold startup, 483 ms maximum during interaction, 0 gaps over one second |

A separate Windows test read firewall defaults, prepared unregistered rules and verified process identity, module information and the TCP table. It saved the test process's own evidence in an isolated temporary folder. No production firewall rules, isolation policy or process termination were applied.

## Issues found and corrected

- The original packet matching plan searched by destination and starting time. A busy peer in the local archive had 231,040 flow records. In a one-query in-memory comparison of that archive, lookup time fell from about 113 ms to 0.12 ms by using local port, remote IP and last activity. This is a targeted measurement of one query.
- Duration and upload checks scanned connections by start time even when only recently active flows were relevant. A separate last-activity index reduced one measured query from 220 ms to 0.38 ms. Upload history is filtered by candidate application identities in SQLite.
- Whole-process CPU spikes from startup and scheduled analysis initially triggered 30-second packet pauses. The updated guard measures packet work separately and retains a high-load process limit. The packet-rate limit is enforced immediately. Earlier runs with the original budget did experience capture gaps and drops.
- Service setup verified the history copy and retained the previous database. The collector runs automatically in Windows Session 0. The desktop and the Windows service run separately.

## Earlier validation

The release test suite passed 181 checks. The default WPF smoke run passed 119 checks. It uses isolated fixtures to validate views, setup, language switching, confirmation gating and all guide pages. The replay check used 482 benign inputs with no medium or higher findings, and 1,301 mixed inputs that triggered the expected detectors. Live provider quotas and keyed lookups were outside this test.

## Restart check

After a controlled service restart with no desktop dashboard, both data sources resumed. Thirty seconds after the first active readings the collector recorded 3,324 ETW transfers and 2,179 packets on 8 interfaces with zero automatic pauses. Windows itself was left running. The check confirms the configured startup mode and recovery from service restart. It does not cover a full reboot, all network adapters that might appear later, or a full day of load.

The Npcap installation on this machine had administrator-only capture disabled. For shared devices, review driver access with the device administrator. See the [service guide](service.md) for startup, limits and recovery.
