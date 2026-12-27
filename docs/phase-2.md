# Phase 2 · Connection and DNS history

See [Phase 3](phase-3.md) for schema v5 and the current replay results. This report covers the Phase 2 checkpoint. The database schema advanced from 2 to 3. [V3 Phase 1B](phase-1b.md) adds schema v4 and updates the evidence and learning rules on top of it. No driver, packet module, network probes or automated enforcement were introduced. The tracker consumes the existing local ETW stream. The release includes the raw Public Suffix List and works offline.

## F2.1 · Connection lifetimes

The typed TraceEvent classic kernel subscriptions use NetworkTCPIP. Their event names and payload accessors were checked in the restored Microsoft.Diagnostics.Tracing.TraceEvent 3.1.30 assembly. This avoids applying the separate manifest Kernel-Network opcode table. See [Microsoft's classic TCP/IP events](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip) and [UDP/IP events](https://learn.microsoft.com/en-us/windows/win32/etw/udpip).

- Process attribution reads the named PID or the inspected typed payload location. Modern typed transfer and connect payloads use the first DWORD. Legacy TCP receive uses its separate layout. Unknown layouts fall back to a named payload field or Unknown. A network header thread is never used as a substitute.
- The worker enriches each event and indexes active connections by process ID, creation time, transport, local address and port, remote address and port. The path distinguishes unknown generations when creation time is unavailable. Reuse cannot always be resolved for inaccessible or already exited processes.
- A connect or accept opens the tuple. First data can open a missed connection. A repeat connect or reconnect starts a new lifetime. Disconnect or process exit closes it. TCP and UDP timeouts default to 120 and 60 seconds. A timeout preserves the last observed timestamp. Open rows become closed on graceful shutdown. Startup marks orphaned rows closed at their last committed observation. UDP port 443 gets a `quic` hint without asserting the transport contents.
- An observed TCP attempt ending before 3,000 ms without payload gets `short_failed=1`. Reconnect completes the preceding attempt. A tuple-bearing failure can be correlated. The inspected [TcpIp_Fail](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-fail) supplies only protocol and failure code. Health counts unassignable failures separately. A lone disconnect, idle expiry or shutdown does not prove a refused connection. The flag is a heuristic.
- The worker publishes dirty lifetimes in batches of 500 events or after five seconds, including idle sweeps between transfers. Each active row retains the same SQLite ID across updates. A storage-only close does not retrigger host rules. A bounded channel keeps database work off the capture callback. If it overflows, the dashboard still receives transfer deltas in a separate in-memory batch. Health reports missing detailed events.

The time-window reader returns snapshots ordered by start time and ID. To inspect one series use the following parameterized query.

```sql
SELECT id, ts_start_ms, ts_last_ms, bytes_sent, bytes_recv, short_failed, closed
FROM flow_events
WHERE image_key = $image AND dest_key = $destination
  AND ts_start_ms BETWEEN $from AND $to
ORDER BY ts_start_ms, id;
```

## F2.2 · DNS provenance

The installed Microsoft-Windows-DNS-Client manifest was inspected with Get-WinEvent. Its GUID is `1c95126e-7eea-49a9-a3fe-a378b03ddb4d`. Event 3006 provides question metadata. Event 3008 provides QueryStatus and QueryResults. On this host 3020 reports per-interface Status and results. Debug mode logs provider field names, question, type, status, PID and event ID for these three events to `dns_debug`. It defaults off. The debug history follows raw expiry.

Query name, type, PID and available generation identify repeat observations. Completed queries take precedence over starts. Unanswered starts become unknown after 60 seconds or at shutdown. The default duplicate window is 1,000 ms. Empty result sets are retained. The requesting PID may be a Windows service. DNS response addresses may include additional records. They are evidence of observed addresses and cannot establish authoritative ownership. The provider does not supply TTL, so ETW TTL stays null. Debugging and raw history can reveal private hostnames.

Status values were checked against [WinDNS.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/WinDNS.h), [winerror.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/winerror.h) and [Microsoft system error codes](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--9000-11999-).

| Windows status | Stored outcome |
|---|---|
| 0 | NOERROR |
| 9001 / 9002 | FORMERR / SERVFAIL |
| 9003 | NXDOMAIN |
| 9004 / 9005 | NOTIMP / REFUSED |
| 9501 | NODATA |
| Other numeric values | WINDOWS_ followed by the original number |
| Missing | NULL |

`Enrich/PublicSuffixList.cs` implements offline [PSL matching](https://github.com/publicsuffix/list/wiki/Format), including IDN conversion, longest-match rules, private suffixes, wildcards and exceptions. The snapshot in `Resources/public_suffix_list.dat` is the [original list](https://publicsuffix.org/list/public_suffix_list.dat) dated 2026-12-18, SHA-256 `6B5C49CE1C462B04EBEAB445561F046FBA96546DE629DF84C0B10765015D278C`. It ships as a separate, unmodified [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/) source file with its notice. Section 3.3 allows larger works. No new NuGet dependency was added. Replace the data file only with a reviewed official snapshot and restart. Missing or unusable data leaves registered domains null and uses the remote IP for grouping. The complete observed name remains available for alert pivots and exact-host checks. Existing hostname-based pairs remain intact and can appear new once when regrouped.

## F2.3 · Storage and expiry

The pre-upgrade SQLite online backup includes committed WAL data. The migration adds columns and tables in a transaction. Prior JSON snapshots remain readable as closed observations and do not fabricate historical socket boundaries. New flow and DNS rows refer to a shared process record. The original process, destination and start-time index is preserved. Additional indexes support remote IP, registered domain and open-flow lookups. A partial domain index omits bare-IP rows. All raw and hourly timestamps are UTC Unix milliseconds. Legacy reports retain local day and minute labels.

Settings → Storage exposes switches, raw and hourly limits, maintenance hour, timeouts, short-failure window, DNS deduplication, diagnostic logging and weekly compaction. Defaults live under `detectors.Storage`. Reset defaults updates the editor. Save commits the changes.

Maintenance checks every ten minutes. The default local maintenance hour is 03:00 with catch-up on startup. The raw cutoff is 14 days and the hourly cutoff is 180 days, both measured from the event hour. Only complete UTC hours qualify. Each flow contributes its lifetime counters to its starting hour. If a lifetime in an expired hour remains open, that hour waits for its final counters. DNS rollups count distinct non-apex question names below a registered domain. Unattributed questions use empty grouping keys. Older raw data beyond the hourly window can expire directly.

Each eligible hour is its own SQLite transaction. It computes exact distinct counts before deleting chunks of up to 2,000 raw rows. A failed transaction leaves both the originals and prior totals intact. Automatic retention never purges alerts, suppressions, process identities, baseline history, backups, audit records or file exports. Plan separate protection and disk capacity for those. The weekly [SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html) runs during the configured hour after a disk-space check. It can delay other writers and may require twice the database size in free space.

## F2.4 · Report compatibility

The historical `connections` and `samples` counters share a transaction with the detailed batch. Only individual transfer deltas are accumulated into local minute and day totals. Connect, close and repeated cumulative snapshots add no bytes. The independent 60-day sample policy remains in place. Disabling connection history still allows host rules and the dashboard. Disabling DNS history leaves the existing in-memory name cache available. When hourly SIEM delivery is enabled, transfer increments go into the actual traffic hour so a connection crossing the boundary cannot repeat its earlier volume.

## Offline verification

```powershell
dotnet build NetWatch.sln -c Release
dotnet test tests/NetWatch.Tests -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase2
dotnet run --project tests/NetWatch.Smoke -c Release -- --volume
dotnet run --project tests/NetWatch.Smoke -c Release -- --profile
```

The test suite includes process and tuple reuse, IPv4 and IPv6 address handling, clock boundaries, QUIC hints, short failed attempts, an actual five-second asynchronous flush without ETW, migration from v2 with backup, legacy totals, hour-spanning SIEM delivery, domain scoping, PSL cases, missing answers, debug-only events, retention and weekly vacuum scheduling. An injected SQLite failure during deletion of the second chunk verified rollback and exact distinct counts on retry.

The volume replay models 24 hours with 100,000 TCP connections. Each connection has an open, a data event and a close, with 64 bytes sent and 1,024 received. The test checks the indexed chronological sequence, every closed lifetime and the totals in all three stores. The fixture generated no browser alerts. The complete checkpointed database occupied **19,972,096 bytes (19.05 MiB)**, above the roadmap's approximate 15 MB. The figure includes all indexes and compatibility tables. Long image keys and domains, many separate hosts and extra DNS queries can increase it. The idle UI test with 20,160 minute samples and 20,160 observations over 14 days measured **1.33% total CPU and 130.1 MiB working set** over ten seconds with ETW and automatic refresh off. It does not measure live collection or 1.4 million flows.

### Replay input

Use `NetWatch.exe --replay events.jsonl`. Each line contains a RawEvent. A missing flow kind is a transfer for compatibility. Supported kinds are Connect, Accept, Transfer, Disconnect, Reconnect and Fail. Example input uses reserved addresses only.

```json
{"dns":{"timeMs":1800000000000,"eventId":3008,"qName":"edge.example.co.uk","qType":1,"queryStatus":0,"answers":["192.0.2.9"]}}
{"flow":{"timeMs":1800000000010,"process":{"path":"C:\\Apps\\chrome.exe","pid":211,"createdMs":1799999999000,"signature":"Valid"},"kind":"Connect","protocol":"TCP","localIp":"10.0.0.4","localPort":50001,"remoteIp":"192.0.2.9","port":443}}
{"flow":{"timeMs":1800000000050,"process":{"path":"C:\\Apps\\chrome.exe","pid":211,"createdMs":1799999999000,"signature":"Valid"},"localIp":"10.0.0.4","localPort":50001,"remoteIp":"192.0.2.9","port":443,"received":512}}
```

The replay writes an isolated sibling directory with `replay.db` and `alerts.jsonl`. No provider queries, firewall changes or live ETW sessions are required. The published build was also tested with a synthetic DNS answer followed by an unsigned masquerading image. Its alert scored 95, retained the full hostname and grouped by the registered domain.

### Remaining assumptions

The local manifest and typed parser were inspected without starting or interrupting a privileged ETW session. The UDP payload layout on other Windows versions and service-mediated DNS ownership remain runtime assumptions. No TTL is inferred. Numeric Windows DNS statuses above have been verified. Scan and spray thresholds, RITA defaults and JA3S licensing belong to later phases and remain unverified. Phase 3 detectors are outside this release.
