# Detection and response

The [V3 policy](phase-1b.md) replaces the earlier grading, learning, notification and suppression rules below. [Phase 2](phase-2.md) describes the current storage pipeline and supersedes the earlier transfer-journal description below.

## Phase 0 design

The ETW callback uses a nonblocking, bounded channel. A worker combines transfers within a batch and commits up to 500 observations or every five seconds. The existing dashboard keeps its separate byte aggregates. Each new row is a transfer observation, not an inferred socket lifetime. DNS fields unavailable from the current provider remain unknown. Hourly rollups, exact connection boundaries and registered-domain normalization are reserved for phase 2. Until then the observed name is the destination key, falling back to IP. The SQLite backup uses the online backup API to include committed WAL pages. Backups and recorded command lines can contain private information. Protect the entire data directory.

A detector contributes its largest recent weight once per subject. Round the independent probability formula once at the end. Thus 40 + 40 + 30 gives 75, and 30 + 20 gives 44. A higher signal can escalate immediately. New evidence after disposition starts a new alert. Suppressed evidence is retained with zero weight. Scope is an exact intersection of all specified fields. The grid shows recent history including informational records. High and Critical notifications have a persisted highest-notified level. Medium has a passive amber tray badge. The VirusTotal banner remains independently dismissible. The alert list is capped to protect UI memory.

The replay command takes one JSON object per line, using the properties of `RawEvent`. It creates a separate sibling directory containing replay.db and alerts.jsonl. It bypasses ETW, response actions, lookups, the system tray and production history. Only use trusted local event files. Example input follows.

```json
{"flow":{"timeMs":1800000000000,"process":{"path":"C:\\Apps\\example.exe","pid":211},"remoteIp":"192.0.2.5","port":443,"sent":100}}
```

Test-only NuGet dependencies were checked against their package manifests. xunit 2.9.3 and xunit.runner.visualstudio 3.1.5 use Apache-2.0. Microsoft.NET.Test.Sdk 17.14.1 uses MIT. They are separate from the published client. Production uses the existing TraceEvent and Microsoft.Data.Sqlite packages plus platform APIs.
