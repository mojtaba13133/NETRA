# Validation record for NETRA 2.1.3

| Test | Scope |
| --- | --- |
| Release tests | 242 passing cases reported by the .NET test runner, including hostname switch persistence, tenant isolation, DNS proof, first-contact history, DNS scope, independent corroboration, credential migration, restart, deliberate removal, unreadable data and conflicting edits. |
| Desktop smoke test | 163 checks in the WPF harness including vendor switch changes, direct save and reload, destination search, the introduction in all three languages, the seven palettes, theme cancellation and persistence, real Persian glyph rendering, links, app icons and all 31 lessons per language. |
| Installer rehearsal | The isolated installer script installs twice, compares installed bytes with the payload, runs replay and removes the test copy. |
| Offline replay | The acceptance run checks for zero medium or higher groups on 482 benign inputs and checks detector coverage on 1,301 mixed inputs. These fixtures do not estimate real-world accuracy. |
| Dependency check | The configured NuGet source reported no known vulnerabilities in the scanned direct or transitive packages at review time. This result can change. |

On an isolated copy of a Windows collector database, the updated provider passed SQLite integrity checks before and after the rehearsal. The review also exercised all observed official hostname switches inside a rolled-back transaction. The test read the saved alerts, verified their export schema and IDs, exercised five investigation views, changed column widths, navigated from the country map to results, cancelled running queries and rendered the Persian map. A separate live Npcap test verified adapter input and metadata parsing with packet storage disabled. No captured data is included in the repository or release.

A previous read-only query run against a retained local archive returned 501 search records in 1,584 ms, 501 timeline rows in 15 ms, seven tree roots in 1,048 ms, 85 graph groups in 248 ms and 323 map groups in 1,291 ms. These are query timings for one machine and time range. No saved connection details are included.

The [earlier collector measurements](windows-check.md) document live interaction and regression testing of the investigation pipeline before the NETRA branding change. Keep those observations separate from isolated desktop and installer checks.

## Reproduce the checks

Use the [build instructions](release.md). All normal smoke checks use test data and a temporary directory. For read-only timing on a retained local database, point the smoke harness at an authorized copy.

```powershell
dotnet run --project tests/NetWatch.Smoke -c Release -- --history-display C:\TestData\copy.db
```

For a live service, run the published test tool as administrator with `--verify-display`. It opens the live SQLite database read-only, exercises five WPF views and reports aggregate timings. The distinct `--verify-collector` option also restarts the service and interrupts recording. Use it only during a planned test.

Neither offline replay nor a reader test verifies the full elevated installer, a reboot, external provider credentials, firewall recovery under all conditions or behavior on every Windows configuration.
