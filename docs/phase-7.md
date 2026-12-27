# Phase 7 · Advanced response

The Response page is available from the dashboard, tray and Settings. Its switches control which actions are available. Turning one on never starts an isolation session, stops a process or creates a block. Saving preferences does not change the exceptions in a running session. Changes are recorded locally in `config_audit`.

![Response and exceptions](images/response.png)

## F7.1 · Review a live process

Select an alert and choose **Contain…**. The initial selection saves a snapshot. The command-line preference follows **CaptureCommandLine**. The executable copy, temporary block, termination and child termination require separate selections. Review lists the actual target paths and PIDs. Confirmation defaults to unchecked.

![Containment review](images/contain.png)

The snapshot is saved in `%LOCALAPPDATA%\NetWatch\evidence\alert-<id>\<run-id>\`. Repeated reviews retain older runs. **Open snapshot** and **Copy folder** point to the newest successful run. Alert JSON includes a local snapshot reference. The contents stay on this computer.

| File | Contents |
| --- | --- |
| `process.json` | Alert and current contexts, SHA-256, collection time, limitations and optional sanitised command |
| `tree.json` | Ancestors and verified descendants identified by PID and creation time |
| `connections.json` | Current IPv4 and IPv6 TCP entries and up to 10,000 retained flows for the same PID and creation time, open flows first |
| `modules.json` | Loaded module names and paths, SHA-256 and local signature status where readable |
| `sample.zip` | Optional AES-256 ZIP containing the executable as `sample.bin` with the conventional password `infected` |

Treat this directory as sensitive. The password is public. Masking common command-line secret flags cannot cover every possible format. Keep binary collection off unless necessary. Never execute an extracted sample. These case files persist until manually removed and are independent of PCAP expiry. A failed write can leave a `.partial` folder. No later containment step runs if saving evidence fails.

The process must still match its path, PID and creation time. The executable hash must match any recorded hash. [Tool Help](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/ns-tlhelp32-processentry32w) supplies parent IDs. A child must have a verified parent instance and a later start time. [IP Helper](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) supplies the TCP table. Access restrictions, a changing process tree or a connection closing during collection can leave gaps. Command retrieval is best effort. Review notes for incomplete collection.

The operation checks the target list, saves the evidence, optionally creates a timed path block, then stops selected descendants deepest first and finally the subject. Each stop reopens and checks the instance, holds the process handle and checks [IsProcessCritical](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocesscritical). It refuses unknown critical status, NetWatch itself and protected names including System, csrss, wininit, services, lsass, smss and winlogon. A shared svchost target displays an additional warning. Children started after review are outside the approved list. [Termination](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.kill) is irreversible. A later error can leave earlier actions in place. Check **Firewall rules** to remove a confirmed block early. The block affects every instance using that executable path.

The ZIP writer uses [SharpZipLib 1.4.2](https://www.nuget.org/packages/SharpZipLib/1.4.2) with its [MIT notice](licenses/SharpZipLib-MIT.txt). No specimen is included in the repository or release.

## F7.2 and F7.3 · Timed Windows Firewall defaults

**Keep local console access.** An incorrect allowlist can cut remote access. The expiry clock runs inside NetWatch. After a crash the firewall can retain the changes until the next successful startup under the same account. Do not rely on the timer while the application is stopped.

| Mode | Profile defaults changed | Exceptions added by NetWatch |
| --- | --- | --- |
| Lock Down | Outbound Block | Management, selected DNS resolvers on UDP and TCP 53, configured NetWatch export endpoints and optional update servers |
| Host quarantine | Inbound and outbound Block | Management only |

All Domain, Private and Public profiles must be enabled. Existing rules remain intact. [Windows Firewall precedence](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules) permits explicit allow rules to override a default block. Explicit block rules can prevent an exception from working. Group Policy and pre-existing connections can also affect the result. These controls do not guarantee complete network isolation.

Use one address, port and optional protocol per line. A management entry such as `192.0.2.0/24 3389 TCP` permits inbound traffic from that subnet to the local port and outbound traffic to that remote port. Update entries take individual IP addresses. Extra resolvers take one address per line. Replace documentation addresses with your own endpoints. Quarantine adds no DNS or export rules. The review step resolves enabled export hosts via the system resolver and limits export rules to the current executable. Review the resolved addresses before confirming.

Before writing through [INetFwPolicy2](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwpolicy2), the application commits the prior defaults, session ID, exception list and expiry to SQLite. Session rule names start with `NetWatch_lockdown_` or `NetWatch_quarantine_` and contain a unique ID. Only matching NetWatch-owned rules are removed. A second session cannot overwrite an existing recovery plan. The default 15-minute interval is adjustable from 1 to 120 minutes. Each extension adds 15 minutes within that bound.

The dashboard banner and tray show the active mode. The timer checks wall-clock and monotonic elapsed time independently of automatic refresh, DNS and ETW. **Exit Lock Down** or **Exit Host quarantine**, timeout, normal application shutdown and next startup all use the same restoration path. Incomplete restoration remains journalled for retry. Keep NetWatch running if the banner reports recovery. If Windows policy prevents restoration, check the health log and the three profile defaults locally before clearing any data. Preserve the database until recovery succeeds.

## F7.4 · Domain blocks

Choose **Block domain…** on a destination or select domain scope from an alert. The preview uses system DNS and unexpired A or AAAA observations in `dns_events`. Answers without TTL have a five-minute cache lifetime. Only public, non-local unicast addresses are eligible. The review caps dynamic blocks at 256 addresses and refuses oversized results. Shared addresses in recent traffic or DNS, and known CDN provider names in the local cache, trigger a warning. A missing warning cannot rule out shared hosting.

Confirmation authorises both directional rules and future address changes. The default refresh interval is ten minutes with a 15-second scheduling check. A journal entry precedes each address change. If either rule fails to update, NetWatch attempts to restore the previous address pair and retries incomplete rollback. A failed resolution with no valid cached answer retains the last working pair and schedules another attempt. Disabled refresh pauses lookups. Legacy static blocks stay static. **Firewall rules** shows addresses, next scheduled refresh, warning, expiry and linked alert. Unblocking removes both directions and the refresh schedule.

## Upgrade and verification

Schema v10 adds `response_session`, `response_snapshots` and `domain_refresh`. The existing migration path backs up prior databases and preserves historical rows. No ETW provider definitions or event IDs changed. PCAPNG time conversion now uses integer arithmetic to preserve exact millisecond timestamps.

Run the following on Windows with .NET 10.

```powershell
dotnet test NetWatch.sln -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase7
dotnet run --project tests/NetWatch.Smoke -c Release -- --response-read
dotnet run --project tests/NetWatch.Smoke -c Release -- --profile-long
```

The phase tests use synthetic processes, an in-memory firewall and reserved test addresses. They exercise restoration after partial failure, clock changes, restart, duplicate sessions, stale PIDs, protected names, encrypted archive round trips, DNS rotation, cache expiry, rollback and concurrent removal. The separate Windows check reads real profile defaults, constructs unregistered COM rules and snapshots the smoke process in a temporary directory. It does not change host firewall policy or terminate a running process. Actual enforcement, loss of a remote session and live termination still require a disposable Windows VM with console access. The idle benchmark uses 14 days of data with capture and automatic refresh off.
