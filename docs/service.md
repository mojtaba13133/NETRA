# Running NETRA continuously

## First start

1. Use the NETRA x64 installer and open the desktop to finish setup. Approve the Windows prompt on a trusted device. The installer and first introduction open in English. Use the language menu on the introduction to switch to **فارسی** or **العربية** before continuing.
2. Review **Continuous protection**. The preselected Windows service collects network and application events on this device before sign-in and after the tray closes. Disabling the service option during a new installation keeps collection inside the desktop app. Administrator access is required.
3. Packet analysis reads headers and the beginning of each packet on active adapters. If the driver is missing, setup downloads a pinned release of the [official Npcap installer](https://npcap.com/#download) and verifies its SHA-256 digest. Check the licence and choose administrator-only access in the installer. To use ETW alone, clear the Npcap option. NetWatch does not redistribute Npcap. Saving short packet samples for serious alerts is separate and can expose sensitive information.
4. Review the preselected public lists, provider lookups, domain age and map options. Online checks can send public IP addresses, domains or requested file hashes to external providers. Disable both lists and online checks to avoid these downloads and provider queries. Local monitoring remains available. Network locations are approximate and may point to a proxy or hosting provider.
5. The optional key fields link to the providers. VirusTotal combines vendor findings and supports scheduled checks. AbuseIPDB shows abuse reports about an IP. IP-DB adds another reputation assessment. An abuse.ch key enables ThreatFox and URLhaus downloads when lists are enabled. Check the providers’ terms and quotas. Windows protects saved keys for the current desktop user. The collector receives local settings and enabled-feed flags without keys.
6. Apply the selections. If an earlier desktop session is active, save any unsaved edits before allowing the installer to close it. Setup copies existing local history and checks the new SQLite database. The old copy remains on disk. Follow the eight-step tour. **F1** opens all 31 lessons in the selected language.

[Language picker](images/choose-language.png) · [فارسی](images/welcome-fa.png) · [العربية](images/welcome-ar.png) · [English](images/welcome-en.png)

## What runs when

| Capability | Collector running, desktop closed | Desktop open |
|---|---|---|
| ETW flows, process context and DNS | Yes, subject to settings | Same collector |
| Packet metadata | With an enabled, available backend | Live counters in Settings |
| Local rules, cached indicators, retention and timed firewall cleanup | Yes, subject to settings | Same collector |
| New feed downloads, provider API requests, external export delivery, desktop notifications | Paused | According to settings |
| Review and response | History remains on disk | Use Investigate and the response controls |

**Settings → Collector service** shows status and counts. Use **Start** after a manual stop. Stopping causes a gap and may delay expiry of existing firewall blocks. **Update service** deploys the current trusted package, briefly restarting a running service. A stopped service stays stopped. **Remove service** unregisters automatic startup. History stays in place. Exit the tray and reopen NETRA to resume desktop-only monitoring. **Setup on next launch** opens the introduction and setup again.

An optional sign-in task starts the desktop for user notifications. It is independent of the automatic collector. If upgrading an older installation, check that any existing sign-in task launches the intended package.

## Before blocking

Open an alert and check the application path, time, size and destination. Compare with the user's activity, scheduled backups and updates. A new domain, unfamiliar country or single reputation report is a reason to check further. Shared servers host multiple legitimate applications. Check what depends on the target, especially VPN, remote support and sign-in services. Make sure another way to connect is available.

The [confirmation window](images/block-fa.png) explains the exact scope, direction, duration, changing DNS results and how to undo a block. Choose Cancel when unsure. A temporary block is usually easier to evaluate. An application rule can interrupt every instance at that path. An IP rule affects every application communicating with that address. A domain can resolve to shared addresses. To restore access, open **Firewall rules**, select the rule and unblock it. Reconnect any interrupted sessions manually.

## Operations

NetWatchCollector is a visible automatic Windows service under LocalSystem. Executables are deployed into versioned folders under `%ProgramFiles%\NetWatch`. Previous versions are retained for recovery. The collector database, configuration and any startup error are under `ServiceData`, restricted to administrators and SYSTEM. The public status file contains aggregate counters. Desktop settings stay under `%LOCALAPPDATA%\NetWatch`. Avoid running an earlier release against the active database.

Check service status without changing it.

```powershell
Get-Service -Name NetWatchCollector,npcap
Get-Content -LiteralPath "$env:ProgramFiles\NetWatch\status.json" -Raw | ConvertFrom-Json
```

Check whether the heartbeat is fresh and transfer counts advance while traffic is flowing. Packet counts and adapter counts are separate. If the driver starts late, the service retries an unavailable capture source. A sustained CPU or packet-rate limit temporarily pauses packet analysis. ETW remains independent. Check limitations and retention in [packet analysis](phase-6.md).

For read-only [display testing](display.md) without a service restart, use `NetWatch.Smoke.exe --verify-display` as administrator. For diagnostics on an authorised test machine, the published NetWatch.Smoke tool supports `--verify-collector` with elevation. It reads the live history in SQLite read-only mode, exercises all Investigate views and restarts the service once to verify recovery. The restart briefly interrupts capture. The report contains aggregate counters only. The default tests use isolated test databases.
