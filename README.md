<div align="center">

<img src="docs/images/NETRA-logo.png" width="338" alt="NETRA">

# NETRA

Fork of [saeedkazemi-prod/NetWatch](https://github.com/saeedkazemi-prod/NetWatch) · Based on [v1.1.1](https://github.com/saeedkazemi-prod/NetWatch/releases/tag/v1.1.1)

**Learn where your Windows PC connects. Investigate the destinations you don’t recognize.**

English · [فارسی](README.fa.md) · [العربية](README.ar.md)

Windows x64 · .NET 10 · GPL-3.0-only

**[Download NETRA 2.1.3](https://github.com/mojtaba13133/NETRA/releases/tag/v2.1.3)** · [SHA-256](https://github.com/mojtaba13133/NETRA/releases/download/v2.1.3/SHA256SUMS.txt) · [Changelog](CHANGELOG.md)

**Trust review → Vendor services** now has a switch for each official hostname. Turn off `api.github.com` to restore routine checks for every program. Files served by `raw.githubusercontent.com` are handled separately for each program. **Save services** applies changes immediately without closing the review. [How trust works](docs/phase-1b.md)

[Get started](#get-started) · [Investigation](#investigate-a-connection) · [How detection works](docs/architecture.md) · [Build a release](docs/release.md)

</div>

![NETRA overview with transfer history, applications and connections to review](docs/images/atlas.png)

## Why look at destinations?

At 10:15 you install an editor. At 10:18 your PC starts contacting a new subdomain every minute, even after you close the editor. Your connection feels fast. **How do you decide whether this is an update check or something you should investigate?**

NETRA gives you a history of the destinations this Windows PC contacted. You know which app you opened, which account you signed into and when you stopped working. That can explain activity that is hard to distinguish across thousands of endpoints in a security operations center. Start with one normal day. Compare it with the hours after an installation or an unexpected alert.

### What can I find?

| Observation | What to check in NETRA | A possible explanation |
| --- | --- | --- |
| A small request repeats after a patch | Find the domain in **Sites & servers** (**Destinations** in advanced mode). Compare the first connection with the installation time and inspect the process tree. | A background updater may be documented by the vendor. An unknown helper contacting an unrelated domain needs more investigation. |
| A familiar browser reaches a new address | Compare **DNS** answers, subdomains and the timeline with the site you opened. | A shared CDN can serve many unrelated sites from the same IP. |
| Traffic continues after work | Compare the hourly report with scheduled backups. Check transfer direction and how often the destination returns. | A scheduled sync may explain the volume. A small repeated upload can still matter. |

### Why antivirus exclusions matter

A cracked installer, patch or key generator might ask for an antivirus exclusion. That gap can let an information stealer, keylogger or miner go unnoticed. A stolen session token may fit into a small request. A fast connection and a familiar parent process cannot rule out compromise. Keep protection enabled and avoid untrusted installers. [Microsoft explains the risks of exclusions](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/virus-and-threat-protection-in-the-windows-security-app).

For monitoring exclusions, choose a specific IP, range or domain. A domain exclusion may cover its subdomains. A trusted process can start another program, so verify the actual destination. **Filtering the view, suppressing an alert and blocking network access have different effects.** Blocking a shared IP can break unrelated services. An attacker can change addresses, and a block cannot remove malware or invalidate a stolen session. If compromise seems likely, isolate the device, get help and secure accounts from a clean device. See the [FTC malware recovery guide](https://consumer.ftc.gov/articles/malware-how-protect-against-detect-and-remove-it).

**Before you start** — You need a basic understanding of IP addresses, IP ranges, domains, subdomains and DNS records. You decide which connections are suspicious. NETRA provides observations and context. It cannot determine the contents of encrypted traffic. You can start locally without an API account. Screenshots use example data.

[First-run introduction](docs/images/purpose-en.png) · [Offline handbook](docs/guide.html#en) · [Investigation map](docs/images/map.png)

| First launch | Alert evidence |
| --- | --- |
| [![First launch](docs/images/purpose-en.png)](docs/images/purpose-en.png) | [![Alert evidence](docs/images/alerts.png)](docs/images/alerts.png) |
| Investigation map | Reports |
| [![Investigation map](docs/images/map.png)](docs/images/map.png) | [![Reports](docs/images/reports.png)](docs/images/reports.png) |

## Get started

> The NETRA 2.1.3 release uses a self-signed project certificate. Windows may show an unknown publisher warning. [Check the signature and package hashes](docs/release.md#verify-the-download) before running it.

Choose the installer for continuous recording or the portable ZIP for a session on a trusted PC. Both x64 packages include the .NET runtime.

| Package | Best for | How to start |
| --- | --- | --- |
| [NETRA-2.1.3-Setup-x64.exe](https://github.com/mojtaba13133/NETRA/releases/download/v2.1.3/NETRA-2.1.3-Setup-x64.exe) | Continuous monitoring | Run Setup and keep **Open NETRA** selected. Read the introduction, then review the collector, packet metadata, feeds and online lookups. |
| [NETRA-2.1.3-Portable-x64.zip](https://github.com/mojtaba13133/NETRA/releases/download/v2.1.3/NETRA-2.1.3-Portable-x64.zip) | A session on a trusted PC | Extract the whole ZIP and run `NETRA.exe`. No desktop installer is required. The first-run defaults leave the service uninstalled. |
| [NETRA-2.1.3-Source.zip](https://github.com/mojtaba13133/NETRA/releases/download/v2.1.3/NETRA-2.1.3-Source.zip) | Review and rebuild | Extract to a clean directory and follow the [build instructions](docs/release.md). |

1. Compare the package's SHA-256 digest with `SHA256SUMS.txt` from a trusted release. Run only on a PC you are authorized to monitor. Live capture requires administrator rights.
2. Setup and the first screen default to English. Choose Persian or Arabic in the menu above the introduction. Read the destination primer before choosing collection options. Reopen it any time with **F1**. Use **Simple mode** for a short explanation, or turn it off for scores, command lines and technical evidence.
3. Review the preselected options. The automatic collector can record before sign-in and after the tray closes. Packet analysis offers the [official Npcap installer](https://npcap.com/guide/npcap-users-guide.html) if needed. The driver has separate terms. Leave packet analysis off for Windows ETW alone.
4. Open **Status** to verify collection. Press **F1** for an eight-step tour and 31 searchable lessons. Open `docs/guide.html` in the extracted package to read offline.

> **Visibility** · Hide Iran IPs starts enabled. Clear it for a full review. The filter uses destination IPs, keeps recognized Cloudflare addresses visible and does not erase history. Country assignment can be inaccurate and cannot establish trust. [Filter details](docs/display.md)

## Investigate a connection

A utility sends data every minute while its main window is closed. Is it syncing your files or doing something unexpected?

| Question | Where to look |
| --- | --- |
| Which program was running? | Select the alert. Compare the executable path, parent, publisher and time with the application you installed. |
| Why was it flagged? | Open the summary or click a reason. Check the sample count, typical interval, transfer volume and possible routine explanations. |
| Has this happened before? | Press **Ctrl+K**. Search by app or destination, follow the timeline, then inspect the process tree, graph or map. |
| What should I share? | Copy a summary, one cell or a paragraph. Remove usernames, arguments, internal hosts and private addresses before sending it. |
| Is action necessary? | Compare other evidence before blocking. Blocking a shared IP can disrupt several sites. Isolation can disconnect remote support. Read the recovery instructions first. |

[Alerts](docs/images/alerts.png) · [Process tree](docs/images/tree.png) · [Map](docs/images/map.png) · [Reports](docs/images/reports.png) · [Response and recovery](docs/phase-7.md)

## Signals and limits

- **Attribution** combines kernel ETW events, observed DNS answers and process metadata. A DNS request alone does not establish a connection. Encrypted payloads and missing history limit what can be inferred.
- **Behavior** includes recurring connections, uncommon transfers, unusual DNS patterns, newly registered domains, process identity checks and optional TLS metadata. First seen locally and recently registered are separate facts.
- **Prioritization** combines weighted signals with evidence tiers and a learning period. Treat the score as triage guidance. The [architecture notes](docs/architecture.md) explain the formula, assumptions and sources of false positives.
- **Reporting** includes time ranges, hourly heatmaps, charts, CSV, optional JSON Lines, Syslog and Splunk HEC. Display filters do not anonymize raw evidence or independent exports.

## Appearance

Choose **Appearance** in the sidebar. Select a preview and apply it to keep the theme. Closing the preview restores the previous palette.

![Seven palette previews](docs/images/themes.png)

New profiles start with Atlas. Search for a domain or IP from At a glance (Overview in advanced mode) to filter local history for the selected period. This shortcut does not submit your query to an online lookup service.

[Atlas](docs/images/atlas.png) · [Midnight](docs/images/theme-night.png) · [Porcelain](docs/images/theme-day.png) · [Black Cherry](docs/images/theme-crimson.png) · [Terminal](docs/images/theme-terminal.png) · [SOC Carbon](docs/images/theme-ops.png) · [Supernova](docs/images/theme-nebula.png)

## Data, credentials and upgrades

Settings and encrypted credentials live under `%LOCALAPPDATA%\NetWatch\` for compatibility with the earlier application. Windows DPAPI binds `settings.credentials.dat` to the Windows profile. The installed and portable editions share this profile. A copied ZIP contains no credentials. Keep the profile intact during updates. A different account or PC may require new keys.

| Optional integration | What it adds |
| --- | --- |
| VirusTotal | Destination reputation and optional hash checks |
| AbuseIPDB and IP-DB | Independent views of IP reputation |
| abuse.ch | Keyed threat feeds, subject to provider access |
| RDAP, Robtex and geographic data | Registration dates, observed domain associations and approximate locations |
| Splunk HEC | Optional delivery of selected events with a separate token |

Online requests can disclose IPs, domains or hashes. Review provider permissions, quotas and data-sharing rules. Automatic service history is kept separately under `%ProgramFiles%\NetWatch\ServiceData`. Uninstalling the desktop preserves local data and leaves the separately installed driver in place. See [service management](docs/service.md) and [security reporting](SECURITY.md).

## Development

On Windows with the x64 .NET 10 SDK, open PowerShell in the repository root.

```powershell
dotnet restore NetWatch.sln --locked-mode
dotnet test NetWatch.sln -c Release --no-restore
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/screens
```

[Release checklist](docs/release.md) · [Validation](docs/validation.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Origin and license

NETRA is a derivative of [NetWatch v1.1.1](https://github.com/saeedkazemi-prod/NetWatch/releases/tag/v1.1.1), created by [Saeed Kazemi](https://github.com/saeedkazemi-prod) with support from [Zaraban Security](https://zarabansec.com/). Original copyright © 2026 Saeed Kazemi. This fork changes the product name, interface, detection workflow and packaging. It is distributed under [GPL-3.0-only](LICENSE). See [third-party notices](docs/licenses) and the corresponding source archive.
