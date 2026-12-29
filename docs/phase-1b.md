# V3 · Evidence, learning and trust

This is the historical Phase 1B report. See the [Phase 3 report](phase-3.md) for the current behaviour rules and admission score.

This checkout started from the local Phase 1 implementation. The [Phase 2 checkpoint](phase-2.md) had already been built and tested before the two identical V3 revisions arrived. V3 adds Phase 1B on top of the existing history. No Phase 3 detector, driver, packet capture, active probing or unattended response has been added.

## N1 · Reading evidence

| Level | Placement | Rule |
| --- | --- | --- |
| T0 | Observations | Weak evidence below the first severity boundary |
| T1 | Review queue | One family with meaningful weight |
| T2 | Alerts and amber tray | Two or more independent families |
| T3 | Alerts and red tray | A dated and sourced feed match, thresholded VirusTotal report, verified core-name and path mismatch with non-Microsoft signature evidence, or recorded ETW session stop |

Detector family is independent from score. The engine retains the strongest recent contribution per detector and multiplies the remaining fractions. High and Critical require at least T2. Alerts group by image identity and registered domain, with a remote IP fallback. **Verify facts** shows copyable PowerShell commands for the present file, recorded identity, report links and retained connection IDs in the correlation window. The present file may have changed. The evidence JSON preserves the measured values, timestamp, weight and source references. An indicator alone cannot establish that a host is compromised.

## N2 · Learning and admission

The persisted window starts at first launch or baseline reset, retaining an existing Phase 1 start time on upgrade. The default is seven days with a three-day configured minimum. Use the header to extend one day, restart or finish early. Learning findings remain available separately. Baseline-derived first-seen signals populate local history without generating alerts. A supplied periodic signal can be recorded as a learning finding. A preliminary banner is enabled by default for externally checkable evidence only. A silent banner gives an opportunity to verify time-sensitive evidence before the observation period ends. No learning toast, coloured warning tray or live SIEM alert is sent. The offline replay file includes local findings for inspection. Filter on the learning field.

High-risk rules and reputation hits mark the pair for review. Rows stay in historical storage with needs_review set and are excluded from normal baseline counts. At the end of learning, an admission check groups retained flow starts by image and registered destination. The initial local screen uses median gaps and median absolute deviation, up to 512 gaps by default, with ten starts required. Regularity is 100 × max(0, 1 − MAD / median). The default hold threshold is 70. This simple screen can flag legitimate scheduled software. It is an interim admission check pending F3.1. Strong injected beacon evidence is also held. The full Phase 3 behaviour score, future feeds and TLS evidence remain separate work.

## N3 · Scoped trust

[MITRE T1102](https://attack.mitre.org/techniques/T1102/) and [DET0425](https://attack.mitre.org/detectionstrategies/DET0425/) motivate process-scoped matching on shared services. The ten initial entries include source and check date. They include [Windows certificate list delivery](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-trust), [GitHub download hosts](https://docs.github.com/en/code-security/reference/supply-chain-security/automatic-dependency-submission), [Edge updates](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-security-endpoints) and [Defender](https://learn.microsoft.com/en-us/defender-endpoint/configure-network-connections-microsoft-defender-antivirus).

- The signed catalog and the exact names in [VendorServices.cs](../src/NetWatch/Alerts/VendorServices.cs) require the expected port and a successful forward DNS answer matching the observed host, address, PID, creation time and image path within the configured interval. Missing DNS evidence grants no hostname exception. No IP ranges are shipped. A future reviewed single-vendor M365 range can qualify only through the signed process policy.
- **Vendor services** groups official names by company. Each exact hostname has a separate switch across programs. The default reduces first-contact, rarity and weak reputation noise. Switching it off restores normal checks. It does not open or close a firewall rule. An exact signed program match is still required for the single-vendor behaviour discount. Process context, active threat indicators and independent behaviour evidence remain eligible.
- [GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages), raw repository files, [Azure hosting](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover) and tenant storage use a separate program and hostname switch. These sites do not inherit an organization-wide exemption. A shared client outside the signed catalog can contribute a weak signal. Explicitly enabling its switch quiets that signal and routine evidence for that pair only. Historical alerts are retained.
- Catalog JSON is hashed with SHA-256. A pinned ECDSA P-256 public key verifies the detached signature on the manifest. The included snapshot uses a one-time local build key. It has no upstream publisher endorsement. No private key is in the workspace or ZIP. For ongoing updates, the maintainer must replace the public pin in TrustCatalog.cs in a reviewed release and sign that release's bundled catalog with their own certificate. Subsequent updates with that production key can be imported from extracted releases using **Manage profile**. Decreasing versions and bad signatures fail validation. No background update service or monthly task runs on end-user systems.
- Maintainers can run `tools/CatalogBuilder/Build-Catalog.ps1 -Inspect` with PowerShell 7.4 or newer. Use `-EndpointJson snapshot.json` for offline [Microsoft 365 endpoint sets](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service). For periodic manual refresh, use `-FetchMicrosoft365 -ClientRequestId <stable-guid>` or `-LearnPage <Microsoft-Learn-HTTPS-URL>`. Candidate hosts require source, terms, tenancy, signer and path review before inclusion. No source text is redistributed. The signing mode takes `-ApprovedCatalog <file> -SigningCertificateThumbprint <certificate> -Directory <output>`. The CLI was checked offline with a synthetic M365 set. No production certificate or live endpoint refresh was used.

## N4 · Review

The wizard is offered when learning ends and can be reopened in Settings. It reads retained external traffic only. An explicit skip or save starts the 48-hour ramp. Closing a pending wizard leaves it available from Settings. Use **Save services** for persistent changes without ending learning, or choose an expiry at **Finish**. The decisions can be revoked in **Manage profile**. Periodic pairs excluded by admission cannot be marked normal in the timing step. Needs review offers investigation, file-hash exceptions when a digest exists, and the separate firewall confirmation flow. Revoking a profile decision does not remove a firewall rule. Use **Firewall rules** for that action.

**What if** replays retained DNS and flows through the local rules and scoring engine in a separate temporary database, using proposed decisions and sensitivity. It reuses recorded findings for reputation inputs without external traffic. It deletes temporary files on normal completion. Missing history, a changed catalog, incomplete command lines, new DNS ownership, the initial baseline, and later changes in activity can alter the prediction. Profile transfers are local JSON. Decisions are audited, expirable and revocable. Blocked entries imported from another host never create firewall rules. A profile can reveal local paths, hashes and domains.

![Preview before applying choices](images/preview.png)

## N5 and N6 · Interruptions, storage and operations

Default settings allow five desktop notifications per local calendar day. Quiet hours run from 22 to 07. Equal start and end disable the quiet interval. Do Not Disturb silences all desktop notifications. Scheduled digest time defaults to 18:00. The digest shares the cap and remains readable in the dashboard. Review shows up to 20 items per day. Overflow remains in **All review items** and the digest. The weekly tuning suggestion requires at least ten graded items and 70 percent marked normal. It changes no settings automatically.

The alert grid fetches pages of 100 rows with one extra row to determine whether another page exists. Process and detector menus reflect the visible sample. Free-text search operates over the selected date range. Health history keeps the latest 500 rows. Local health logging uses a 512 KiB file and one previous file by default. Levels 0, 1, 2 and 3 mean off, information, warning and error. The size cap can also be set to zero. Raw flow export remains off by default.

Schema v4 extends alerts and seen_pairs and adds learning_state, review_items, trust_decisions, suppressed_log, trust_catalog and interruptions. An upgrade makes a local database backup. Legacy alerts remain available as ungraded history under Observations. Avoid opening a migrated database with the older executable. The daily counter records one row per detector and decision, including scaled signals. No individual suppressed alert row is required.

## N7 · Validation

Release built without warnings. All 59 xUnit tests passed. The WPF smoke harness exercised all six views, default startup, preliminary banner, all six wizard steps, history, offline dialogs, storage, charts and both themes.

| Replay | Result |
| --- | --- |
| Six signed application groups, 42 connections over seven days, default review and seven further days | Six catalog matches, zero T2 or T3 findings and notification budget respected |
| Unsigned temporary image using the same GitHub endpoint with a synthetic periodic signal | T2 with independent families |
| Periodic observation and dated feed evidence during learning | Zero desktop notifications, zero active alerts, quiet preliminary finding only for the dated evidence |
| Repeated unsigned image from day one | Excluded, review required, hash exception does not transfer to a different file |
| Nonzero preview and next-week replay | Seven predicted, seven observed |
| Absent, mismatched, stale or different-generation DNS | No vendor trust |
| 10,000 accounting increments | One suppression counter, no signal rows |
| 100,000 TCP connections in 24 hours | 300,000 events, ordered retrieval, zero browser alerts, equal 6,400,000 sent and 102,400,000 received bytes across three tables |

The checkpointed V3 volume database used 20,017,152 bytes or 19.09 MiB, higher than the 15 MB planning estimate. The last idle profile used 1.56 percent total CPU and 134.2 MiB working set during ten seconds with 20,160 observations and minute samples across 14 days. Live capture and automatic refresh were off. This fixture does not establish performance at 1.4 million retained connections. The published Windows build replayed an unsigned system-name fixture with a T3 score of 95 and preserved the full hostname and registered destination separately.

## Remaining assumptions from D.3

The exact VT limits of six destination engines and three file engines, daily budgets, timing score and feedback thresholds are tunable starting values. Vendor signers and paths vary by installation. Coverage of AI, developer and cloud services is deliberately limited to the curated entries. Numeric DNS status codes and the local event manifest were checked for Phase 2. DNS mediated by services may lack reliable process ownership, in which case vendor trust is withheld. UDP layouts on other Windows versions remain unverified. Classic [TcpIp_Fail](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-fail) lacks an attributable process and endpoint tuple and is counted separately. No live elevated ETW session, live firewall rule, autostart change or live reputation API call was tested. Scan thresholds, RITA defaults and JA3S licensing remain unverified for later phases.
