# How NETRA investigates a connection

The main design question is whether an observed connection fits the program and the user's activity. A fact is an observation such as an outbound transfer or a DNS reply. An inference is an interpretation such as periodic behavior. An operator decides what to do.

## Data path

```mermaid
flowchart LR
    E[Windows ETW] --> C[Collector]
    P[Optional Npcap] --> M[Packet metadata]
    C --> S[(SQLite history)]
    M --> S
    S --> D[Detectors]
    F[Local rules and cached lists] --> D
    D --> A[Evidence and priorities]
    A --> S
    S --> V[Filtered read views]
    V --> W[WPF desktop]
    W --> U[Operator review]
    U --> R[Confirmed response]
    W --> I[Optional external lookups]
```

| Boundary | Code | Responsibility |
| --- | --- | --- |
| Acquisition | [Collector](../src/NetWatch/Collector) and [Capture](../src/NetWatch/Capture) | Consume events, resolve process context, attribute packet metadata when possible and expose loss counters. |
| Storage | [Data](../src/NetWatch/Data) | Apply migrations, record flows, DNS, samples and alerts, retain or aggregate older records, and provide queries. |
| Detection | [Detect](../src/NetWatch/Detect) and [Alerts](../src/NetWatch/Alerts) | Generate signals, combine evidence, apply learning and suppression policies and build explanations. |
| Context | [Enrich](../src/NetWatch/Enrich) | Apply cached reputation, suffix, age and network information under provider settings. |
| Presentation | [WPF](../src/NetWatch/MainWindow.xaml) and [Controls](../src/NetWatch/Controls) | Select time ranges, explain alerts and pivot between processes, destinations and timelines. |
| Response | [Response](../src/NetWatch/Response) and [Firewall](../src/NetWatch/Firewall) | Confirm potentially disruptive changes and retain recovery state. |
| Deployment | [Monitoring](../src/NetWatch/Monitoring) | Manage service lifecycle, health and local data retention. |

## Why an observation is promoted

**Process identity.** A PID can be reused. Correlate timestamps, image path, creation time, parent and signature information when available. Missing attribution should remain uncertain. A familiar name or icon cannot authenticate a file.

**Periodicity.** The timing calculation measures the median interval, median absolute deviation and quartile skew. A stable interval can occur in an updater, remote-management client or synchronization agent. Activity across time windows and the other detector gates matter. Check the [behavior design](phase-3.md) before tuning a threshold.

**Transfers.** The transfer detector uses a median and a 95th percentile for historical context. Where dispersion is positive, it can compute a robust deviation as `(sent − median) / (1.4826 × MAD)`. With zero dispersion the deviation is undefined. Review actual bytes and available history in that case.

**DNS.** High label variability, failure rates, unusually long names and timing can point to activity worth checking. CDNs, tracking, antivirus and developer tools can produce similar patterns. Domain registration information can be incomplete. A name lookup alone does not establish a successful connection.

**Priority.** The [alert engine](../src/NetWatch/Alerts/AlertEngine.cs) combines contributing weights using `round(100 × (1 − ∏(1 − clamp(weight, 0, 100) / 100)))`. Weights of 60 and 50 yield 80. The number ranks evidence for review. Correlated observations, rule coverage and local policy prevent a probability interpretation. Evidence tier, learning state and notification rules separately govern visibility and delivery.

**Optional context.** Application and TLS fingerprints can be shared across products. IP location is approximate. Feed matches can refer to shared hosting. Compare the process, time, corroborating sources and observed endpoint before acting.

## Performance and privacy

- Keep event callbacks short. Retention and rollups control storage growth. Read [storage and attribution](phase-2.md) and [resource limits](phase-6.md).
- Investigation uses indexed event-time predicates, a bounded page, asynchronous queries, cancellation and a request generation check. Map and graph aggregates are bounded. Read [investigation](phase-4.md).
- [Display filters](../src/NetWatch/Data/Display.cs) use connection-local SQLite views. DNS-only names are resolved using grouped distinct answer sets. This prevents a repeated hostname from triggering a history scan per displayed row. Raw collection and detection operate on the base tables.
- The display cache uses local IPv4 and IPv6 ranges. Cloudflare exceptions and known network ownership override a hidden address. Retain uncertainty for unknown locations.
- The desktop owns [account credentials](../src/NetWatch/Storage/CredentialVault.cs). The service receives a restricted settings projection. Online enrichment and export delivery require the desktop.
- High resource use can temporarily pause packet analysis. Check the counters before interpreting a quiet window. The [live test notes](windows-check.md) report one machine's measurements.

## Compatibility

The solution, namespace and service retain internal NetWatch names. This preserves existing data, resources and response identities. The user-facing assembly is NETRA. Earlier [engineering notes](detection.md) document incremental designs. The current [service contract](service.md), [display behavior](display.md) and code take precedence when those notes describe an older phase.
