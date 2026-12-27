# Phase 6 · Optional packet analysis

NetWatch continues to collect ETW events with packet capture disabled. In **Settings → Packets**, review the notice, check the selected backend and save to start or stop capture without restarting the application. The global detector switch must be on. DNS, TLS, protocol checks and ICMP have separate controls. Raw evidence requires a second opt-in. No packet data is sent to a lookup service by this module.

![Capture settings and health](images/packets.png)

## F6.1 · Capture and correlation

- **Npcap** is the default for a personal installation. Install [Npcap](https://npcap.com/) separately and select administrator-only driver access. Click **Check again** after installation. An absent driver, permission failure or missing adapter leaves a status message in the panel. NetWatch ships no Npcap runtime, driver or installer. Check the [vendor's terms](https://npcap.com/oem/) for use beyond the free edition.
- **pktmon** is a manual alternative. It needs a working Windows Packet Monitor driver and a free session. The source [starts capture](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-start) on NICs by default. It leaves system filters unchanged and only requests stop following a successful start. Five-second slices are [converted locally](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-etl2pcap) with gaps between slices. Temporary ETL and PCAPNG files in `packet-temp` can contain sensitive bytes even with evidence off. The source deletes its own files in cleanup. A crash or failed cleanup can leave temporary files behind.
- Conversion loses drop information and can flatten component IDs. For specific pktmon components enter up to 16 local IDs as a JSON array under **Advanced**. Each gets a separate conversion to preserve its ID. The default uses PCAPNG interface IDs. Matching frame hashes from different components within 2 ms are treated as duplicates. Coverage depends on Windows, filters and component selection.

Npcap opens active non-loopback adapters in non-promiscuous mode with 8 MiB kernel buffers and a 100 ms timeout. Interfaces are checked every 30 seconds. The BPF filter includes handshake records, DNS, ICMP, UDP 443, DTLS, TCP starts, IPv4 payload segments and IPv6 TCP. This allows continued handshake parsing and protocol classification. The default processing limit is ten payload packets per flow direction, with separate handling for DNS and ICMP.

**Truncation matters.** Manual configuration starts at 512 bytes including headers. Full setup selects at least 4096 bytes. Browser ClientHello messages and QUIC Initial packets may exceed this. Check **Truncated** and consider 4096 bytes if permitted. Larger samples expose more content. Reassembly accepts contiguous segments and discards incomplete handshakes on gaps. Fragmentation, missing packets, VPNs and asymmetric routing can all reduce visibility.

The queue holds up to 4096 frames with an 8 MiB sample budget. There are limits of 16,384 directions, 4 MiB of retained handshake data and 4096 pending observations. The default rate limit is 8000 packets per second. The CPU display shows packet work and total process load as percentages of machine capacity. Packet work measures kernel and user time during synchronous processing, including Npcap callbacks. If thread timing fails it falls back to process CPU. The packet-rate cap is immediate. Two consecutive samples above the packet CPU limit (15% by default) or at least the higher of 50% process CPU and twice the configured budget pause the source for 30 seconds. ETW continues during a packet pause. Health shows counts, drops, pauses, truncation and attribution.

Metadata waits 7.5 seconds for ETW commits. Matching uses the transport, both endpoint addresses and ports, and the flow lifetime with 2 seconds of tolerance. IP Helper supplies a fallback socket owner where available. Ambiguous owners or reused PIDs can remain unattributed. Received DNS responses enrich the nearest same-name, same-type event with minimum TTL, RCODE and available answers, or create a missing event. DNS event storage and exclusions still apply. Encrypted DNS is opaque.

## F6.2–F6.4 · TLS investigation

**Investigate** accepts filters such as `ja4:t13*`, `sni:*.example` and `detected:SSH`. Use the context menu to copy or search a fingerprint and inspect TLS details. **Process details → Fingerprints seen** tracks first and last observation times and totals.

![TLS details](images/tls.png)

- ClientHello yields JA3 and [JA4 client](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md). The parser removes GREASE, sorts JA4 cipher and extension numbers, preserves signature order and handles absent lists. It also recognises complete DTLS clients and public QUIC client Initial handshakes for [v1](https://www.rfc-editor.org/rfc/rfc9001.html) and [v2](https://www.rfc-editor.org/rfc/rfc9369.html). Application data and session secrets are outside the parser.
- ServerHello yields JA3S and a NetWatch identifier. It is the first 12 hex digits of SHA-256 over version, selected cipher and sorted extension list, separated by slashes. The leaf certificate identifier is SHA-256 over DER. Visible SNI may be an outer name. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) encrypts the certificate. For visible certificates through TLS 1.2 the parser records subject, issuer, dates, SAN count and key size. A self-signed flag requires matching names and [local signature verification](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptverifycertificatesignatureex).
- F6.4 active JARM probing is excluded. Packet analysis is passive.

| Signal | Default weight |
| --- | ---: |
| JA3, JA3S or JA4 on the local watchlist | 70 |
| New client fingerprint after the image has a baseline | 25 |
| Microsoft-signed system image with an unexpected browser, Go, Python, curl or locally labelled profile | 45 |
| SNI differs from the destination and lacks a matching recent DNS answer | 15 |
| External self-signed certificate | 25 |
| Validity under 7 days or over 5 years | 10 |
| Issued within the past 7 days | 15 |

The first client fingerprint seeds the baseline. A stable JA4 suppresses novelty caused solely by JA3 extension ordering. Shared libraries and updates can produce similar or changing fingerprints. Cached DNS or encrypted resolution may explain an SNI discrepancy. Inspect the other signals before taking action. Tune individual rules in **Settings → Detectors**.

![Fingerprint history](images/fingerprints.png)

## F6.5–F6.6 · Protocol and ICMP signals

The first payload can identify TLS, HTTP, SSH, SMB, RDP or DNS. [ATT&CK DET0227](https://attack.mitre.org/detectionstrategies/DET0227/) informs the outbound checks. TLS on an unexpected port from an unsigned non-browser scores 20, clear HTTP on 443 scores 25, SSH on 443 or 53 scores 40, and non-DNS traffic on 53 scores 40. Configure expected TLS ports and process exceptions under packet settings.

[ATT&CK DET0457](https://attack.mitre.org/detectionstrategies/DET0457/) informs ICMP echo monitoring. Host and destination windows cover five minutes by default. A mean above 64 bytes, peak above 512 bytes, entropy of at least 6.5 bits per byte, sustained rate above one request per second over at least 30 seconds or unequal request and reply sizes contributes 55. ICMP observations are host-level. The database stores summaries. Existing learning, suppression and scoring policies apply.

## F6.7 · Evidence and storage

With evidence enabled, a shared 60-second ring holds up to 20 MiB of sampled frames. High and Critical alerts outside learning can save the matching flow when still available. Each PCAPNG is limited to 5 MiB. **Open PCAP** uses the default associated viewer and **Copy path** copies the local path. Missing or expired samples can leave an alert without an attachment. Treat evidence as private. It may contain cleartext. Default retention is 30 days under `%LOCALAPPDATA%\NetWatch\evidence\alert-<id>.pcapng`.

Schema v9 adds `tls_fingerprints`, `image_fingerprints`, `packet_protocol`, `packet_icmp` and `packet_evidence` using the existing database upgrade and backup path. DNS TTL uses the existing column. No raw frames are placed in SQLite. Turning off capture stops new collection and clears the in-memory ring. Existing files remain subject to retention.

## Distribution and validation

NetWatch remains GPL-3.0. [SharpPcap 6.3.1](https://www.nuget.org/packages/SharpPcap/6.3.1) is MIT. [PacketDotNet 1.4.8](https://www.nuget.org/packages/PacketDotNet/1.4.8) is an unmodified MPL-2.0 dependency with [source available upstream](https://github.com/dotpcap/packetnet). See [JA3 and JA3S](https://github.com/salesforce/ja3/blob/master/LICENSE.txt), [JA4 client](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4) and the [FoxIO licence FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md). Only the BSD client member of the JA4 family is included. Recheck upstream terms before release. Local notices are in [licenses](licenses/).

Run from a Windows checkout with the .NET 10 SDK.

```powershell
dotnet test NetWatch.sln -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase6
dotnet run --project tests/NetWatch.Smoke -c Release -- --handshakes <external-fixture-directory>
```

The optional last command reads local PCAP, PCAPNG and raw TLS record files named in pairs such as `chrome0.hello` and `chrome1.hello`. Keep captures outside the repo. For this build, ten [upstream fixtures](https://github.com/FoxIO-LLC/ja4/tree/main/pcap) were read locally. The worked example from `browsers-x509.pcapng` produced `t13d1516h2_8daaf6152771_e5627efa2ab1`. The no-signature vector gives `6d807ffa2a79`. Both QUIC samples produced `q13d0310h3_55b375c5d22e_cd85d2d88918`. Two loopback handshakes each from Chrome, Windows curl and Python requests showed stable JA4 within each pair and distinct values across clients. Chrome's JA3 varied.

The automated tests use isolated databases, synthetic traffic and simulated packet sources. This host lacked a working capture driver. Live adapter changes, process attribution from real ETW, pktmon rotation on a working driver and Npcap removal during capture still need a Windows hardware check. Verify the owner of a locally generated HTTPS connection and the TTL of a known DNS response, then check graceful loss of capture while ETW continues.
