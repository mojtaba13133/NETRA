# Phase 4 · Analyst experience

This release applies [the Tranco amendment](tranco.md) to Phase 3 first. It then adds five analyst views. The intelligence feeds, packet capture backends, TLS fingerprints and advanced response work in later phases remain outside this release.

## Local history and controls

All five views read the existing database. Window boundaries use recorded milliseconds and labels use local time. Searches apply the current private network and domain visibility settings. Selecting Internal while private ranges are hidden shows a reminder. A time range cannot recover events that predate collection or have expired. Hourly rollups lack individual connection identities and are excluded from these views.

**Settings → About** controls the analyst window and its optional map. Ranking downloads and the monthly refresh are separate opt-ins. New installations can use the tools entirely offline. Schema 6 stores the ranking and refresh metadata. Schema 7 extends the existing IP cache with nullable coordinates. A backup precedes migration. Exit earlier builds before upgrading. An older build cannot open a newer schema.

### F4.1 · Timeline

The chart uses native WPF drawing and the existing theme. Each occupied horizontal pixel in a lane shows a tick. Multiple starts can share a pixel and remain in the totals and bins. Colour separates external and internal observations. Transfer bars assign each flow’s recorded lifetime totals to its start bin. The 96 bins answer which connections opened together and how large they were. A long transfer may have moved bytes well after its start. The Phase 3 minute deltas remain the source for transfer anomaly checks.

Hover over a tick, drag to zoom, or reset the view. A beacon opens the image and destination in the recorded detection window. The histogram recomputes 20 bins over consecutive visible intervals. DNS-only timelines use query counts. Gaps in capture and shortened retention can affect the histogram. CSV exports the current page with formula escaping.

### F4.2 · Search and pivots

The parser turns at most 24 terms into a typed query. SQL identifiers and operators come from a fixed grammar. User patterns, numbers and ranges are bound as parameters. Regex searches use the non-backtracking .NET engine, a 256-character limit and a per-match timeout. Quoted values can include spaces. Terms combine with AND.

| Example | Meaning |
| --- | --- |
| `proc:"Sample Client" dest:203.0.113.* port:443` | Path substring, endpoint prefix and exact port |
| `sent:>10MB received:<1MiB internal:false` | Directional totals in binary units on external flows |
| `domain:*.xyz signer:unsigned score:>=70` | Host suffix, signature state and risk threshold |
| `dns:qname~"^[a-z0-9]{20,}"` | Recorded DNS query names matching a pattern |
| `type:dns` | Query-only search or timing view |
| `pid:123 created:1800000000000` | One recorded process generation |
| `asn:64496` | An observed address with a cached network number |

Flow and DNS risk columns report the maximum related post-learning score for the same image and registered destination in the displayed range. Severity is the highest corresponding category. A risk value on a traffic row does not imply a separate finding for every packet. A DNS pattern combined with flow predicates matches a retained query from that image for the same registered domain during the selected range. That association is temporal context and does not establish DNS ownership.

Right-click on a results cell for a search, copy, timeline, process or review action. Online lookup requires confirmation. The existing VirusTotal eligibility and firewall confirmation paths remain in force. Queries saved through **Save search** are stored in local settings, with up to 50 entries. They may contain file paths and internal names. Avoid adding secrets. **Saved** recalls an expression or removes the current one. Results are ordered newest first, in pages of 500 after the [performance review](review.md). Charts and CSV reflect the visible page. Narrow the time range to inspect dense activity.

### F4.3 · Process tree

The tree groups process snapshots by PID and creation time. A parent needs an unambiguous earlier generation and a consistent recorded name if available. Unverified or missing parent references remain detached. Selecting a process identity includes its descendants and their activity, even if the parent never opened a socket. Counts and peak severity use the range and network scope. A node exposes the original command line when recorded, signature, path, details and a timeline shortcut.

### F4.4 · Communication graph

The graph aggregates the entire filtered range before selecting large links. One vertex represents an image identity, the other a registered destination with IP fallback, or a cached ASN when selected. The native bipartite layout sorts neighbours by weighted position and spaces the columns to limit overlaps. Line width scales with the square root of bytes and colour shows maximum severity. Select a vertex to highlight its links. Double-click to prioritize neighbours, adding up to 20 vertices within the 300-node limit. Ctrl+click opens that endpoint in the timeline. Up to 20,000 aggregated edges are considered. Heavy filtering may hide low-volume activity.

### F4.5 · Connection map

The offline basemap uses the public-domain [Natural Earth 1:110m land polygons](https://www.naturalearthdata.com/downloads/110m-physical-vectors/110m-land/) under [Natural Earth terms](https://www.naturalearthdata.com/about/terms-of-use/). The [GeoJSON source](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_land.geojson) is an embedded resource. No map tiles or per-view web requests are needed.

The existing optional [IP geolocation provider](https://ipwhois.io/documentation) can return latitude and longitude for public addresses. These coordinates estimate a network location. They cannot establish a person’s location. The live toggle advances the current time window every ten seconds. Historical windows initially stay fixed. Click a marker or double-click a country to pivot. Country-only addresses use the embedded [Natural Earth 1:50m country label points and names](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_50m_admin_0_countries.geojson), shared under the same public-domain terms. Rings show an aggregate near a country label. The application never stores a country label point as IP coordinates. Unknown countries remain in the count. Double-click Unknown or enter `country:unknown` to investigate those records. Map pivots keep the active query and show only external flows. Co-located addresses can overlap. The view considers up to 20,000 external IP aggregates by volume.

## Validation

| Check | Result on this Windows workstation |
| --- | --- |
| Release build | Zero warnings and errors |
| xUnit | 93 passed, zero skipped or failed |
| WPF smoke | Six original views and all five new views, timeline zoom and reset, readable column widths, saved search, empty results, invalid input, map and Tranco controls |
| Published DLL replay | 482 benign events gave zero active groups. The mixed 1,301-event run produced eight groups, two Medium and six High or Critical |
| 24-hour volume fixture | 100,000 TCP connections, 300,000 records, 6,400,000 bytes sent and 102,400,000 received. Lifetime, compatibility, sample and minute totals agreed. No active alerts |
| Analysis on the volume fixture | At the original Phase 4 page size, two 20,000-row search pages with a checked boundary plus graph and tree aggregates over all 100,000 flows took 2.68 s together |
| Storage | 22,835,200 bytes or 21.78 MiB after checkpoint, above the 15 MB planning estimate. No Tranco rows were installed for this run |
| Idle dashboard | 1.29% total CPU, 133.5 MiB working set and 64.0 MiB private over 10.01 seconds with 20,160 observations and samples spanning 14 days |

The storage total includes indexes and historical compatibility tables. The idle profile disables ETW and automatic refresh. It cannot establish the cost of 1.4 million retained connections or continuous real-world traffic. Use [the ranking evaluation](tranco.md) for the separate 93.35% lexical test.

### Reproduce

Run these commands from the source directory on Windows with .NET 10 SDK and PowerShell 7.

```powershell
dotnet build NetWatch.sln -c Release
dotnet test tests/NetWatch.Tests -c Release
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/phase4
dotnet run --project tests/NetWatch.Smoke -c Release -- --profile
dotnet run --project tests/NetWatch.Smoke -c Release -- --volume
dotnet publish src/NetWatch/NetWatch.csproj -c Release -r win-x64 --self-contained true -o artifacts/NetWatch-Phase4
./tests/Replay-Phase3.ps1 -Build ./artifacts/NetWatch-Phase4 -Output ./artifacts/phase4
```

All traffic tests used generated local records. The Tranco acceptance run separately used a public ranking archive. No live ETW, user-keyed requests, scheduled task changes, live firewall actions or elevated GUI launches were used for validation. No ETW provider or event field was added. Existing UDP layouts and DNS service PID attribution still require target-system validation. The V3 thresholds and the catalog remain the tunable assumptions in [the Phase 3 report](phase-3.md). No JA3S or JA4 implementation is part of this phase.
