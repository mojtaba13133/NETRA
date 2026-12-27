# Display and evidence

## Start with destinations

The introduction opens in English on a fresh profile. Switch languages in its upper corner. It explains how small, repeated requests can warrant review. Open Help with F1 to return to the same material. Atlas is the default for new profiles. Existing saved palettes are respected. In Overview, the Atlas search box filters local destination history by IP or domain for the current time range. Clear the destination filter to see all rows again. This search does not initiate a reputation lookup.

## Review an unfamiliar connection

Start in **Alerts**, choose a row and click its summary or **Why this alert?**. Click one of the weighted reasons to read it first. Compare the program, time and destination against work you recognize. A repeated connection could be a mail sync or backup. Check the executable and its publisher before deciding. A logo, country or MITRE reference cannot establish safety.

**Simple mode** starts enabled for both new profiles and upgrades. The navigation, dashboard guidance, alert labels, evidence cards and technical controls adapt to the selection. Clear it for **Advanced mode**, numeric scores, rule controls, raw evidence and command-line context. You can also change the selection under Settings. Both modes use the same local detection engine.

Open **F1** for the eight-step tour and 31 searchable lessons. The offline handbook includes [English](guide.html#en), [فارسی](guide.html#fa) and [العربية](guide.html#ar). The desktop embeds [Vazirmatn](https://github.com/rastikerdar/vazirmatn/releases/tag/v33.003) with the [SIL Open Font License](licenses/Vazirmatn-OFL.txt). No font installation or font server is required.

## Copy and verify

- Right-click a paragraph, grid cell or reference. Use **Copy summary** for a short account, **Copy full explanation** for all factors and **Copy lesson** for help. Technical details can include local paths, command arguments, addresses and identifiers. Review them before sharing.
- MITRE technique and detection-strategy IDs open the corresponding ATT&CK page. HTTPS references can open in the default browser. Unknown hosts require confirmation. Addresses seen in network events are never opened automatically.
- Icons come from the recorded executable on a local fixed drive. NETRA loads a small embedded icon in the background. It skips missing files, inaccessible files, reparse points and network paths. A missing icon is inconclusive.

## Destination visibility

**Hide Iran IPs** starts enabled. Clear the checkbox to include those connections again. This changes the dashboard, alerts, charts, investigation, map and table exports. Check the switch before comparing totals. Application filters do not erase stored history, change firewall rules or disable local detection. Existing response rules and recovery controls remain accessible. Independent integrations and evidence files can contain underlying data. This filter is unsuitable for anonymizing a report.

- Classification uses IPv4 and IPv6 allocations from the [RIPEstat country resource list](https://stat.ripe.net/docs/data-api/api-endpoints/country-resource-list). A suffix such as .ir or .com is irrelevant. An allocation is an approximation of the country. Unknown addresses stay visible.
- Exceptions include [published Cloudflare ranges](https://www.cloudflare.com/ips/), [announcements for AS13335](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes) and recognized Cloudflare ownership in local network records. A shared IP can represent several unrelated services.
- An observation with an IP is filtered by its own address. Mixed DNS answers retain visible addresses. Domain-only items use retained destination samples and DNS evidence. When an address cannot be established, the name can still appear.
- NETRA ships with local prefix lists. With online lookups enabled, the dashboard checks for a daily update. It downloads public lists without submitting observed IP addresses to the range providers. If refresh fails it keeps the last usable lists. Other reputation features have separate privacy implications.

## Installed editions

After saving any open edits, an administrator can use `NETRA.exe --update-and-open` from a new self-contained package to update an existing service installation. This asks Windows to close the matching desktop in the same session gracefully, briefly restarts a running collector and opens the new dashboard. A different or unresponsive desktop can prevent the update. No forced shutdown is requested. The service-only option remains `--update-collector`. Check any shortcuts that point to an older version folder.

For a read-only live UI check, run the published test tool with `NetWatch.Smoke.exe --verify-display` as administrator on a machine with an active collector and traffic. It records counts and dispatcher timings without restarting the service. The offline UI checks use an isolated database and example destinations.
