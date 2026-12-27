# Changelog

## 2.1.1 · English-first setup and signed packages

- Setup starts in English across Windows locales. The first screen explains destination monitoring, with a language menu for English, Persian and Arabic. Upgrading preserves an explicit language choice.
- Release tooling supports SHA-256 Authenticode signatures for the application, library and installer, and a detached signature over all three package checksums.
- Additional checks cover language changes before setup and persistence across upgrades.

## 2.1.0 · NETRA

The first NETRA distribution builds on NetWatch 1.1.1. It retains the Windows profile, service identity, database schema history and existing firewall rule identifiers for upgrade compatibility.

### User experience

- New application identity, executable, taskbar art and tray icons.
- A destination-first introduction on first launch, in F1 help and in the offline handbook.
- Seven palettes including the Atlas grid with a local destination search in Overview. Each theme comes with live preview and a saved choice. English, Persian and Arabic interfaces, Vazirmatn, an eight-step tour and 31 searchable lessons per language.
- Guided and advanced alert review, clickable reasons and ATT&CK references, local executable icons, column resizing and contextual copying.
- A reversible IP-based visibility filter with Cloudflare exceptions. Clear **Hide Iran IPs** for a complete review.

### Investigation and operations

- Local packet and ETW context, process lineage, DNS history, baselines, weighted evidence and priority review.
- Search, timeline, tree, graph, geographic view, table export and optional delivery integrations.
- Optional collector service and Npcap integration. Packet sampling and external queries have separate privacy implications.
- Indexed reads, cancellation during view changes, bounded result pages and grouped DNS visibility checks.
- Separate account-encrypted credentials for five providers, with migration from legacy settings.

### Packaging

- Self-contained Windows x64 installer and portable ZIP, corresponding source ZIP and SHA-256 manifest.
- Locked dependencies, repeatable release scripts, an isolated installer test and offline replay checks.

See [upgrade notes](docs/release.md) before deploying. Release signing and publishing are separate maintainer actions.
