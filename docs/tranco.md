# V3.1 · Optional domain popularity

**Settings → About** can retrieve the [Tranco ranking](https://tranco-list.eu/) from DistriNet KU Leuven. The list and monthly updates are off by default. Download now changes the local cache immediately. Save the switches and rank limit separately. The source combines rankings with different terms including non-commercial restrictions. No downloaded ranking ships in either archive. No local observations are sent to Tranco.

Schema v6 adds indexed ranks and refresh metadata. The 50 MB HTTPS download has a two-minute deadline. A conditional request uses Last-Modified when the requested depth has not changed. The in-memory ZIP must have one bounded CSV with consecutive ranks. A transaction replaces both tables after validation. The default top 100,000 rows and optional depth up to one million are normalized with the local public suffix rules. Duplicate registered domains retain the best rank. Public suffixes and invalid names have no rank. Use the UTC list date or archive digest in Settings to identify the input. Failed updates preserve the previous local snapshot.

A top-10,000 rank may reduce DNS tunnel noise only when the suspicion score is below four and the signed catalog is available. Multi-tenant and dual-use entries retain normal evaluation. Other evidence remains active. Domain details show rank. Optional RDAP checks skip top-100,000 domains. The historical optional local vocabulary in `rules/popularity.txt` remains usable for lexical training only, with no ranking privileges.

The DGA detector now uses the mean log2 conditional probability of character pairs including start and end markers with 0.1 smoothing. The lower fifth percentile of training scores gives the threshold. The top 100,000 ranking positions and successful local multi-day history can train the model. A configuration or cache change invalidates training. Below the training floor, entropy, dictionary and DNS failure checks continue independently.

## Held-out evaluation

Run `dotnet run --project tests/NetWatch.Smoke -c Release -- --tranco <local-zip>` on a separately obtained archive. This is separate from network-free unit tests. The official download with Last-Modified 2026-12-20 22:20:23 UTC and SHA-256 prefix `691BEAFDACFA8F46` yielded 99,550 registered domains in the first 100,000 rows. Google ranked first. An unrelated 20-letter .xyz fixture had no rank.

After deduplicating labels and shuffling with seed 731, training used 87,101 labels, holding out 1,000 labels before fitting. At the training-only cutoff of −5.24863, 951 of the 1,000 held-out labels and 916 of 1,000 independent 20-letter random strings were classified correctly. Balanced accuracy was **93.35%**. This measures lexical separation on a specific fixture. It cannot predict live alert accuracy. Synthetic tests also cover 304, malformed updates, size limits, switching off, clearing, tenant handling and cache invalidation.
