# Prospective network transfer protocol

The six-turn CTU-13 study had 30 true alerts, 26 of them on one day. An exploratory peer comparison on those same files improved window coverage but most gains came from one device. All 13 CTU files are now development data. No score on those files counts as new external evidence.

## Decisions before authoring

- Reuse every labelled and background source window in the [CTU-13 replay](NETWORK.md). Preserve the frozen combined detector from that analysis, including the volume arm. Compare against the earlier forest and AI additions, and the combined detector with a non-model peer count and novelty control. No changes to traffic or enforcement.
- Add history from the preceding six closed five-minute windows. For selected signals, report source averages and smoothed upper and lower tail rarity relative to *other* sources. Exclude the source's entire own recent history from peer statistics. The current batch does not enter those histograms until all its scores are determined. [Kitsune](https://arxiv.org/abs/1802.09089) motivates bounded temporal context, but we do not reproduce its autoencoders.
- Up to eight gateway calls for six successful rounds with up to two bounded arithmetic programs each. The model sees aggregate feedback on unresolved devices, episode starts, normal sources, unknown alerts, the weakest groups and previous proposals. The interpreter, thresholds, objective, label handling, selection and deployment controls remain independent of the model. Earlier AI methods and background traffic influence development. The external inputs do not.
- For each source, count each positive window, the first such window, and the first *contemporaneous* hit. An unrelated earlier warning earns no credit. A new episode starts when more than six windows have passed since the previous positive on that source. Early coverage counts a hit at the first positive or up to two windows later, only in a positive window. Report missed sources separately from conditional delay among detected sources.
- Development utility averages across recordings with positives. Within each, give two parts each to distinct source coverage, early coverage and episode openings, one part to window recall. Use an additive candidate only for a strict improvement. Match the most restrictive cutoff across recordings. Require zero newly flagged known normal windows and at most max(1, floor(unknown / 1000)) new unlabelled alerts per recording per turn. Use a sixfold allowance for the one-shot non-model control. Never remove old alerts. This construction cannot demonstrate a gain by itself.

## External test before opening labels

Use all four [UQ NetFlow V3 datasets](https://staff.itee.uq.edu.au/marius/NIDS_datasets/) via the [pinned Parquet conversion](https://huggingface.co/datasets/keys-i/netFlow/tree/59b97b2fa47e2ce45488812289c83adefe877355). The published sizes, class totals, release descriptions and feature definitions were known when designing this study. Freeze the model lineage before opening the new observations and labels. Retain all rows at first evaluation, including repeated activity. Inspect multiplicity separately. Do not tune or choose a model on these labels.

Use the same five-minute end-time buckets per reported source as in development, starting a fresh history per corpus. Use the combined transport and destination service as an opaque category. Interpret IN_BYTES as source-to-destination according to [nProbe](https://www.ntop.org/guides/nprobe/flow_information_elements.html). Use timestamps for the duration and report discrepancies with the published duration field. Never pass addresses, port numbers, absolute timestamps, dataset identifiers, Attack or Label into model observations. A source window with any positive flow is positive, even if other flows in it are normal. Report mixed windows separately. This tests which source windows merit review. A labelled connection does not establish that its source device is compromised.

The pass criterion is set in advance. Require at least two improving rounds on external episode openings, more early sources than both the old combined method and the extra non-model control on at least three of four corpora, at most five extra normal alerts per 1,000 normal windows in each corpus and at most two extra reviews per 100 windows in each corpus relative to the old combined method. Count a corpus without eligible positives or normals as insufficient evidence. These are study limits, not a guarantee of acceptable production error rates. Report the actual burden as well as the rate, following [temporal evaluation of alert budgets](https://www.mdpi.com/2079-9292/15/20/4854).

## Sources and scope

- [NF-UNSW-NB15-v3](https://doi.org/10.48610/6E0EDA1)
- [NF-BoT-IoT-v3](https://doi.org/10.48610/73C4EBC)
- [NF-ToN-IoT-v3](https://doi.org/10.48610/44D7C5E)
- [NF-CSE-CIC-IDS2018-v3](https://doi.org/10.48610/ECE9B83)
- M. Luay, S. Layeghy, N. Noorbin, M. Sarhan, G. Kulatilleke, N. Moustafa and M. Portmann, [Time Matters: Temporal NetFlow Features for ML-Based Network Intrusion Detection](https://doi.org/10.1109/ACCESS.2026.3688204), IEEE Access, 2026.

These are lab-derived public benchmarks with different taxonomies, potentially repeated endpoints and shared conversion methodology. They are not four independent production deployments. Use the original access terms for each corpus. The UQ datasets are for evaluation only, not training or distribution with the product. The repo contains no packet data or copies of those records.
