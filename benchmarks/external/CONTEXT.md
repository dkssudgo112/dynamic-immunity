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

## Second question after opening transfer results

The new frozen methods gained only one true window and added 792 false alerts over the original combination. The next diagnostic concerns how an operator's earlier decisions could help. This is retrospective on the same four datasets. It does not change the frozen methods, tuning or pass criteria.

Keep the prior combined alerts in every comparison. At the end of each eight-hour shift, deterministically sample up to ten of its flagged and ten of its unflagged source windows using a label-independent hash. Treat their benchmark labels as if returned by reviewers 24 hours after shift close, retaining seven days of recent decisions by shift. Do not assign them to the original decision time. Compare two fixed lookups, same source with prior incident support and coarse traffic shape supported by two different incident sources. Any normal sample for the key vetoes that lookup. Include their union, and report review cost and the number of newly found sources without known incident history. Neither reviewer attention nor label correctness is measured here. No learning weights or case records are retained.

## Reproduce from the original files

The initial [network research protocol](NETWORK.md) describes attribution and the CTU-13 input splits. The [coded versions](../results/network-transfer) are fixed. Replaying predictions uses no API or customer material. Use Python 3.13 on x86-64 Linux or macOS. The external Parquet reader is an optional benchmark-only dependency. The product itself still uses only its normal runtime requirements. Allocate a private temporary workspace with room for the source files and disk spill. Do not commit the original files, pseudonyms, databases or observation caches.

```sh
set -eu
umask 077
work=$(mktemp -d)
unset PYTHONPATH
python3.13 -m venv "$work/env"
py="$work/env/bin/python"
"$py" -I -m pip install --require-hashes --only-binary=:all: -r .github/netflow-replay.txt
"$py" -I -m pip wheel --no-deps -w "$work/wheels" .
"$py" -I -m pip install --no-index --no-deps "$work"/wheels/*.whl

"$py" benchmarks/external/check_context.py
"$py" benchmarks/external/flow_fetch.py "$work/source" all
for part in dev test; do
  "$py" benchmarks/external/flow_prepare.py "$work/source" "$part"
done
"$py" benchmarks/external/context_study.py "$work" --verify
"$py" benchmarks/external/netflow_fetch.py "$work" all
"$py" benchmarks/external/netflow_windows.py "$work" all
"$py" benchmarks/external/netflow_eval.py "$work" all --verify
"$py" benchmarks/external/netflow_crosscheck.py "$work"
"$py" benchmarks/external/flow_feedback.py "$work" all --verify
"$py" benchmarks/external/netflow_operator.py "$work" all
```

The [manual evidence workflow](../../.github/workflows/context-evidence.yml) runs the same checks by corpus on clean machines. For the external inputs, two fingerprints count repeat rows and label disagreements. The projected fingerprint includes millisecond times, the two endpoints, transport, ports and directional counters. The coarse one uses seconds, omits the source port and aggregates packets. Neither includes the target. Hash collisions are possible. Neither fingerprint is used as a feature. The primary replay retains all multiplicities. The input rows may not be independent.

The separate checker imports no product code. It recreates peer histograms using sorted samples and binary searches and interprets the approved arithmetic separately. The Parquet conversion and 36-element base vectors are shared. A deterministic subset of those vectors is checked against the original uncompressed reducer. A wheel test selects the busiest five-minute window without consulting labels, warms up with up to twelve preceding windows, reloads its private journal in separate processes, adds outcomes only after scoring, and checks all decisions at that peak for seven methods. It does not claim to have replayed the entire public dataset through the CLI. This is an implementation cross-check, not an independent organization's study.

To author a different research trajectory, use a new working directory with only the development files prepared under `source`. In one terminal run `"$py" benchmarks/external/context_study.py "$work"` without credentials. In a separate terminal invoke `"$py" benchmarks/external/context_author.py "$work" N --home "$home" --profile "$profile"` once per emitted request (N starts at 1). Only that process should receive a scoped gateway credential. Set a limit of eight research calls. The scoring process stops after twenty minutes without a reply and can resume with the same directory. The original six calls used Claude Opus 5.5 with 23,734 input and 13,705 output tokens. There was no charge data. New authoring incurs additional usage and is nondeterministic. These four corpora have been examined. Do not present another selection on them as a new blind test.

## Interpretation

[Operator instructions and results in Korean](../../docs/network-transfer.ko.md). The earlier combination covered 1,650 of 10,081 marked source windows with 411 false positives. The six new turns found 1,651 with 1,203 false positives. Only one corpus gained an early source. Only one generation gained an episode opening. Consequently the new trial is available for offline comparison only.

Use `immunity flow-review INPUT --timeline` to compare a single file or `immunity flow-review INPUT --journal PRIVATE_FOLDER` for consecutive complete windows. Later use `immunity flow-review --journal PRIVATE_FOLDER --labels REVIEWED` for delayed outcomes or `--review-sample 20` for an unlabelled sample independent of model decisions. Within one private folder use one tenant and stable keyed aliases. Do not split a window across files. A journal retains recent context for 30 minutes of event time and labelled or unlabelled decisions for 90 days of event time. There is no scheduled deletion when imports stop. Store this data on a protected local volume. Confirmations never authorize deployments. The delayed feedback study is a separate simulation and does not use the site's judgements.
