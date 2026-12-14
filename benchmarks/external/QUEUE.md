# A prospective test of new observations at constant review capacity

This follows the [transfer failure](CONTEXT.md). Adding decision rules to the earlier combination gave one extra positive for 792 extra normal reviews. Here, the question is whether a model can invent a relationship measurement AND decide what to review with the same staffing. The experiment cannot generate traffic, block requests, change policies, launch investigations or call external tools. Its result is a review candidate, including in periods when there are no incidents. This is a ranking study.

## Before any model selection

- Use exactly the pinned [CTU metadata](flow_inputs.json) and [flow files](queue_inputs.json). No packets or payloads are processed. Download and check hashes separately. Inspect only provider documentation, archive member names and column schema for held-out inputs until the trajectory is committed. The calendar and the general attack families are public.
- Development uses all 13 previously examined CTU-13 traces and week 1 of the internal CIDDS-001 OpenStack flows. Retain the original CTU local source scope, time boundary and separate visibility of unknowns. The first CIDDS week contains only one marked origin. Exclude any record closing after that week. No identifier, raw port, timestamp, day number, address, text label, provider or site name is a model feature. The scorer only receives clipped numeric counts.
- Six successful research calls with at most two paired programs per call, at most eight attempts. Use a private, research-only model route. Each proposal writes a limited `observe` function across directed source-to-peer relationships and a separate `rank` function across the source. A model can change the relationship measurement from one generation to the next, not the exporter, the pooling operations, the evaluator or the budget. Never run generated Python. Compare the value interpreter with separate arithmetic for every development score. Log cumulative selections including a non-improving turn. Freeze them before any new score.
- After freezing, verify the untouched future weeks 2–4 of CIDDS-001, both weeks of CIDDS-002 and the entire CIC-IDS2017 labelled flow conversion. The last is a different lab, the first two share design and infrastructure. Start fresh per week and pool only the counts for each cohort. No overlap of the fitting and later CIDDS-001 time ranges is allowed. Do not train on these panels or revise the winners. If an import bug requires a correction, document it and rerun unchanged scoring.
- CIDDS traffic uses end times from the supplied timestamp plus duration, base-ten M/G byte suffixes and one-way accounting. CIC uses the UTC timestamp from the conversion, nonnegative elapsed microseconds and forward/backward totals. Combine all eight shards before sorting. These exporters differ. Clocks define grouping within a panel, not when real activity occurred. The experiment is a replay of completed records.
- CIDDS evaluates the class `attacker` in the source window. Count response-only windows (victim, with or without normal traffic) separately from normal-only tickets. For CIC evaluate non-benign labelled records at the recorded source. This does not establish which participant initiated a real incident. Windows mixing marked and normal flows count once as positive, and are also reported separately. CTU ambiguous and unmarked windows receive no detection credit and no benign label.
- In each complete UTC-aligned hour represented in the replay take two different sources, or all if fewer exist. Partial capture coverage remains in the counts. Keep each source's best five-minute window. Order by score, then exact volume, then SHA-256 of window and local alias in descending order. No positive credit for a different window on the same source. Measure exact-window hits, selection of the first positive after a gap of more than six windows, top-slot hits, distinct sources, unconfirmed reviews, normal reviews, response-side reviews, gains and losses. An opening hit means the right window was chosen at the next hour boundary, not that an immediate alert fired.
- Controls rank by volume, count of distinct peer and destination service pairs, estimated count of flows to the busiest counterpart (volume times integer share), the earlier combined decision, or the earlier six-turn timeline decision. The last two are binary and use the same secondary order and forced fill. This changes the operating point. The measured precision cannot be compared directly with the original open-ended alert studies. Mask the new link inputs with zeros as a separate diagnostic for each retained program.
- For each panel, score hits divided by available marked source-hour slots (at most two per hour), episode opening hits divided by openings and correct first slots divided by marked hours. Weight them 50%, 30% and 20% respectively, truncating each term to integer millionths. Use zero credit for zero denominators. Give equal weight to CIDDS-001 week 1 and the mean across CTU traces with marks. Start with the highest-scoring control. Keep only strict improvements and the earlier winner on ties. The final model may replace earlier decisions, so losses are part of the outcome.
- **Transfer gate.** Count three groups, later CIDDS-001, CIDDS-002 and CIC. Each needs marked and normal data. Require equal ticket counts, a nondecreasing mean group score across all seven stages with at least two strict gains, no group score below its development-selected starting control at the end, and a final score above every control in at least two groups including CIC. Require more marked windows and more episode openings overall, without more normal or response-side tickets combined than the starting control. Record each condition separately. If a held-out program cannot score a row, fail the assessment. Passing this research gate never authorizes deployment.

## Sources and rationale

The [relationship concentration study](https://doi.org/10.1007/s44354-026-00048-9) motivated measuring both the amount and concentration of activity across pairs. Its paper describes one of the CIC captures, so this is new local evaluation, not a claim of an unknown benchmark. [Kitsune](https://arxiv.org/abs/1802.09089) motivates retaining only past history for online features. [Cross-dataset generalization](https://arxiv.org/abs/2402.10974) motivates the separate lab check. No result or model from these papers is imported.

- [CIDDS and terms](https://www.hs-coburg.de/forschen/cidds-coburg-intrusion-detection-data-sets/). Ring, Wunderlich, Gruedl, Landes and Hotho, *Flow-based benchmark data sets for intrusion detection*, ECCWS (2017). Ring, Wunderlich, Grüdl, Landes and Hotho, *Creation of Flow-Based Data Sets for Intrusion Detection*, Journal of Information Warfare 16(4), 40–53 (2017).
- [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), Sharafaldin, Habibi Lashkari and Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP (2018). [Pinned UTC conversion](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels).
- [CTU-13](https://www.stratosphereips.org/datasets-ctu13), García, Grill, Stiborek and Zunino, *An empirical comparison of botnet detection methods*, Computers & Security (2014). [Original scope](NETWORK.md).

## Secondary diagnostic registered after two development rounds

Round two raised the weighted development utility while reducing exact hits from 79 to 47. This motivated a separate experiment before any of the later data were opened. The first experiment and model feedback stay unchanged. Keep the top source and window of the original best development control fixed. Use the other ranker for the first available *different* source. This changes only the second slot. First compare all five non-new rankers as second-slot selectors against the original queue. Then, at each generation, consider just the new proposals for that slot.

A replacement must preserve or increase both hits and opening hits on the office week and the pooled other development traces separately. It cannot increase normal plus response reviews or unconfirmed reviews on either population. Among eligible replacements require strict improvement in total hits, then total opening hits in case of a tie. Keep the incumbent on exact ties. Do not consult test scores. Freeze this second path together with the original six generations. Apply the same external criteria independently to both paths, comparing the second one with its own starting pair and with all five unmodified controls. Its result cannot rescue or replace the primary result. Neither path controls live operations.

## Reproduction

The release stores aggregates, interpreter source, deterministic selection receipts and hashes. It contains neither flows nor address lists. Keep the raw data, all temporary tables, evidence files, keys and authentication aliases outside the checkout, restrict access and follow the source terms above. The public alias scheme is only for reproducible benchmarks. Use private, per-tenant keyed aliases for operational data. Allow about 20 GB of working space. Run from a clean checkout with CPython 3.13, curl and the pinned DuckDB wheel on a supported platform. Use one private empty directory on a filesystem with space for the data.

```sh
set -eu
umask 077
work=$(mktemp -d)
python3.13 -m venv "$work/env"
py="$work/env/bin/python"
"$py" -I -m pip install --only-binary=:all: --require-hashes -r .github/netflow-replay.txt
"$py" -I -m pip wheel --no-deps -w "$work/wheels" .
"$py" -I -m pip install --no-index --no-deps "$work"/wheels/*.whl
export PYTHONPATH=benchmarks/external
"$py" benchmarks/external/check_queue.py
"$py" benchmarks/external/queue_fetch.py "$work" 1
"$py" benchmarks/external/flow_fetch.py "$work/dev" all
"$py" -u benchmarks/external/queue_prepare.py "$work" fit
"$py" -u benchmarks/external/queue_study.py "$work" --verify
"$py" benchmarks/external/queue_cost.py "$work"
for site in 2 cic
do
    "$py" benchmarks/external/queue_fetch.py "$work" "$site"
done
for panel in office2 office3 office4 second1 second2 campus
do
    "$py" -u benchmarks/external/queue_prepare.py "$work" "$panel"
    "$py" -u benchmarks/external/queue_operator.py "$work" "$panel"
    "$py" -u benchmarks/external/queue_eval.py "$work" "$panel" --verify
    "$py" -u benchmarks/external/queue_cadence.py "$work" --verify "$panel"
done
"$py" benchmarks/external/queue_eval.py "$work" assessment --verify
```

`check_queue.py` checks the saved counts and selection logic, without downloading data. `queue_study.py --verify` recomputes the numeric prompts and both selection paths from the prepared development data. `queue_eval.py --verify` recomputes the decisions and compares the whole report, including decision hashes. The arithmetic comparison uses a separately written interpreter. For CIDDS an independent text reader recomputes each source label and exercise overlap. For CIC a second timestamp and label reducer shares the Parquet reader. These are internal cross-checks. They share the underlying data and do not constitute a third-party audit. The [manual Linux workflow](../../.github/workflows/queue-evidence.yml) uses a clean runner for each later panel.

The operator check uses the busiest hour by flow count and one preceding hour of context, if present. It tests the installed command with no labels and then with available answers. Only the target hour earns tickets. There is no network access to monitored machines. A result that overlaps two exercise IDs in one five-minute window can give weak credit to both. The `single_id` count requires at least one selected window with a single exercise ID. The `first_window` count requires selecting the first marked window for that exercise. Neither establishes attribution to a particular flow.

### Authoring a new trajectory

Use a separate work directory and only the development inputs. Create a private `packets` subdirectory. Run `queue_study.py "$work"` without model credentials. As each request appears, invoke `queue_author.py "$work/packets" N --home "$home" --profile "$profile"` with a separately authorized gateway research profile and just that provider credential. Configure up to eight calls in both the research and profile limits, including any failed attempts, and only one author per round. The author reads only the named numeric packet and previously validated code. Replies, usage and model choice are recorded. Stop and inspect any rejected reply. Never run the text as Python. After six rounds, `queue_second.py "$work" --round 6` recomputes the second-slot study. This is a different, chargeable experiment, and these public panels are no longer fresh evidence for further tuning.

## Input correction and separate sensitivity check

After the programs were frozen, the first CIC import stopped on a missing timestamp. The converted Thursday morning shard contains 288,602 rows with all 85 columns null. The reader now checks the count and verifies that **every** field in such rows is null. A row with any other value and no timestamp prevents import. Only the empty rows are excluded. The independent label reader verifies the shard and the excluded count. Another 115 records have negative duration. As specified for clock handling, these remain present and close at their reported start time. No thresholds, programs, selections or test gates changed. The retained panel has 2,830,743 flow records.

A second question was added after encountering these input issues. Do the same comparisons hold up on a different reconstruction of the same recorded week? [Liu, Engelen, Lynar, Essam and Joosen](https://intrusion-detection.distrinet-research.be/CNS2022/) document errors in CIC data processing and labelling. The supplemental [reader](queue_corrected.py) uses their five CSVs and counts the 11,979 entries with an attempted-category value other than -1 as benign following the [provider's recommendation](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html). Run `"$py" benchmarks/external/queue_corrected.py "$work" --verify` to reproduce this diagnostic with the frozen choices. It does not contribute to the transfer criteria.

The original conversion gives the earlier combination 9 hits, the final proposal 7 and volume 9 in 98 reviews. The reconstruction gives 6, 7 and 8 respectively in 98 reviews. The ordering of the earlier combination and final proposal flips. The alternate release has 2,099,976 flows with a different set of sources, features, timestamps and labels. The difference cannot be attributed to label corrections alone.

## Retrospective timing diagnostic

Once the frozen comparison was complete, we asked whether the exact window gains meant more different incident episodes were found. The [diagnostic](queue_cadence.py) first reproduces all original ranking hashes for the starting and final programs. Then it groups hits separated by at most six windows on the same source using the **full marking history**, including missed windows. Of 35 such episodes the two methods detected 20 and 19 respectively. The final queue picked the same source but a different window in the opening hour of 17 missed openings. In 13 cases the chosen window was a later hit in the same episode. These boundaries do not match the separate exercise IDs used by the publishers.

The alternate simulation commits the first review at half past the hour when the first half contains observations. At the hour boundary, fill the remaining slot from the best other source over the hour. When the first half is empty, use the original hourly selection. The budget remains 1,760 tickets. The final candidate selects 141 matching windows and sees 20 episodes, but only two would reach review by 15 minutes after the first marked window closed. This is unchanged from its original hourly schedule. These are simulated review times, not measured delivery latencies. No operator was notified. The diagnostic did not change the pass criteria, the ranker or the installed schedule.
