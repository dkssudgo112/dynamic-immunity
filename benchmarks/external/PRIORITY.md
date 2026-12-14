# Finding important new cases in an existing security queue

## Registration before model calls and evaluation

The [previous study](QUEUE.md) increased exact network-window hits from 103 to 140 but reduced distinct episodes found from 20 to 19. Here the unit is a case already assembled by a security platform. Repeated evidence is consolidated before any ranking. No packet detection, blocking, real customer integration or alert suppression is tested. This study cannot validate the preceding flow scorer.

Use [Microsoft GUIDE](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) under its published terms and the [pinned reader](priority_data.py). Previous studies used GUIDE evidence and grades. They did not use its released expert priority table. The [GUIDE paper](https://arxiv.org/abs/2407.09017) describes the incident data. [Adaptive Incident Prioritization](https://arxiv.org/abs/2607.16963) describes expert ordering and motivated the retrieval control. [SEF-DG](https://arxiv.org/abs/2612.01660) motivated counting a new case once and distinguishing review load from incident coverage. We do not implement those systems. In particular, already knowing case membership is a substantial assumption.

The priority paper describes Rank and Split columns. The verified archive actually contains OrgId, IncidentId and QueueRank. There are 499 queues with ranks 1 through 20 exactly once each. Sort organizations by SHA-256 of the ASCII string `di-priority-v1/` followed by the decimal organization number. Use the first 99 for model development. Reserve the next four groups of 100, in order, for simultaneous evaluation after freezing the entire trajectory. These are shards of one corpus, not four independent sites or fresh captures. The team inspected schema, population counts, release coverage and timestamps, and the development controls. No candidate is evaluated on a reserve organization before freezing. No ranking label is used as input.

### Observations

- Among GUIDE Test records use all cases in the 499 queues. Group one logical alert by organization, case, alert, recorded second and detector. Multiple evidence rows contribute only the union of the technique tags. Repeated alert numbers across different cases do not merge them. Use only detector and individual technique components, a disjoint alias space for each. Incident and alert aliases are grouping and deduplication keys. The fixed final tie break is descending SHA-256 of `incident-priority-v1/` plus the case alias. No numeric identifier, raw text, case grade, priority, response action or future time is available to generated functions.
- Reference statistics use GUIDE Train, excluding all 499 organizations. Count a component once per case for document frequency. Record repeat count independently. IDF is the natural log of (cases + 1) / (document frequency + 1), rounded to thousandths. Global IDF gives no credit to unseen terms. The within-organization control uses leave-one-case-out counts and smoothed local IDF, including unseen terms. Repeated evidence has diminishing value in the BM25 controls with k1 = 2 and b = 0.5. One variant keeps up to the three rarest technique terms plus the detector per alert. Counts and length change with capping. Unknown terms, reference population, extraction and tie handling may differ from other publications. Do not infer parity with the published product.
- Evaluate two views of every case. **Full** uses all observed alerts and the entire reference stream. **Opening** uses only the first UTC-aligned 15-minute interval in which that case appears. Local and reference histories in that view stop before that interval. Reference and local case counts advance only as new evidence arrives.
- For each view, order the whole case list in each organization and count overlap with the expert top 1, 5, 10 and 20 at the same depth. Also score how many of the first ten appear anywhere in the expert twenty. Absence from the expert top ten does not establish a false alarm or a benign incident. The opening list is a retrospective comparison of early evidence, not a list known at any single instant.
- A separate chronological test uses one irreversible choice at each nonempty 15-minute boundary among **new** cases in that interval. There are no repeats or lookahead. Score how often the choice is an expert top-ten case. A contested opportunity contains at least one expert top-ten case and more than one new case. Only one hit is possible then. Report contested wins and capacity separately from all choices. The clock models review readiness, not operator action, detector latency or when a real attack began. Actual evidence arrival, case linkage time and analyst availability are unknown.

### Search and decision

Six completed metered turns, up to eight attempts in total, at most two programs each. Alternate Claude Opus 5.5 and GPT-5.5 with provider fallback only for unavailable or invalid replies. A researcher can write both a new contribution function and an arithmetic probe to request additional diagnostics about high-scoring terms in omitted cases and incorrect choices. Only clipped numeric summaries, validated integer functions, and their measurements can reach the research gateway. Functions have no external authority. Compare all generated scores with a second arithmetic implementation. Neither interpreter executes model text as Python.

Choose the initial winners independently from alert volume, component breadth, TF-IDF, BM25, capped BM25 and local rarity. Full merit is four times the number of correct top-ten choices plus twice the top-five count. Opening merit is three times the opening top-ten count plus six times the contested wins. A proposal may replace a winner only when its merit strictly improves and its top-ten hit count does not decrease. In the opening view its contested wins must not decrease either. Compare each proposal in a turn to the same incumbent. Keep the first on exact ties. Freeze all attempts, their diagnostic answers and selections before computing later results.

Report each winning stage, including unchanged stages and matched controls. Compare the last stage with the original development-selected controls over the same organizations. Use 2,000 paired resamples of entire organizations with seed 40715. Report 2.5% and 97.5% empirical bounds on mean per-organization top-ten changes. Do not interpret these as independent-site uncertainty. Require all of the following for evidence of sustained progress:

1. Full top-ten overlap never decreases in aggregate across the seven stages and increases strictly at least twice.
2. Final full overlap exceeds every baseline in at least three of the four groups. The lower paired bound on full overlap versus the initial winner is strictly positive.
3. Opening top-ten overlap improves, with a positive lower paired bound, and contested wins strictly increase at the same number of selections.
4. Neither view displaces more than 2% of the initial correct top-ten choices. Count losses even if the new choices make up the total. No loss of a previously correct expert number one from the first ten in either view.
5. Verify disjoint membership, complete candidate accounting, the matching exposure and the independent score calculations. No benchmark result authorizes changes to a live decision path.

## Separate question about past outcomes

After the main comparison closed, a disposition audit joined the already selected cases with their GUIDE incident grades. Check the actual confirmed, benign-positive, false-positive and unclear counts independently. An incident must have a single consistent grade. Review priority and confirmation measure different things.

This motivated a secondary time-forward check using the **unchanged** six generations. It cannot rescue the expert-ranking gate. Use one history per organization, including verified Train incidents completed before 8 June 2024 UTC. Assume their consistent labels became available by 12 June, after at least four days. The source has no actual review times. Withhold all Test labels from the selectors. Include only new Test cases whose complete observed time range is within 12–17 June UTC, with no matching case or alert identity in the organization's pre-cutoff training data. Select using only evidence in their opening quarter. Report the original 400 evaluation organizations and, separately, organizations outside all 499 expert queues. The latter group was not used for selecting the programs, but its Train component frequencies contributed to the original public reference, and earlier project research used GUIDE grades. This diagnostic is exploratory.

Each organization supplies its own reference for the secondary task. Use one choice per nonempty opening interval, and report contested intervals separately. Compare local rarity, the AI opening score, historical confirmation alone, confirmation with ties broken by the local or AI score, and a guarded alternative to local rarity. Count at most one vote per detector per completed case. Among detectors with at least twelve past cases take the largest add-one smoothed confirmation rate, in integer thousandths. Assign unknowns neutral priority for rate sorting. A guarded switch from the original to the AI choice requires reliable history for both and at least 200 additional points. Report lost and gained confirmations instead of only the net. The known incident grouping and retrospective cohort filtering mean this is a simulation of operator review, not proof of real-time effectiveness.

## Results and limits

[한국어 안내와 사용법](../../docs/incident-priority.ko.md) · [Programs and development decisions](../results/incident-priority/trajectory.json) · [Usage](../results/incident-priority/usage.json) · [Held-out results](../results/incident-priority/assessment.json)

The [frozen search](https://github.com/dkssudgo112/dynamic-immunity/commit/539a15f) produced twelve pairs of functions in six accepted generations. Four turns used Claude Opus 5.5 and two used GPT-5.5. One additional GPT response was invalid. The meter reserves an estimate for this call. Billing totals are unknown. Both initial controls were local rarity. The selected programs came from generation three for full evidence and generation six for opening evidence.

| Correct choices in 400 withheld organizations | Control | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Full top ten out of 4,000 | 2,302 | 2,458 | 2,458 | 2,637 | 2,637 | 2,637 | 2,637 |
| Opening top ten out of 4,000 | 1,655 | 1,655 | 1,655 | 1,655 | 1,655 | 1,835 | 1,974 |
| Contested priority choices out of 988 | 763 | 763 | 763 | 763 | 763 | 777 | 785 |

Among 171,534 cases there were 97,769 occupied intervals and 32,491 with multiple new cases. Only 988 of those had an expert top-ten candidate. Full results exceeded all six controls in each group. The paired 95% intervals for the change in overlap were +6.60 to +10.20 percentage points for full and +6.55 to +9.35 for opening. Full gained 622 and displaced 287 previous matches, including 13 expert first choices. Opening gained 454 and displaced 135, including 11 first choices. **The prespecified gate failed on retention and preservation of first choices.**

Additional analyses after opening the reserve are exploratory.

- The [grade audit](../results/incident-priority/grades.json) counted 1,002 confirmed, 1,928 benign-positive and 1,070 false-positive cases under local rarity, versus 989, 2,064 and 947 in the final full list. The expert list itself contained 927 confirmations. Keeping all ten original cases and picking one more per organization yielded 134 extra expert matches and 95 confirmations from the control's next case, or 219 and 99 from the first AI choice outside the ten. Both cost 400 additional reviews.
- The reference had 246,424 cases outside the 499 organizations. [Removing it](../results/incident-priority/cold.json) changed full overlap to 2,302 versus 1,926 and opening to 1,660 versus 1,687. [Using just each organization's Train cases](../results/incident-priority/local.json), excluding cases in Test, yielded 2,302 versus 2,293 and 1,655 versus 1,637. The selection of up to three techniques can affect the control as well. No pooled data or frequency table ships with the product.
- In the [later study](../results/incident-priority/memory.json) 744 out of 2,750 organizations had simultaneous new cases, giving 13,816 choices. Local rarity chose 2,723 confirmed cases, the opening program 2,700, past confirmations alone 3,077 and past confirmations with AI tie breaking 3,087. The latter gained 995 confirmed cases and displaced 631 versus local rarity, with 37 more false positives. The marginal difference versus history alone had a paired interval spanning zero. The guarded variant changed only twelve choices and found 2,726 confirmations. None of these results measures the proportion of attacks that never generated alerts.

### Operator comparison

Use `immunity incident-review --help` with completed 15-minute intervals and one organization per private directory. Supply one JSON line per alert with integer Unix seconds in `at`, lowercase 64-digit hexadecimal aliases in `scope`, `case`, `alert` and `detector`, and a list of up to 128 unique technique aliases in `techniques`. Use domain-separated HMACs under the organization's secret and a trusted collector. The CLI validates syntax only. It cannot establish provenance or anonymity.

```sh
immunity incident-review current.jsonl --reference past.jsonl --journal ./review
immunity incident-review next.jsonl --journal ./review --feedback verdicts.jsonl
immunity incident-review --journal ./review --labels ranks.jsonl --show-references
```

Put a disjoint local reference in the first import. Observation intervals must advance across imports. Dated feedback contains `scope`, `case`, receipt time `at` and `verdict` of `incident` or `benign`. Only earlier completed intervals can influence a choice. Supply ranks as separate `case` and `rank` records from 1 through at most 20. Ranks are evaluation-only. The original list and alternative remain separate. No runtime model calls, blocking, alert suppression or policy updates occur. The optional POSIX journal replays stored aliases and decisions on each run. Use protected storage and apply your own retention policy. The file has no built-in encryption or automatic expiry.

### Reproduction

Use the manual [priority evidence workflow](../../.github/workflows/priority-evidence.yml) or follow these steps from a clean checkout on Ubuntu with CPython 3.13, curl and several GB of private temporary storage. Check the data terms before downloading. The first data step fetches the pinned public archive, or verifies an existing copy at `$work/source/guide.zip`. No model credentials are needed. The check replays committed programs, and cannot establish that a repeat model request would return the same programs.

```sh
set -eu
umask 077
tmp=$(mktemp -d)
work="$tmp/study"
python3.13 -I -m venv "$tmp/venv"
py="$tmp/venv/bin/python"
"$py" -I -m pip install --no-deps .
"$py" -I -m pip install --require-hashes --only-binary=:all: -r .github/netflow-replay.txt
export PYTHONPATH=benchmarks/external PYTHONDONTWRITEBYTECODE=1
"$py" benchmarks/external/check_priority.py
"$py" benchmarks/external/priority_data.py "$work" development
"$py" benchmarks/external/priority_study.py "$work" --verify
"$py" benchmarks/external/priority_data.py "$work" audit
"$py" benchmarks/external/priority_audit.py "$work" all --verify
"$py" benchmarks/external/priority_grades.py "$work" --verify
python3.13 -S benchmarks/external/priority_independent.py "$work/source/guide.zip"
"$py" benchmarks/external/priority_cold.py "$work" --verify
"$py" benchmarks/external/priority_cold.py "$work" --local --verify
"$py" benchmarks/external/priority_memory.py "$work" --verify
"$py" benchmarks/external/priority_operator.py "$work" queues
"$py" benchmarks/external/priority_operator.py "$work" memory
```

The standard-library reader reconstructs all 80 held-out order digests from the original CSVs without DuckDB or the installed engine. The CLI exercise covers the largest queue in each group and restarts across dated imports on two busy organizations. Keep all intermediate organization data private and remove the temporary workspace after verification. A second implementation and a separate runner are useful reproducibility checks. Independent teams, prospective customer trials and long-term results remain outstanding.
