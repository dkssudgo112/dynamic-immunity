# Network review transfer study

We use only the **bidirectional flow records** of [CTU-13](https://www.stratosphereips.org/datasets-ctu13), by S. García, M. Grill, J. Stiborek and A. Zunino, *An empirical comparison of botnet detection methods*, 2014. Keep the original records private and observe the [source terms](https://www.stratosphereips.org/datasets-ctu13). No packet payloads, executable samples or connections to any recorded endpoint. [BotMiner](https://www.usenix.org/conference/17th-usenix-security-symposium/botminer-clustering-analysis-network-traffic-protocol-and) motivates looking at communication behavior across peers. This study does not reproduce BotMiner.

## Protocol before model authoring

- The protected scope is the dominant source /16 in the first 600,000 development records. Compute one observation per source in each five-minute interval with completed flows. Use end times and reset history between captures. Include all outgoing activity in scope, with no port numbers, address values, filenames, absolute clocks or labels passed to the scoring functions.
- Annotate separately. At least one From-Botnet source record gives a positive window, From-Normal a negative. Neither, destination-only labels, and conflicts get only workload accounting. Labels describe the dataset, not human confirmation of each action. Do not credit unknowns as successful defenses. Keep the final partial window of each recorded file in all methods.
- Split at 2011-08-16 10:00 on the capture clock. The timestamps and early development source counts informed this design. Capture 13 predates capture 6. Fit 48 fixed Extra Trees on known windows of captures 1, 3 and 5. Use 2, 4 and 13 for cutoffs, model feedback and selection. Compare on 6–12 once after committing the frozen lineage, grouped into four later dates by capture start (6/7/8, 9, 10/11, 12). Host reuse across captures is possible. This is one campus, not a second organization.
- Compare traffic volume, peer count and the fitted forest. Every threshold must exceed or equal the highest normal score in every calibration capture. Alert only above the cutoff. Cap alerts on unknowns to 50 per 10,000 per capture for the anchor. Allow 75 per 10,000 for the relaxed forest and for the union of the original anchor with accepted additions. No minimum alerts, no forced daily quota. Caps are development constraints, not assumed to transfer.
- Six turns, up to two new scoring programs per response, at most eight provider calls. Each author sees aggregate development failure summaries and bounded past formulas. The best strictly improving additive proposal on a turn is kept, earlier program on a tie. Utility is the average of equal-capture mean recall and the lowest capture recall in parts per million. Leave the anchor and the original outcomes in place even if development candidates are rejected.
- Evaluate each generation, including ties, against the frozen controls. Report new and lost positives, new normal alerts, unconfirmed reviews and distinct source coverage. The union preserves earlier hits by construction. This alone is not evidence of learning. For evidence of sustained gains require at least two improving turns on later records, gains beyond the relaxed forest on at least three of four later dates, no new known normal interventions, and unknown review share at most 0.75% in each capture. Also report per-date actual costs even if this test fails. No training or policy changes using the held-out records. No deployment from this study.

## Follow-up after opening the scores

The volume control found positives in captures 10 and 11 while the frozen additions found positives in 6 and 9. Test the OR of these two *unchanged* decisions separately. Retain every source-window and its original outcome. To estimate notification burden, attach later flags to the first card for that source for 60 minutes without extending the window. Count the card as marked at opening only if the first flag is marked. Report the actual number of windows to review even when several share one card. The source of a positive still needs a contemporaneous hit. No early credit for an unrelated previous flag. This exploratory comparison cannot count as a successful predeclared generation.

## Reproduce the study

The working directory must be private and on a disk with about 10 GB free. Python 3.13 or 3.14 suffices to replay the frozen forest and programs. All 13 file hashes and lengths are in [flow_inputs.json](flow_inputs.json). Only the disposable download step and optional build tools need network access. Run these commands from the checkout root without provider credentials. The [manual workflow](../../.github/workflows/network-evidence.yml) does this on a clean Ubuntu runner.

```sh
set -eu
umask 077
work=$(mktemp -d)
export PYTHONPATH=src:benchmarks/external
python3 benchmarks/external/check_flow.py
python3 benchmarks/external/flow_fetch.py "$work" all
python3 benchmarks/external/flow_prepare.py "$work" dev
python3 benchmarks/external/flow_prepare.py "$work" test
python3 benchmarks/external/flow_study.py "$work" verify
python3 benchmarks/external/flow_followup.py "$work" --verify
python3 -I -B benchmarks/external/flow_independent.py "$work"
unset PYTHONPATH
python3 -m pip wheel --no-deps -w "$work/wheels" .
python3 -m venv "$work/env"
"$work/env/bin/python" -I -m pip install --no-index --no-deps "$work"/wheels/*.whl
"$work/env/bin/python" benchmarks/external/flow_operator.py "$work" "$work/installed.json"
export PYTHONPATH=src:benchmarks/external
```

The last step writes per-capture timing and aggregate outcomes. It creates temporary pseudonymous JSONL records with new keyed aliases per capture, passes them to the wheel in isolated mode and deletes them. Remove the disposable work directory when finished. Never commit raw captures, aliases or per-device observations.

`flow_independent.py` has its own raw parser, observation implementation and integer evaluator. It imports no project modules and checks seven feature hashes and 70 decision sets (four controls and six cumulative generations). The same authors, original records, published tree parameters and labels are shared. An independent team has not validated real deployments. The shipped data file contains only the review methods, no examples. [Operator guide](../../docs/network-review.ko.md)

To refit the optional tree reference, in a separate environment install numpy 2.3.5, scipy 1.16.3, scikit-learn 1.7.2, joblib 1.5.3 and threadpoolctl 3.6.0. After preparing the development captures, run `python benchmarks/external/flow_fit.py "$work"` with that environment's Python. The published training receipt is in [trees.json](../results/network-review/trees.json). Exact regeneration of tree nodes can depend on library and platform. The frozen scoring comparison requires none of those packages.

For a separate research run, initialize a disposable [routed AI home](../../docs/ai-gateway.md) with one allowed research profile, a research allowance for six successful turns and a bounded gateway budget. Grant the credential only to `flow_author.py`. Authoring incurs provider usage and is nondeterministic. To reproduce the measurements use the frozen verification steps above. Do not reuse spent test files as a fresh panel for new selections.

```sh
python3 benchmarks/external/flow_study.py "$work" 0
for n in 1 2 3 4 5 6; do
  python3 benchmarks/external/flow_author.py "$work" "$n" --home "$home" --profile "$profile"
  python3 benchmarks/external/flow_study.py "$work" "$n"
done
```

## What transferred

In date order the AI additions found 4, 26, 0 and 0 marked windows. The relaxed control found 8, 1, 0 and 0. The original forest, each addition and the six cumulative decisions were frozen before evaluating the later captures. The improvements failed the cross-date criterion. The later volume union found 41 marked windows and increased the unknown review count from 161 to 397. That exceeded the development budget on five of seven test captures.

The `flow-review` command takes JSONL, with the exact [input and label examples](../../docs/network-review.ko.md#현장에서-직접-비교하기). Supply one tenant per file, ordered by closed five-minute window, using keyed aliases for devices and services. Use `--labels` for optional human-reviewed windows, and `--show-references` only on a trusted terminal. The `combined` column is exploratory. The results are counters, not changes to enforcement or approval. Unknown windows never enter the false-positive denominator.
