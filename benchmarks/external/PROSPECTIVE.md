# Multi-generation defensive evaluation protocol

The unit of comparison is the development winner after each model turn. Freeze the four turns and commit their measurements before inspecting new audit scores. The scores in previous repository studies are public. These are new comparisons on shared corpora, not a competition submission or a claim of independent third-party validation.

## Fixed choices

- Each model receives the current leader, up to three recent attempts, aggregate nonzero counts and development metrics. It proposes up to two programs per turn. Only the bounded runtime interpreter evaluates these. A provider failure consumes budget but contributes no result. There are four completed generations in each track. Ties keep the earlier entry.
- **Alert triage.** Use the pinned [Microsoft GUIDE dataset](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) and the existing [reader](observations.py). TruePositive versus the other two grades. The question is whether an alert needs attention. This is separate from preventing an attack. No text, incident IDs, verdicts, timestamps or organization IDs enter model-written measurements. Only strictly earlier observations contribute history.
- **Chronology.** Disjoint organization residues modulo ten. Fit on Train 1, 2, 6 and 7 before 8 June 2024 UTC (cap 30,000). Calibrate on Train 4 on June 8–9. Select on Train 9 on June 10–11. Test on Test 3 and separately Test 0 and 5 from June 12 through 17. Reserve Test 8 for a single later replication. Sampling uses deterministic index hashes. The split follows the motivation for separating populations and time in [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury).
- **Alert controls.** Fit the same 32 depth-three boosted trees using the frequency priors alone, with twelve elementary measurements, and with the [previous observation program](../results/observations/proposals.json). Refit each model-written candidate from scratch. Select thresholds only on calibration. Rank by equal-weight mean of balanced accuracy and ROC AUC across all, first and unseen detector/category alerts. Compare each successive winner to the strongest development control on identical later examples. Replacements are ineligible for promotion after any lost detection or additional false alarm. Report a conservative alternative separately. It retains the control decisions and adds only candidates above the calibration maximum on negatives at or above their own threshold. This operating point does not bound future risk. Bootstrap the paired balanced accuracy difference over entire organizations, 1,000 draws.
- **HTTP.** Use [the pinned readers and source hashes](WEB.md#reproduction). Hold the earlier time-free alphabet and grammar fixed. Learn the local profile on trusted fit inputs per site. A program can only score structural measurements. Intervene above the largest calibration score, preserving the packaged engine's blocks. On open-appsec and SR-BH development data, any additional normal intervention ranks below abstention. Otherwise maximize the mean share of recovered positives among misses, weighting sites equally. Test on the remaining open-appsec panel, later SR-BH requests, CSIC and ECML. Report repeated requests and distinct previously unseen request triples separately. Repeated records across splits, site differences and label quality limit conclusions.
- A result is an experiment only. No external benchmark grants access to the active policy, approval system, model registry or user data. Preserve unchanged, rejected and negative results. Publishing requires additional local validation and the existing review process.

## Follow-up before opening the reserve

The original winner trailed the earlier mixed history program on both independent populations. Large organizations also contributed disproportionate numbers of examples. Taking motivation from [group robustness research](https://arxiv.org/abs/1911.08731), keep at most 128 alerts per organization in fit and calibration by deterministic sampling. This is a sampling and validation experiment, not an implementation of the paper's neural network loss.

Keep the development period unchanged. Rank on four views of it, namely all rows, a 32-row cap per organization and each UTC day separately. Average the worst view and the mean view. Refit the original controls and first contest winner with the cap. Run two more AI turns. For the reserve, compare this procedure's development winners to the same controls without the cap and the earlier published mixed program. Do not pick a new winner on the reserve. No automatic rollout.

## Follow-up with organization history

The last question changes the population. Use previously unscored official Test alerts in the June 12–17 UTC window from the original fitting organizations (residues 1, 2, 6 and 7). Exclude every alert or incident identity present in that organization's Train data before June 8. Only Train labels from before June 8 may influence local history. This assumes those verdicts became available in time. Their actual review dates are unknown.

Compare the raw control, the earlier mixed observation program and the original contest winner, all frozen. For each one, measure its own operating point and a local correction. Estimate local rates by the existing triage hierarchy with one vote per incident at each level and at least twelve examples. Combine with twelve global pseudo-observations centered at the global threshold. Report an additional conservative variant which preserves all prior alerts and only adds local rates of at least 99% with at least 100 observations. Never promote any of these from benchmark results.

## Findings

[한국어 결과와 운영 절차](../../docs/prospective.ko.md) · [All measured artifacts](../results/prospective)

Twelve metered research requests produced ten accepted batches of proposals. One GUIDE and one HTTP request had invalid responses. They count against the budget. The provider reported 21,922 input and 13,129 output tokens across the ten completed calls. There was no configured price. The two failed reservations are estimates. [Usage by turn](../results/prospective/usage.json) includes neither keys nor live provider output beyond validated programs.

The initial development leaders were the elementary alert features and the previously published HTTP scoring program. Guide development improved twice and plateaued. The HTTP program improved once. **There is no evidence of sustained improvement on external data.** All programs remain subject to local validation and operator review.

| GUIDE cohort | Alerts | Elementary | Generation 1 | Generations 2–4 | Previous mixed program |
|---|---:|---:|---:|---:|---:|
| Later organizations, residue 3 | 16,538 | 55.40% | 67.14% | 67.05% | 77.60% |
| Transfer, residues 0 and 5 | 28,982 | 54.65% | 63.57% | 63.38% | 75.34% |

These are balanced accuracies. The paired organization bootstrap intervals for the final change from the elementary control included zero. The earlier mixed program beat the new winner on both audit populations. Retaining the earlier reviews and requiring the calibration maximum to be exceeded produced no new detections. The capped follow-up also failed. Its two rounds retained the elementary control. On 18,259 reserved alerts its balanced accuracy was 37.80%, versus 51.41% for the uncapped earlier mixed program.

In a separate population of 49,066 later alerts from 1,151 fitting organizations, local context increased the second-generation candidate's balanced accuracy from 74.07% to 89.46%. It restored 13,745 benign alerts but lost 1,167 earlier hits. The conservative variant recovered 51 positives and added one false alarm. Neither passes the deployment gate. The elementary and earlier mixed controls also improved with local context, to 88.34% and 88.88%. This gain cannot be attributed solely to model authorship.

| HTTP panel | Packaged hits / positives | First frozen winner, extra hits / new clean | Recalibrated control | Guarded, extra hits / new clean |
|---|---:|---:|---:|---:|
| CSIC | 4,132 / 25,065 | 6,202 / 14 | 2,714 / 0 | 2,858 / 0 |
| ECML | 4,983 / 15,110 | 3,469 / 1 | 626 / 0 | 661 / 0 |
| SR-BH | 48,111 / 167,413 | 1,084 / 234 | 838 / 77 | 895 / 77 |
| Open-appsec | 39,711 / 55,491 | 0 / 0 | 0 / 0 | 0 / 0 |

The recalibration is exploratory because the earlier failures were known. Use four grouped clean folds, a margin of 50% over each channel's maximum, and separate scales for the incumbent expression and the new branch of the model-written expression. A [single shared scale](../results/prospective/single-cut.json) had suppressed detections. The numbers above use the exact production scorer. CSIC and ECML also ran through disposable installations with independent validation, simulated approval, restart in observe mode and withdrawal. The installation reader excluded 386 ECML targets outside origin form. SR-BH is unsafe for this variant. The second open-appsec check added no clean hits on 520,362 additional controls. A previous study used the same buckets.

CRS 4.31 supplies 4,029 named-rule expectations and 1,031 named non-matches. Applying the CSIC profile out of domain added 816 and 96 respectively. This is a stress test of transfer, not an application-level false positive estimate. See the [CRS comparison](../results/prospective/crs.json).

### Isolating the authored term

After seeing the SR-BH errors, we tested the [standalone term](../results/prospective/web-extension.json) using its existing clean calibration and no threshold search. It adds 1,171 CSIC, 408 ECML, 60 SR-BH and zero open-appsec detections to the packaged engine. It adds zero clean interventions across these four panels. The original engine already intervened on 12,053 SR-BH negatives. Each of the 77 additional SR-BH errors under the combined method also occurred with the recalibrated control alone. This is a post-hoc comparison. Choose a profile before evaluating it on a fresh local cohort. Neither method becomes active without explicit approval.

Separate disposable installations exercised approval, restart and withdrawal for CSIC, ECML and SR-BH. The SR-BH offline evaluation uses all 608,791 test records. The installation reader limits each input to 100,000 rows. Grouping only by request triple exceeded that limit due to repeated inputs. The local check instead keeps observations whose SHA-256 of the eight-byte big-endian time tick followed by the request triple starts with a byte below 32. Of 76,303 selected requests, it recovered six and added no false positives. The rest were never used to train that installation. Its reader excluded 13 training and 453 evaluation requests outside origin form. The validation data have been seen before and do not provide an independent performance estimate.

## Reproduction without API calls

The [CI check](check_prospective.py) verifies only the recorded lineage, scoring expressions, totals and gates. It cannot rebuild the source data. The independent rebuild below re-trains from the public input files with the frozen, model-written programs. A live model is not expected to return identical text. The two local reproductions used CPython 3.14.2 and 3.13.11 on the same macOS arm64 machine. They are not independent organizations. DuckDB, NumPy and floating point differences may affect exact hashes on other platforms.

Use an empty private directory outside the repository. Follow the [pinned HTTP file instructions](WEB.md#reproduction), including the CSIC and ECML data, open-appsec ZIP files, SR-BH CSV and the CRS checkout. Use that directory as `$work/data`. Download the [original GUIDE archive](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) there as `guide.zip` under the provider's terms. Do not execute downloaded examples or publish raw records. The verifiers check the source digests. Install DuckDB 2.0.1, NumPy 2.5.5 and PyYAML 6.0.4 in a disposable environment. From the repository root run the following offline.

```sh
set -eu
umask 077
export PYTHONPATH=src:benchmarks/external
out=benchmarks/results/prospective
mkdir "$work/http"
python benchmarks/external/check_prospective.py
python -c 'import sys; from pathlib import Path; from guide import prepare; prepare(Path(sys.argv[1]))' "$work/data"
for site in csic ecml wcp sr-bh; do
  python benchmarks/external/web_cases.py "$work/data" "$work/http" "$site"
done
for task in guide web; do
  for phase in dev audit; do
    python benchmarks/external/prospective_data.py "$work" "$task" "$phase"
  done
  python benchmarks/external/prospective_audit.py "$work" "$out/$task-frozen.json" "$out/$task-audit.json" --verify
done
python benchmarks/external/prospective_data.py "$work" guide reserve
python benchmarks/external/prospective_groups.py "$work" verify 6
python benchmarks/external/prospective_local.py "$work" "$out/local-audit.json" --verify
python benchmarks/external/prospective_web.py "$work" "$out/web-guarded.json" --verify
python benchmarks/external/prospective_web.py "$work" "$out/web-extension.json" --extension --verify
python benchmarks/external/prospective_controls.py "$work" "$out/extra-controls.json" --verify
python benchmarks/external/prospective_crs.py "$work" "$out/crs.json" --verify
python benchmarks/external/host_replay.py "$work" guide
```

### A new live study

Use a separate research home with one explicitly authorized `research` profile for Anthropic or OpenAI Responses, bounded daily calls, output tokens and an operator-set price if using a currency budget. Use a **new** private work directory with just the development partitions described above. Keep keys out of the offline evaluator. Author calls incur costs. Model proposals have no installation or activation path here.

```sh
task=guide  # or web
python benchmarks/external/prospective.py "$work" "$task" 0
for n in 1 2 3 4; do
  python benchmarks/external/prospective_author.py "$work" "$task" "$n" --home "$home" --profile "$profile"
  python benchmarks/external/prospective.py "$work" "$task" "$n"
done
```

Record the digest of `$work/$task-4.json` before preparing the audit. Run `prospective_audit.py` with that frozen file and a new result path, omitting `--verify`. The optional capped follow-up to the committed GUIDE study uses `prospective_groups.py "$work" start 5`, then `author` and `measure` for turns 5 and 6 with the same profile controls. The published follow-up verifier reads the checked-in selections.

The separate [loopback window](../results/prospective/loopback-window.json) is a historical measurement on the previously running reporting fixture. To read the first retained 42 hours of an existing fixture run `PYTHONPATH=src python benchmarks/field_window.py DIRECTORY --hours 42`. A new service run has its own timing and outcomes. It does not reproduce historical wall-clock events.

## Replay on another host

[External defensive replay](../../.github/workflows/external-replay.yml) is a manual GitHub Actions workflow. Choose one dataset or all five. This fetches large third-party public files under their provider terms. It has read-only repository permissions, no model credentials, no services to target and no upload step. Each ephemeral Linux job verifies source digests and rebuilds a separate panel. The GUIDE job compares the development programs, thresholds, group-level intervals and later decisions. It reports how many raw fitted tree hashes match, separately from exact numerical checks on reported scores. The HTTP jobs use a separate streaming confusion matrix and repeat the production calibration. CSIC and ECML also exercise a local approval, restart and withdrawal. This checks portability. The decision engine itself is shared with the original evaluation.

The [first Linux run](https://github.com/dkssudgo112/dynamic-immunity/actions/runs/49292732380) reproduced every checked aggregate but none of the eleven raw GUIDE fit digests. The subsequent GUIDE check binds ordered integer scores, cuts and decisions to the pinned inputs. It re-trains the product's standard-library learner and the NumPy learner independently. It also fingerprints the exact tree topology, priors and leaf weights rounded to eight decimal places. Prediction always uses unrounded weights. To regenerate the reference on the original platform, append `--record-guide NEW_FILE` to the last command above. Only a run with all eleven original fit hashes can create a reference.

There are 209,484 calibration and development comparisons across eleven models, then 227,600 comparisons on the two audit panels across the five previously selected models and controls. On macOS, the two implementations made the same decisions. Rejected proposal `g3_1` chose a different split in tree 23 and produced 52 different development scores. The absolute change was 177 on a scale of 10,000. Its development utility was 0.61911433 with NumPy and 0.61908950 with the product learner. The check pins both sequences independently. It requires identical winning programs, cuts and decisions, and full score agreement between the two trainers for every control and winner. Rejected proposals are never evaluated on the audit panels.
