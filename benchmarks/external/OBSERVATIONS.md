# Learning how to observe and how to run the next experiment

[한국어 운영 안내](../../docs/research-lab.ko.md) · [Previous protocol](REASONING.md) · [Recorded measurements](../results/observations)

**The two scores together improved balanced accuracy on the original alert panel. Replacing the old score lost 3,409 earlier detections.** The replacement failed the review gate. The new research path is opt-in and cannot change enforcement. No GUIDE detector IDs, learned thresholds or fitted classifiers are bundled for deployment.

## What was measured

The [GUIDE dataset](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) and [research paper](https://arxiv.org/abs/2407.09017) concern incident triage. We classify existing alerts as TruePositive versus BenignPositive or FalsePositive. This experiment does not measure attacks blocked, raw traffic detection, or the official competition objective.

The [Microsoft AlertEvidence schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table) motivated a comparison of evidence types. The [OpenTelemetry log model](https://opentelemetry.io/docs/specs/otel/logs/data-model/) distinguishes event time and observed time. This replay uses the recorded event timestamp. Retrospective exports cannot establish when all evidence first became available to a live worker.

The research library fetched [public documents and search results](../results/observations/references.json) for triage, correlation, sequence modeling and process prediction. Only concept identifiers, co-mentions, source locations and digests are recorded. Co-mentions do not establish a factual or causal relationship. Codex authored the proposed functions and the follow-up experiments in this development session. The benchmark uses recorded plans. It requires no live model calls.

### Frozen comparison

The [reader](observations.py) enforces the earlier ambiguity filter and organization split. It uses 566,396 fit alerts, 142,903 development alerts and 158,417 test alerts from 889 organizations. It orders each organization by time and withholds all same-time alerts until that timestamp is complete. It uses unique AccountObjectId values for temporal context. Missing or ambiguous identities abstain from user history. Typed evidence counts describe the current alert. The input excludes outcome, incident ID, verdict, response actions and free text. Labels and incident IDs serve training and evaluation roles only.

The [model](../../src/dynamic_immunity/immune/observer_model.py) encodes category and detector frequencies using other organizations for each fit row. A bounded program builds up to twelve measurements from 25 counts. A small gradient-boosted classifier combines these with the prior features. A same-learner control omits program measurements. The old history model uses a different estimator. Differences from that prior version therefore include both modeling and representation changes.

[Three proposals](../results/observations/proposals.json) studied evidence shape, temporal recurrence, then both. The development objective averages balanced accuracy and ROC AUC across all alerts, first alerts and unseen detector/category combinations, giving each available slice equal weight. Thresholds maximize development balanced accuracy. The [frozen selection](../results/observations/selection.json) retains program and model digests. Mixed context led the development comparison with 0.63557. The [independent report](../results/observations/report.json) records the outcome. The earlier benchmark's aggregate results were already known when this research started.

| Original test alerts | Balanced accuracy | ROC AUC | First alert balanced accuracy | Unseen detector balanced accuracy |
|---|---:|---:|---:|---:|
| Previous history model | 84.68% | 0.9282 | 57.37% | 50.00% |
| New classifier with prior features only | 68.23% | 0.6845 | 55.85% | 72.18% |
| Selected program at its development threshold | 78.13% | 0.9021 | 66.01% | 76.45% |
| Selected program at the earlier threshold | 84.07% | 0.9021 | 56.53% | 49.97% |
| Follow-up mean of the two scores | 89.73% | 0.9392 | 58.12% | 50.04% |
| Follow-up preserving earlier review alerts | 88.55% | 0.9380 | 58.66% | 50.04% |

The earlier threshold was 0.5045 and the selected program's threshold was 0.3154. Holding a number fixed across two differently calibrated models does not guarantee equal operating costs. First means the earliest retained alert per incident with alert ID breaking timestamp ties. Unseen means the category and detector pair was absent in fit. The initial 158,417 alerts contain 41,556 first alerts and 17,539 unseen combinations.

### Follow-up after observing the regression

We kept the initial result and tested a fixed arithmetic mean of the old and new scores. We also evaluated the maximum of the prior score and the mean, so earlier alerts remain visible. Both use the prior threshold. The two follow-ups are exploratory on the original panel and the 497 new alerts. The [paired results](../results/observations/followup.json) include false alarms, losses and subgroup regressions.

| Panel | Organizations | Alerts | Previous | Mean | Preserve existing reviews | Extra true / false alerts with preservation |
|---|---:|---:|---:|---:|---:|---:|
| Earlier test panel | 889 | 158,417 | 84.68% | 89.73% | 88.55% | 9,174 / 157 |
| Previously unused organizations | 284 | 497 | 80.65% | 86.15% | 87.75% | 23 / 0 |
| Additional alerts in development organizations | 394 | 28,438 | 59.96% | 64.72% | 63.97% | 648 / 11 |

The last panel takes official Test organizations with `org % 10 == 9` that also contributed to development, excluding every organization/alert pair already in Train. These are fresh alerts from familiar organizations. The panel was first evaluated in the follow-up. A prior-preserving score is mechanically unable to drop an earlier positive. Its extra false positives still disqualify it. Even the mean loses first-alert accuracy on the small panel, from 69.96% to 60.78%. On the additional 28,438 alerts its overall AUC fell from 0.5894 to 0.5866. Unseen detectors remain a limitation. Do not generalize from the small panel.

## Researching the research procedure

The [campaign planner](../../src/dynamic_immunity/immune/research_lab.py) accepts a question, a dependency graph, reusable measurement programs, optional sampling code, an optional allocation program and a stopping decision. Independent hypotheses run in separate Python processes. Each receives only the fit and development data, baseline model and its own experiment description. No generated Python is executed by the host interpreter. The limited value interpreter enforces syntax and computation budgets. Process and time limits add containment, without providing a VM or OS network sandbox.

The planner grants 1–4 units of eight boosting rounds. It considers incumbent priority, challenger recommendations and underexplored families. It records each ranking before receiving measurements. When the policies choose different experiments, their observed development gains per consumed unit are compared. A policy can change only after at least two different plans and two distinct comparisons with a positive cumulative advantage. The scheduler controls research resources only. This observational comparison is sensitive to experimental design and cannot prove that an allocation rule is universally better.

The [synthetic exercise](../research_campaign.py) uses 150 signed signals with an intentionally simple relationship between device presence and label. It reopens the database between plans. Three parallel trials include one invalid observation. The dependent trial is skipped. Two later trials compare an elementary approach with reuse of a learned tool and a new sampling procedure.

The [historical protocol](../results/observations/campaign.json) credited the challenger twice. The [current protocol](../results/observations/campaign_preservation.json) finds that both second-wave programs reproduce their respective first-wave decisions on every development row. Only one comparison counts, so the allocation policy stays unchanged. Both protocols still restore the same 15 normal cases and retain all 15 detections. The observation model goes through simulated local dashboard approval, activation and withdrawal in both replays. CI checks the original fixture and the new one independently.

### External campaign with a separate test panel

The [GUIDE campaign](campaign_study.py) selected 1,800 training alerts and 700 development alerts by deterministic index hashes. Training organizations had residues 1 or 2 modulo 5 and development organizations had residue 4. The first three jobs used evidence, history and a density tool. The next three tested joint context, composed tools and a curriculum that upweighted process evidence. The two plans spent 17 units. The challenger scored +4 and −79 in the two prospective comparisons of scaled development gain per unit. The incumbent allocation program was retained.

The [frozen selection](../results/observations/campaign_selection.json) chose the curriculum. The [independent panel](../results/observations/campaign_panel.json) contains 32,182 official Test alerts in 416 organizations with `org % 10 == 8`, excluding every organization/alert pair found in Train. These organizations did not contribute to this small campaign's fit or development data. The broader earlier study used separate Train alerts from that residue. This remains a study on a shared corpus.

The small campaign's baseline reached **44.34%** balanced accuracy and the selected program reached **39.62%**. The candidate recovered 2,516 positives and added 6,965 false alarms. It failed. The external exercise never installs a model or requests production approval. The figures for the larger comparison cannot be attributed to the adaptive planner.

## Running a study

Use a home already bound to a central collector. `immunity research-library --enable` opts into public literature lookups. `immunity observer --enable` starts local capture. `--automatic` opts into daily collection, budgeted research turns and a human review request through the configured outbox. `--pending` lists signals to label individually with `--label ID normal` or `--label ID incident`. At least 100 independently reviewed principals are needed. The data are split chronologically.

Use `--start` then `--brief` to export a restricted research packet and `--submit PLAN.json` to submit an offline proposal. Alternatively, `--research` runs one authorized research turn. Plans can request further turns or stop. The hard limits are six plans, twelve experiments and 24 compute units. Use `--freeze` for manual selection, `--assess` for independent replay, then `--request-review` for the dashboard or configured approval channels.

Reviewers see measured outcomes and the exact model fingerprint. The worker rechecks the saved vote, expiry, original model and payload. Existing detection loss, any new false intervention, or lack of improvement disqualifies a candidate. A successful approval only displays advisory scores on `--cases`. `--withdraw PROOF` removes them. `--disable` pauses collection, scoring and authoring. Live inputs are signed, normalized control events. They need not contain the same types of evidence as GUIDE. Operators must validate locally.

## Reproducibility

CI verifies the recorded comparisons and reruns a local synthetic study with no API key. For a full rebuild obtain [the official GUIDE archive](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) under its terms as `guide.zip` in a dedicated scratch directory. The loader verifies its digest. The large offline run uses DuckDB and a vectorized trainer. The live path uses the standard library. Model hashes can depend on the floating point platform. The recorded replay used CPython 3.14, DuckDB 2.0.1 and NumPy 2.5.5 on macOS.

```sh
export PYTHONPATH=src
python benchmarks/external/check_observers.py
python -m pip install duckdb==2.0.1 numpy==2.5.5
python benchmarks/external/guide.py "$DATA"
python benchmarks/external/observations.py "$DATA"
python benchmarks/external/compare_observers.py "$DATA"
python benchmarks/external/campaign_study.py "$DATA"
```

Keep downloaded data, local model files, temporary CSVs, row caches and databases out of source control.
