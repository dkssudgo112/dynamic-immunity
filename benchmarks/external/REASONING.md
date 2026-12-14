# Workflow learning, incident review and corrections

[한국어 운영 안내](../../docs/workflows.ko.md) · [Measured results](../results/reasoning) · [Offline checks](check_reasoning.py)

Three questions require separate measurements. Can a prefix predict the next work item? Can two signals be linked to the same incident? Can an operator correct a false alarm while preserving prior detections? No result below authorizes automatic containment.

## Forecasting a business task

[BPI Challenge 2012](https://data.4tu.nl/datasets/533f66a4-8911-4ac7-8612-1235d65d1f37/1) contains a loan application process. The [BPI process analysis](https://staff.icar.cnr.it/pontieri/private/processmining/progetto/papers/bose_BPIC12.pdf) informs the three activity families in [six symbolic facts](bpi_facts.jsonl). The task predicts the next completed work item. No credit decision or threat classification is made here.

[Preparation](business.py) verifies the input digest and extracts 164,506 completed activities from 13,087 cases. It chooses a single prefix length from 3 through 16 by hashing the case position before examining its outcome. Cases without a later completed work item drop out. Start-time quantiles at 60% and 80% set chronological boundaries. A case crossing a boundary before its target is excluded. Fit has 3,483 cases, development 1,109 and independent evaluation 1,198. Work items are unevenly represented. A fixed four-step feasibility sample had little variety and was replaced before authoring.

| Representation | Development correct | Later cases correct |
|---|---:|---:|
| Latest operation | 874 | 960 / 1,198 |
| Up to four latest operations | 1,066 | 1,150 / 1,198 |
| Selected AI program | 1,087 | 1,175 / 1,198 |

The [recorded study](../results/reasoning/business.json) used four real `claude-opus-5-5` research responses. Public operation names were enabled. The model requested transitions, timing, contrasts, errors, reference facts and earlier outcomes. Its first program scored 1,085. A revision scored 1,087. A knowledge lookup found no direct matches for two work items. Local retrieval recovered aggregated evidence from 19 and 833 fit cases respectively. The final response retained the previous program unchanged. There is no isolated estimate of the retrieval step's effect.

The selected program combines progress through phases, repeated tasks and waiting time. The [interpreter](../../src/dynamic_immunity/immune/program.py) limits syntax, input size, allocations and operations. A local learner estimates outcome frequencies from the longest supported prefix of the program output. Selection uses development accuracy then mean recall across tasks. The independent panel is evaluated after the program is frozen. The 25 additional correct predictions include gains of 29 on lead handling and 1 on incomplete dossiers, offset by losses of 4 on application completion and 1 on offer follow-up. Only three examples in the panel concern fraud assessment. This experiment cannot establish broad security performance.

### Run a study

In an initialized home, supply one symbolic prefix per JSONL row. For example, `{"steps":["open","review"],"seconds":[0,7],"goal":"submit"}`. The operator must separate imported cohorts, avoid future information and choose symbols free of identifiers. The research role and existing daily limits govern calls. Registration queues work for the scheduled researcher if enabled.

```sh
immunity workflow --study fit.jsonl dev.jsonl test.jsonl --knowledge facts.jsonl
immunity workflow --research STUDY
immunity workflow --show STUDY
immunity workflow --assess STUDY
```

Run one research turn at a time while queued. Grade once frozen. The optional `--share-symbols` flag reveals named terms and matching facts. Default private studies use numbered terms and abstract links. The model cannot browse, open files or change policy through this protocol. It can ask for up to four local queries per response. A gap may trigger one extra proposal after the first three turns. Only operator-bound studies can be approved.

For live use, trusted application code supplies `tenant`, `subject` and `workflow=(case_id, operation, None)` to `Engine.evaluate_authenticated`. The terminal tuple contains a completion label in the last position. Keep existing decision handling and report successful HTTP outcomes via `feedback`. WSGI and ASGI middleware also support `authenticated_user` and `workflow` callbacks. Only successful clean interactions contribute. Never let an untrusted header select the identity, operation or outcome.

`immunity workflow --follow TENANT` enables daily study collection. Use `--unfollow TENANT` to stop future collection. Each study takes one case per account and needs at least 50 accounts and 10 cases per chronological split. The next study can reuse remapped concepts from the approved model. `--approve STUDY PROOF` enables only advisory forecasts. Inspect daily counts with `--metrics TENANT`, stop forecasts with `--withdraw STUDY` and delete an inactive study with `--forget STUDY`. Completed traces age out after 90 days. Daily aggregates and inactive studies expire after 180 days. Active studies are retained.

## Incident association

The [Microsoft GUIDE dataset](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) and [research paper](https://arxiv.org/abs/2407.09017) describe labeled security incidents. This is a derived evaluation protocol. Scores are not comparable with the official competition metric.

[Preparation](guide.py) checks the archive digest. It reads 9,516,837 training and 4,147,992 test evidence rows. Alert identifiers can be ambiguous. Within each organization we exclude alerts with conflicting incident, verdict, detector, category or timestamp. We use training organizations with `org % 5 != 0` and test organizations with `org % 5 == 0` to prevent organization overlap. Missing-value codes are the modal training values. The resulting folds contain 709,299 and 158,417 alerts in 4,257 and 889 organizations. We keep retrospective incident IDs and grades out of prediction features.

[Association](association.py) ranks at most one strictly earlier, different-detector alert per pivot sharing typed account, device, message or file evidence. Conflicting account evidence vetoes a link. Highly connected anchors and oversized neighborhoods abstain. The model counts 1,783,477 candidate training pairs with different lag, ambiguity and context. The measured precision depends on the sample construction. Detector diversity is a proxy for independent evidence. The actual central worker requires signed signals in distinct domains and trust zones with a shared actor.

| Candidate strategy | Correct pairs | Incorrect pairs | Incidents linked across ≥24 h |
|---|---:|---:|---:|
| Nearest within 5 minutes | 1,242 | 527 | 0 |
| Nearest within 14 days | 42,119 | 46,502 | 87 |
| Coarse context | 41,875 | 46,746 | 88 |
| Detector and category pairs | 41,879 | 46,742 | 91 |
| Estimated rate ≥0.90 | 415 | 89 | 1 |

Of 41,556 test incidents, 257 span at least 24 hours, 191 also have multiple detectors and 140 have a reachable cross-day candidate under the anchor constraints. In the last row only **4 of 25** proposed cross-day links are correct. The richer detector features were explored after observing the poor coarse results. A new untouched panel is needed to verify them. Do not use these associations to extend blocking.

The central worker stores 14 days of eligible signals and 90 days of review timelines. `immunity control timelines` displays proposals. `immunity control review-timeline CASE normal` or `incident` records a final local judgement. The worker learns a review score from recent independent operator verdicts on other accounts. The short enforcement path keeps its existing five-minute window. No GUIDE data or thresholds are installed.

### Prioritizing existing alerts

[Triage](triage.py) learns the fraction labeled TruePositive versus BenignPositive and FalsePositive combined. It uses 566,396 fit alerts and 142,903 development alerts in separate training organizations. The same 158,417 test alerts are scored. The history feature uses an earlier detector and elapsed time for a shared, unambiguous account. The threshold maximizes balanced accuracy on development only. Balanced accuracy averages sensitivity and specificity.

| Test panel and method | Recall | False positive rate | Balanced accuracy | ROC AUC |
|---|---:|---:|---:|---:|
| All, detector baseline | 97.35% | 52.97% | 72.19% | 0.889 |
| All, history at the baseline threshold | 96.33% | 52.11% | 72.11% | 0.928 |
| All, history with its own threshold | 78.26% | 8.90% | 84.68% | 0.928 |
| First per incident, detector | 77.96% | 58.88% | 59.54% | 0.626 |
| First per incident, history | 24.06% | 9.33% | 57.37% | 0.630 |

The operating point matters. The history model with its own threshold missed all 2,339 positives from unseen detectors. An exploratory fallback to detector-only scoring where context lacks support restored 74.22% recall there. It reached 72.42% balanced accuracy overall and 59.18% on first alerts. See [counts, thresholds and AUC](../results/reasoning/triage.json). Scores apply to pre-existing alerts in this dataset. They do not measure detection from raw traffic.

## Correcting false positives

Use `immunity web-profile --correct reviewed.jsonl --validate new.jsonl --regression prior.jsonl`. Repeat the archive option in release order. The evaluation worker also accepts `--stage correction --train reviewed.jsonl` with the same evaluation files. Supply operator-confirmed false positives labeled `"positive": false`. Keep the staging directory under operator control. The learner derives one supported schema on an existing route, removes conflicting motifs or adjusts a non-temporal score boundary. Temporal models still require full retraining.

The candidate must preserve all prior detections in the replay, cause no extra clean interventions and recover at least 20 distinct fresh normal requests. It must also meet the existing 1,000 clean and three additional positive requirements. Review records cannot serve as validation records. Use `--approve PROOF` only after inspecting the result. `--rollback PROOF` restores the preceding profile. Nothing here changes built-in rules.

The [local exercise](../workflow_service.py) advances a synthetic calendar for 120 days, sends 720 real loopback requests, reopens the engine 11 times and correlates 116 four-day VDI/database pairs. A scripted author exercises forecast deployment on two simple workflows. The separate correction test recovers 1,200 distinct synthetic clean requests from one operator example while retaining 12 positive detections. A competing change loses 12 and is rejected. These are functional checks. Long-term performance at a real site remains unmeasured.

## Reproduction

CI runs the offline checks and the loopback exercise without API calls. To recompute the external results, obtain the [original BPI log](https://data.4tu.nl/file/533f66a4-8911-4ac7-8612-1235d65d1f37/3276db7f-8bee-4f2b-88ee-92dbffb5a893) as `bpi.xes.gz` and the [original GUIDE archive](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) as `guide.zip` subject to their terms. Use a dedicated scratch directory with several GB of free space. The full replay writes CSVs and a DuckDB database there. It replays the recorded proposals and verifies every query result, program score and aggregate. Do not commit input corpora or generated databases.

```sh
PYTHONPATH=src python benchmarks/external/check_reasoning.py
python -m pip install duckdb==2.0.1
PYTHONPATH=src python benchmarks/external/check_reasoning.py --data "$DATA"
```

For BPI only add `--business-only`. Rerunning the live author requires a configured research provider and can produce different proposals.
