# Learning which alerts to review under delayed and selective feedback

## Protocol registered before asking the models

[The previous ranking study](PRIORITY.md) improved agreement with an expert queue, but returned fewer confirmed incidents. Its secondary outcome test used a large stock of past confirmations. Here every policy starts without labels, gets the same daily review capacity, and can learn only from its own choices. The evaluator retains the other labels for coverage accounting. This is offline counterfactual replay. Cases do not change in response to review.

### Two separate tasks

- First use of [TalTech NAD-CD](https://github.com/ristov/nad-cd/tree/a2b83daf10b463d13d3ccc7cb095ef250a1ff122). Credit Risto Vaarandi and Alejandro Guerra-Manzanares, [NAD-CD: Addressing concept drift in network IDS alert classification for Security Operations Centers](https://doi.org/10.1016/j.jisa.2026.104663), 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We derive daily counts and re-rank the published groups without reproducing their classifier. They describe retrospective importance labels based on investigations, and active sampling among outliers. We use their daily cost of 33 labels, with a fixed cap of one group per signature per day. An important group is not proof of a successful attack. Use the local calendar dates in the release. Warm up during October 2022, select on November 2022 through March 2023, then advance without reset through four withheld quarters from April 2023 through March 2024. During design we inspected fields, sizes, ranges and several opening days in the warm-up.
- [Microsoft GUIDE](https://www.kaggle.com/datasets/microsoft/microsoft-security-incident-prediction) measures incident dispositions separately. This corpus has been used previously in the project, including the dates below. We have inspected overall date counts. Combine Train and Test by organization and incident. Use the earliest recorded alert, then smallest numeric alert and detector on ties. Group evidence for that alert. Review up to three incidents with distinct detectors per organization per UTC day. Warm up June 3–5, 2024. Score June 6–16. Assign organizations by the integer SHA-256 of ASCII `di-feedback-1/` plus decimal OrgId modulo five. Use residue zero for development, the next four for evaluation. Only a consistent TruePositive counts. Report BenignPositive and FalsePositive separately, and leave missing or conflicting grades unknown. An organization has its own memory. Incident formation time and actual grading timestamps are unknown.
- Neither task assesses attacks without alerts. No direct comparison of absolute scores across the two datasets. No data sharing between organizations, runtime model calls, suppression or deployment. Source text, addresses, identifiers, labels, and raw rows never enter the model prompt.

### Information and decisions

For each closed day, observe groups with pseudonymous detector and context, size (floor log2 of group count, capped at 12), and upstream outlier bit. Network context uses protocol, whether each port and the internal host vary, and whether a single internal port is below 1024. GUIDE uses the first alert category, evidence row count and no outlier indicator. Labels and last observation dates are held separately. Equivalent rows have identical features. Use one representative with the greatest label-independent SHA-256 tie key per identical bin. Credit only that representative's individual verdict. Report the full raw population and positives, the distinct-detector capacity bound and the choices. Never count matching neighbors as found.

Rank the day by score then descending tie key. For authored policies the last one fifth of seats (floor, minimum one) may use a separately authored exploration score on the remaining detectors. The initial seats always take priority. Unused seats expire. Only graded selections return as binary votes after one complete intervening day, and for GUIDE only after the last recorded day of that incident plus the same delay. These are assumptions. Each method has a distinct history, including during warm-up. Votes never alter the day that generated them. Arithmetic has access to counts of past votes by detector, context, detector with context, shape and site, recent and last detector outcomes, exposure counts, daily counts and current shape. No identities or calendar constants are supplied.

Eight controls include blind ordering, volume, outlier priority, the previous minimum-12 confirmation rate, Laplace-smoothed detector rate, recent history, a joint context score, and a score with targeted exploration. Select the strongest initial control independently per task. Six completed research generations, at most eight metered attempts using Claude Opus 5.5 or GPT-5.5 with up to two novel programs per reply. Record failures. Compare every program under its own history on both development tasks. The objective is the number of positive selections, with identical total review counts. Replace an incumbent only for strictly more positives, keeping the earlier proposal on ties. Provide numeric diagnostics on mistakes and prior bounded programs to inform the next generation. Commit the trajectory before evaluating held-out outcomes. Evaluate every retained generation including unchanged stages.

### Subsequent review selection

The original six turns and their success criteria below remain frozen. New runs compare each proposed review policy with the incumbent using their own delayed histories. At both two and seven days, require equal daily workloads, no lost individual positives, at least one additional positive, no increase in explicit false or unknown grades and no reduction in detector breadth. Feed aggregate changes back to the author. Recheck every retained handoff on the evaluation organizations or dates, in addition to the original panel and uncertainty checks. Detection thresholds remain a separate experiment. Neither contest authorizes deployment.

The [three-turn GUIDE replay](../results/selective-feedback/retention.json) asked GPT-5.5 for small changes to the incumbent review score without exploration. All six proposals failed development selection. The development digest covers all three rounds, choices and scores. Each audit row lists gains, losses and signed changes in explicit false grades, unknowns and breadth, first at two days and then seven. These are diagnostic results on previously used organizations. Both existing `--verify` commands below check the additional evidence without model credentials.

### Success and failures

Report per-panel counts, new and lost individual positives, breadth of distinct positively selected detectors per organization, and all eight controls. Compute 2,000 paired bootstrap draws with seed 6431, clustering by consecutive seven-day blocks for NAD-CD and by organization for GUIDE. Use the 2.5 and 97.5 percentiles of change in positives per review. These intervals describe observed variation conditional on the replayed histories.

Require all of the following per task for evidence of consistent improvement on that task.

1. Held-out positive totals never fall across the seven stages and improve strictly at least twice.
2. The final policy beats the original control in at least three of the four panels and all controls in aggregate. The lower paired bound versus the original winner must exceed zero.
3. At the same workload the policy retains at least 95% of the original positive selections and at least the original breadth. On GUIDE it must not choose more FalsePositive cases.
4. The gain over the original control remains positive with a seven-day feedback delay. Report the final scorer with no feedback, and with the original control's feedback, as sensitivity tests. These do not replace the main comparison.

For an overall claim require both tasks to pass, including arithmetic and decision replay checks. Even a pass cannot change operational permissions. The two studies address different endpoints, the source decisions may contain hindsight, the network data cover one institution, and neither replay is a prospective field experiment.

### Supplemental detection test registered before the first call

On the development portion only, the context control already recovered 4,881 of at most 4,893 important network groups at the review cap. To address this ceiling, also test every group's classification, including groups outside the queue. Keep the preceding selection test unchanged. Add a second, independently selected winner per task using the same reviewed labels and the same proposed policies. The feedback source is still the distinct-detector daily review queue. Model authors can optimize both outcomes. Development summaries are supervised offline. Deployment would not have a complete labeled development stream by default.

For each control and proposal, predict positive for every individual group whose rank score reaches a fixed threshold. Choose a threshold from the distinct development scores to maximize micro F1 over known labels. Break ties by fewer false positives, then larger threshold. Keep the earliest method on equal F1. At test time freeze both the score code and threshold for every stage. No new calibration on future months, organizations or outcomes. Count every event in a tied bin with its own label. For GUIDE treat both BenignPositive and FalsePositive as negative for the binary task, exclude and count unknowns. The resulting false flags differ from the source's FalsePositive grade. Count TP, FP, TN and FN, report sensitivity, precision and false positive rate separately. A flag never dispatches a review or changes policy.

Test the same nondecreasing trajectory and two strict improvements, three of four panel gains, aggregate superiority, positive paired lower bound and seven-day sensitivity, using micro F1. Require no increase in either FP or FN versus the starting control, and count previously detected positives displaced even when others compensate. For this track require retention of at least 95% of the starting true positives. Report separately from the primary results. Failure on one endpoint cannot be rescued by the other.

### Visibility of rejected proposals

The first model turn did not displace either control. Before opening any withheld panel, also record a separate best-authored-only trajectory for each task and endpoint using the same development criteria and first-on-tie rule. It starts at the first generation and cannot promote a rejected candidate. This makes progress or regressions visible when a strong incumbent never changes. Thresholds, sampling, work budgets and primary conclusions remain unchanged.

### Exploratory follow-up on different stages of detector history

After inspecting both primary results and the history breakdown, test one specific combination on the same data. Preserve all decisions, review choices and history of the active sampling control. For the binary endpoint use the development-selected authored classifier with its frozen threshold only on a detector's first observed day in a site. For all other cases keep the control classification. Use the same rule on both datasets. Check both the one- and six-intervening-day assumptions, all panels, individual gains and losses and differences from the active control. Compare blind and previously seen rules separately. No model calls or fitting. This analysis reuses exposed outcomes, cannot satisfy a promotion criterion and must not be enabled as an operating policy.

## Outcome

[한국어 상세 안내](../../docs/review-cycle.ko.md) · [Frozen trajectory](../results/selective-feedback/trajectory.json) · [Meter](../results/selective-feedback/usage.json) · [Network](../results/selective-feedback/nad.json) · [Incident](../results/selective-feedback/guide.json)

Neither task passed either promotion test. Six accepted real model turns produced twelve pairs or single scoring programs. Claude Opus 5.5 supplied turns 1, 2, 3 and 5. GPT-5.5 supplied turns 4 and 6. One earlier invalid reply consumed a reservation. Its token counts are estimates, and the provider bill is unknown. See [the protocol](https://github.com/dkssudgo112/dynamic-immunity/commit/0a6585f), [the supplemental registration](https://github.com/dkssudgo112/dynamic-immunity/commit/3d12313) and [the frozen decisions](https://github.com/dkssudgo112/dynamic-immunity/commit/4bf32e4). The supplementary score columns compare the strongest development control with the best authored development challenger. The original leader is retained when no development program wins.

| Evaluation | Control | Authored challenger | TP | FP | FN | TN | F1 |
|---|---|---|---:|---:|---:|---:|---:|
| NAD-CD | active | | 156,677 | 527 | 265 | 7,932,496 | 99.75% |
| NAD-CD | | generation 5, second | 123,255 | 382 | 33,687 | 7,932,641 | 87.86% |
| GUIDE | active | | 93,677 | 13,632 | 24,753 | 457,183 | 83.00% |
| GUIDE | | generation 4, first | 90,518 | 10,992 | 27,912 | 459,823 | 82.31% |

- The network task evaluated all 8,089,965 groups over 366 days with 12,078 reviews. The primary review leader fell from 11,824 to 11,822 correct picks. No authored detector overtook active sampling in development. The high control F1 hides [poor specificity on new rules](../results/selective-feedback/nad-history.json). On first observation days the control flagged 216 of 220 unimportant groups. With earlier votes it missed only 56 of 153,132 important groups. No inference about undetected intrusions follows.
- GUIDE evaluated 603,008 incidents in 4,325 organizations with 38,668 reviews. There were 13,763 unknown grades. The review leader held at 9,694 true-positive choices. The final classification leader gained 2,398 positive incidents and displaced 5,557. The difference in paired F1 had a 95% interval of −1.95 to +0.24 percentage points. [Results by prior votes](../results/selective-feedback/guide-history.json) depend on what each policy chose to review.
- The [first-day diagnostic](../results/selective-feedback/first-day.json) held the active control's feedback and selections fixed. Substituting the authored flag only on each detector's first day added 30 important network groups with no losses and 186 fewer false flags. All net false-flag savings occurred in one quarter. In GUIDE the same substitution displaced 413 confirmed cases and added 12. These exploratory results reuse observed outcomes.
- The data reader initially ran two DuckDB processes with the same spill directory. One stopped. We isolated spill directories and rebuilt both inputs. The completed incident audit was byte-identical. The second CSV reader reconstructs every input and outcome independently. A separate history implementation and arithmetic interpreter verify each reported policy's daily order and flag digests. This is reproducibility within the project, pending external review.

### Local operator comparison

Run `immunity review-cycle --help`. Use a private folder per organization, pseudonymization key and profile. Select `nad-control`, `nad-authored`, `guide-control` or `guide-authored` explicitly. Each is an offline advisory experiment. The authored profiles include rejected candidates. Never infer that zero flags means safe. Without feedback some scorers returned no positive flags at all.

Supply one JSON object per group in closed UTC day order, with `scope`, `case`, `detector` and `context` as domain-separated, locally keyed HMAC-SHA-256 aliases in lowercase hex. Include Unix seconds in `at`, group size in `size` (1–1,000,000) and a Boolean `outlier`. Use stable detector and service category aliases, unique case aliases and complete days. Trusted operators may submit selected cases only, with the same `scope`, `case`, actual receipt second `at` and `verdict` of `positive` or `negative`. A verdict received on a later day within 90 days enters learning from the following day. Never backdate verdicts. Conflicts roll back the import.

```sh
immunity review-cycle days.jsonl --profile guide-control --journal ./private --show-references
immunity review-cycle next.jsonl --profile guide-control --journal ./private --feedback outcomes.jsonl
immunity review-cycle --profile guide-control --journal ./private --show-references
```

The optional journal stores per-scope observations in aggregate and retains selected aliases until the next input more than 90 days after selection. Paired 7/30/90-day reports use the chosen profile's reviewed sample and common history. They do not estimate population false-positive rates. Use protected storage. There is no built-in encryption or wall-clock deletion. The snapshot is bounded at 32 MiB. Daily groups are capped at 250,000 and imports at 2 million groups and 100,000 feedback records.

### Reproduce without model keys

Use the [manual workflow](../../.github/workflows/feedback-evidence.yml) or start in a clean checkout with CPython 3.13, curl, bzip2 and at least 12 GB of private temporary storage. Review the dataset licenses first. To use local copies, put both pinned archives under `$work/source` as `nad-cd.csv.bz2` and `guide.zip`. Otherwise the readers fetch them. The operator replay maps recorded network dates to separate UTC days to preserve the source calendar. Use separate temporary directories outside the repository and delete all raw and intermediate data after validation.

```sh
set -eu
umask 077
work=$(mktemp -d)
python3.13 -I -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -I -m pip install --no-deps .
"$py" -I -m pip install --require-hashes --only-binary=:all: -r .github/netflow-replay.txt
export PYTHONPATH=benchmarks/external PYTHONDONTWRITEBYTECODE=1
"$py" benchmarks/external/check_feedback.py
"$py" benchmarks/external/feedback_data.py "$work" dev
"$py" benchmarks/external/feedback_study.py "$work" --verify
for panel in nad guide; do
  "$py" benchmarks/external/feedback_data.py "$work" audit --task "$panel"
  "$py" benchmarks/external/feedback_audit.py "$work" "$panel" --verify
  "$py" benchmarks/external/feedback_first.py "$work" --task "$panel" --verify
  python3.13 -S benchmarks/external/feedback_source.py "$work" "$panel"
  python3.13 -S benchmarks/external/feedback_independent.py "$work" "$panel" --verify
  "$py" benchmarks/external/feedback_operator.py "$work" "$panel"
done
```

To research new programs, use a new private workspace and an explicitly metered research-only route. Run `feedback_study.py "$work" 0` after preparing development data. For each turn 1–6 run `feedback_author.py "$work/packets" "$n" --home "$home" --profile "$profile"` and then `feedback_study.py "$work" "$n"`. Use a scoped credential only for authoring. Keep failed attempts in the budget. Register new untouched data for any confirmatory study since this release already exposes both outcomes.
