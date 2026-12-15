# Which connection should an investigator open?

**Keep the existing account review order.** The selected model proposal missed every marked relationship in both evaluation streams. The simpler contact frequency score missed all the RBA markers as well. This is a negative study at a constrained workload. It does not establish prevention or justify production deployment.

[한국어 해설](../../../docs/access-relations.ko.md) · [Precommitted questions and subsequent exploratory addenda](PLAN.md) · [Frozen decisions](../../results/relations/trajectory.json) · [Usage](../../results/relations/usage.json) · [Rebuild on GitHub](../../../.github/workflows/relations-evidence.yml)

## Reading the experiment

The original [account experiment](../AUTH.md) selected ten accounts every eight hours. A marker on any connection of a selected account in that window counted. This study also asks whether the **displayed connection** contains an actual marker. Repeated events for a single account, origin and target share a contact record. A human still has to inspect its events.

| Evaluation unit | Slots | Targets | Old account score | Contact frequency score | Development-selected AI |
|---|---:|---:|---:|---:|---:|
| [LANL user account and window](../../results/relations/legacy.json) | 600 | 129 | 20 | 13 | 0 |
| [LANL remote contact and window](../../results/relations/remote.json) | 600 | 283 | — | 4 | 0 |
| [RBA account, network and client in one window](../../results/relations/rba.json) | 11,520 | 128 | — | 0 | 0 |

- The historical comparator is recomputed using the original account order and tie policy. Contact frequency preserved 10 of those 20 positives and added 3. The difference was −7, with a paired, date-resampled interval of [−13, −2]. The AI trial preserved none. With perfect knowledge of labels, the ten-account cap and one displayed link per account allow at most 89 hits in either LANL task.
- The remote account population includes computer accounts. Window labels are based on exact timestamp, destination-side account and both endpoints. Of 749 original exercise marks, 735 matched a remote LogOn on either account column and the intersection was 735. In the evaluation interval 409 of 411 matched. Deduplication leaves 283 marked relationship-windows across 129 marked account-windows. The frequency score put 11 of those accounts in view and displayed four marked contacts. Unmarked records have unknown status.
- The RBA evaluation contains 30,707,268 attempts, 19,960,942 contact groups and 12,296,054 account-windows. The four periods contain 41, 45, 42 and 0 marked groups. Of 130 marked attempts, 128 distinct groups count. A recorded takeover mark and an incident independently verified at a customer are different endpoints. No label means no credit. The fourth period provides no positive recall estimate.
- [IAM-UEBA workload](../../results/relations/iam.json) covers 74,482 logins over 3.1 years, 74,469 after warm-up. At the same 20,126 selections, the control visited 9,373 distinct accounts and selected one account 402 times. The trial visited 11,105 distinct accounts and repeated one up to 80 times. There are no incident labels. Lower repetition alone cannot establish quality.

## How the research loop failed

1. LANL days 1–2 build history. Days 3–10 compare six controls and two new observer/ranker pairs per usable generation. A model gets bounded development summaries and prior arithmetic only. Each proposed observer measures a contact. Its output becomes additional local, peer and previous-window features for a second model-authored ranking function. The small language has no imports, general execution, tools or network access.
2. Eight calls yielded five usable GPT-5.5 turns with ten proposals, totaling 14,595 input and 23,622 output tokens for accepted turns. Claude Opus 5.5 declined twice and one reply reached the 4,200-token limit without a usable proposal. The meter records that response as a successful transport. Estimated reservations are separate from measured usage. The six-generation requirement failed.
3. The frequency control found 11 of 68 account-windows and 4 of 234 contacts in development. It remained the winner every turn. The best authored path was g1_1, g1_1, g3_2, g3_2, g3_2. g3_2 found one account-window and no correct contact during development. [All programs were frozen](https://github.com/dkssudgo112/dynamic-immunity/commit/32e79fc5f33b6b652762c9cef510441a620568c5) before application to later data. The trial CLI exposes g3_2 for comparison only.
4. Within LANL days 11–16, 17–23 and 24–30 the frequency score recovered 12, 0 and 1 accounts and 4, 0 and 0 contacts. The selected AI missed all three periods. Its RBA result by authored generation was 1, 1, 0, 0, 0. Other programs' retrospective scores cannot select a replacement. The best of the six predefined controls on RBA was peer at 3 of 128. LANL days 31–58 measure workload only.
5. Signed count differences use 2,000 paired resamples of entire dates. All three registered endpoints failed. The original public LANL data had previously been studied. An implementation cross-check and a clean hosted replay are reproducibility checks, with no independent third-party or production validation.

### Exploratory diagnostics after grading

The [miss reports](../../results/relations/legacy-misses.json) use a full sort independent of the top-ten selection routine. Of 129 marked accounts, 122 fell below rank 100 with g3_2. For the remote score, 82 additional marked contacts belonged to selected accounts whose top contact was different. Showing three contacts for those accounts increased the number of marked contacts shown from 4 in 600 rows to 11 in 1,698. Showing more distinct accounts first found 6 at the exact same row budget per window. Only five distinct positively selected accounts were represented among the 11. The [remote](../../results/relations/remote-display.json) and [RBA](../../results/relations/rba-display.json) comparisons are descriptive. The broader RBA display still found zero for the control. This measures visibility, without claiming that three rows take the time of one.

The [history ablation](../../results/relations/habits.json) compares four simplified frequency scores, each with and without preferring groups containing successes, over seven and ninety days. This was motivated by [Freeman et al.](https://www.ndss-symposium.org/wp-content/uploads/2017/09/who-are-you-statistical-approach-measuring-user-authenticity.pdf) and [Wiefling et al.](https://arxiv.org/abs/2206.15139). Our estimators omit hierarchical smoothing and subfeature weighting. All attempts compete for the same top ten. The number of marked groups with an earlier successful login by that user went from 27 to 65. All sixteen comparisons missed all 128 marked groups. These results say little about the papers' original methods or an interactive authentication challenge.

## Local comparison

Use one private tenant per file. Provide one JSON line per unique contact per **completed** eight-hour UTC window, in increasing window order. The fields are the six from [access review](../AUTH.md) plus integer `first` and `last` offsets in seconds from 0 to 28,799. `window` is Unix seconds divided by 28,800, rounded down. Use tenant-keyed HMAC-SHA256 aliases, 64 lowercase hex characters each. Share a device namespace only when the two endpoints genuinely represent the same type of entity. Keep raw identifiers and keys outside the tool. No extra fields or labels are allowed.

```sh
immunity access-review timed.jsonl --compare-relations
immunity access-review timed.jsonl --compare-relations --contacts-per-account 3 --show-references
```

Only the second command includes local aliases. Each ranking keeps at most ten accounts. The first displayed contact determines overlap. The additional contacts are context. Scoring uses 21 past windows including any gaps plus closed-window peers. An earlier link requires a strictly earlier first appearance in the preceding hour of the same interval. Default output includes counts even at cold start. The history is rebuilt from this file each run. Limits include 100,000 contacts per window, 2 million retained contacts, 10 million input rows and a span below 5,490 intervals. Ties use stable positions in alias order. Aliases that differ from the benchmark's private anonymous ordinals may change tied choices. This command does not alert, alter access, approve labels, send data to a model or replace `--compare-budget`.

## Rebuild

Use Python 3.13, a C++17 compiler, zlib, curl and a clean private scratch directory with at least 20 GiB free. The project and NumPy wheel are the only required Python packages. No provider credentials are needed. The [hosted job](../../../.github/workflows/relations-evidence.yml) starts from a clean installed wheel and runs the three datasets in separate jobs. The quick check runs offline without NumPy.

```sh
PYTHONPATH=src python3 benchmarks/external/check_relations.py
umask 077
work="$(mktemp -d)"
python3.13 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -m pip install --no-deps .
"$py" -m pip install --require-hashes --only-binary=:all: -r .github/relations-replay.txt
export PYTHONPATH=benchmarks/external
r=benchmarks/external/relations
"$py" benchmarks/external/capacity/download.py "$work" redteam auth
"$py" "$r/data.py" "$work" dev
"$py" "$r/study.py" "$work" --verify
"$py" "$r/data.py" "$work" audit
for task in iam rba; do
  "$py" "$r/transfer.py" "$work" "$task"
done
for task in legacy remote iam rba; do
  "$py" "$r/parity.py" "$work" "$task"
  "$py" "$r/audit.py" "$work" "$task" --verify
  if [ "$task" != iam ]; then
    "$py" "$r/diagnose.py" "$work" "$task" --verify
  fi
done
for task in remote rba; do
  "$py" "$r/expand.py" "$work" "$task" --verify
done
"$py" "$r/habits.py" "$work" --verify
```

Keep the scratch directory private and discard it when done. The quick check pins the trace and reconciles decision paths and counts. The full job rebuilds digests, eligible populations, full ordered choices and hit hashes. Two implementations compare all 36 raw observations, both scores and displays on all 60,634 IAM groups, the first two windows of both LANL populations and the first five RBA windows. They share grouped input. Model text is interpreted with restricted integer operations, with a third arithmetic check on sampled rows. This rebuild tests the frozen programs, not deterministic regeneration of the model outputs.

## Source credits and changes

- Alexander D. Kent, [Comprehensive, Multi-Source Cyber-Security Events](https://doi.org/10.17021/1179829), Los Alamos National Laboratory. [Collection notes](https://csr.lanl.gov/data/cyber1/). We regroup authentication observations and join exercise markers. The broader extraction follows [C. Larroche](https://arxiv.org/abs/2607.29390) and the [LMDEval reader](https://github.com/cl-anssi/LMDEval/blob/2b95a68387fa59853426c671c5ef3fced6cb5dd0/extract_lanl.py), using a different unit and split.
- Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem and Luigi Lo Iacono, [Login Data Set for Risk-Based Authentication](https://zenodo.org/records/6782156), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [Associated publication](https://doi.org/10.1145/3546069). We group the synthesized login records and evaluate the account-takeover field separately. The attack-IP field is never used.
- Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, Antonio José Estepa Alonso and Jesús E. Diaz-Verdejo, [IAM-UEBA](https://zenodo.org/records/22871318), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We group `log_in` events using opaque network tokens and a joint OS/browser family. No re-identification. The published reports contain calculations and digests only.
