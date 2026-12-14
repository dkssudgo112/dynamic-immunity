# A chronological, fixed-budget enterprise access study

Source: Alexander D. Kent, [Comprehensive, Multi-Source Cyber-Security Events](https://doi.org/10.17021/1179829), Los Alamos National Laboratory, 2015. See [original schema and terms](https://csr.lanl.gov/data/cyber1/) and A. D. Kent, *Cybersecurity Data Sources for Dynamic Network Research*, 2015. The [public archive mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2015) exposes the compressed files without credentials. Check both SHA-256 values in auth_prepare.py. Do not publish the records, intermediate files, or identifiers.

## Fixed study design

This study prioritizes closed shifts for human review. An analyst gets ten account tickets per eight-hour period. It is retrospective, cannot enforce or contact a network, and measures neither prevention nor per-request recall. The 58 days are one pseudonymized enterprise with an exercise. Only the annotated account in the correct shift counts. Multiple markers for the same account and shift give one ticket. Do not infer that other accounts are benign. The coarse label can credit review of unrelated activity by that account in the same shift.

Before model authoring, the dates and frequencies of annotations were inspected to avoid a test with no marks. Use candidate accounts from cross-machine authentication records with a user alias, two known endpoints and a recorded success or failure. Unmatched labels remain in denominators. Compute current peer context at shift close. Commit complete shifts to a rolling seven-day history only after feature extraction. Candidate programs get 32 clipped counts, no identities, label, calendar or metadata.

- Development covers days 1 through 10 including warm-up. Six model turns, at most two proposals each, capped at eight API attempts. Every turn sees the leading and alternate programs, recent outcome, utility history and cohort feature averages. Identity checks, independent scoring, and an instruction-limited expression interpreter are outside the model's authority.
- Controls are volume, new associations, novelty with peer support, and a discrete rarity score inspired by [HBOS](https://www.dfki.de/fileadmin/user_upload/import/6431_HBOS-KI-2012.pdf). The last score uses the negative sum of log bin counts with additive smoothing. It is not a reproduction of PyOD. [Metelli and Heard](https://doi.org/10.1214/19-AOAS1286) motivate tracking first-seen links and conditioning on previous activity.
- Select by mean expected recall at 1, 5 and 10 and mean expected recall at 10 across days with marks. At the boundary use fractional credit for ties. Keep the earlier program on a tie. Also report whole tickets, with ties ordered by a fixed hash independent of labels.
- Commit the final lineage before opening any later scores. Evaluate controls and successive winners once on days 11–16, 17–23, 24–30 and 31–58. The last period has no annotations, so report workload only. A trend requires improvement across generations on multiple later periods, not just the single best candidate. Compare to the best development control on identical observations. Report concentration and repeated reviews.
- No program from this benchmark automatically becomes an operating policy. A model may be useful for investigation even if its results are unsuitable for automated denial.

## Secondary comparison added during development

The first three model turns did not beat the original selection utility. A first-turn proposal found more marked account-shifts at rank ten, however. Before opening later periods, retain the best **model-authored** proposal so far at each generation separately. Score it directly, then fuse its rank with the discrete rarity control using [reciprocal rank fusion](https://cormack.uwaterloo.ca/cormack/cormacksigir09-rrf.pdf). Use average ranks for tied scores, a fixed offset of ten equal to the review budget, and truncate each shifted reciprocal at nine decimal places. This is a secondary diagnostic. It does not replace the first contest, change its history, add cases to the review budget, or influence its winner.

## Rebuild the frozen measurements

The public data are about 7.6 GB compressed. This requires Python 3.13 or 3.14, a C++17 compiler and zlib headers. Use a private empty directory outside the checkout. The following shell assumes `work` is its absolute path. Verify the provider terms before fetching. The `source` directory can instead be populated from the original LANL archive. Keep the materialized actor lookup and histories private and remove them after verification.

```sh
set -eu
umask 077
mkdir "$work/source"
base=https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2015
for name in redteam auth; do
  curl -fsSL --proto '=https' --proto-redir '=https' "$base/$name.txt.gz" -o "$work/source/$name.txt.gz"
done
export PYTHONPATH=src:benchmarks/external
dir=benchmarks/results/access-review
for phase in prepare dev audit; do
  python benchmarks/external/auth_prepare.py "$work" "$phase"
done
python benchmarks/external/auth_study.py "$work" verify --frozen "$dir/frozen.json" --result "$dir/audit.json"
python benchmarks/external/auth_fusion.py "$work" "$dir/frozen.json" "$dir/fusion.json" --verify
python benchmarks/external/check_access.py
```

The Linux workflow [Access and WAF evidence](../../.github/workflows/defensive-evidence.yml) also supports a fresh download. It does not upload working files or call a model. The two local reproductions used separate environments, compilers invoked separately and the same original archives. Such reproduction does not establish independent organizational performance.

## New live study

Use a new work directory with only the prepared development history. Configure one explicitly authorized research-only profile with a metered gateway, no fallback, and a small daily request and output allowance in an isolated home. The author accepts only Anthropic or OpenAI Responses. Only validated count summaries and previous score programs are sent. Keep the credentials scoped to the author invocation. Do not grant them to the data reader or verifier.

```sh
python benchmarks/external/auth_study.py "$work" 0
for n in 1 2 3 4 5 6; do
  python benchmarks/external/auth_author.py "$work" "$n" --home "$home" --profile "$profile"
  python benchmarks/external/auth_study.py "$work" "$n"
done
```

Commit the frozen selection before preparing later shifts. Use new output files with `audit` and the fusion command without `--verify`. The published run consumed six calls to Claude Opus 5.5, 12,695 input tokens and 10,405 output tokens. No billed price was available.

## Findings

The highest development utility stayed with the discrete histogram method throughout. The best model-authored challenger was found on the first turn. Among 129 marked account-shifts on days 11–30, the control recovered 20, the challenger 10 and rank fusion 14 with 600 review slots each. The independent score evidence is insufficient to support promotion. On days 31–58 there were no marks, so 840 queued reviews cannot be scored for precision. [Full findings in Korean](../../docs/adaptive-evidence.ko.md)

For a local workload comparison, `immunity access-review counts.jsonl` reads sorted closed eight-hour windows for one tenant. Use six fields per row, namely `window` (Unix time divided by 28,800, rounded down), `actor`, `origin`, `destination` (three locally keyed 64-character lower-case hex aliases), `successes` and `failures` (nonnegative integer counts). Each triple occurs once per window. Prior history must be included. No network, label, key, or policy changes are needed. The output omits aliases unless explicitly requested with `--show-references`.

## Independent ordering audit

The [separate scorer](independent_ranking.py) uses only the Python standard library and the materialized count vectors. It reconstructs the rolling histogram scores, implements the frozen AI finalist arithmetically, and fuses ranks via bucket frequencies. It checks 12 digests covering the ordered top-ten queues for all 144 later shifts. The shared source materialization and labels remain common to both evaluators. For an additional verification after the steps above run the following from the checkout root.

```sh
python benchmarks/external/independent_ranking.py "$work" "$work/other-ranks.json"
cmp "$work/other-ranks.json" benchmarks/results/access-review/independent.json
```

The exploratory budget sensitivity analysis recovered 3, 10, 20, 40, 63 and 88 marked account-shifts with the histogram control at 1, 5, 10, 25, 50 and 100 reviews per shift. The AI-only and combined methods did not beat it at these budgets. Only ten reviews per shift was the original operating point.
