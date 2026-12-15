# Daily review across identity, devices, files, mail and web activity

[한국어 결과와 사용법](../../../docs/workday-review.ko.md) · [Selection, chronology and later diagnostic addenda](PLAN.md) · [Six frozen model turns](../../results/workday/frozen.json) · [Usage](../../results/workday/usage.json) · [Reproduction workflow](../../../.github/workflows/workday-evidence.yml)

## Scope

How often would a human reviewing at most ten accounts each day see a recorded exercise incident? Starting from the [login-only experiment](../relations/README.md), this study lets an author measure several channels together. Each proposal supplies two functions. The first assigns a measurement to a complete account-day. The second assigns its priority after observing the first function's history and current peer distribution. Every proposal is evaluated both alone and in the last two positions of the strongest fixed standalone control. The primary comparison uses ten positions, with fixed depths one and five also reported.

[Brian Lindauer, Insider Threat Test Dataset](https://doi.org/10.1184/R1/12841247.v1), CMU Software Engineering Institute and ExactData, 2020. [CMU collection and context](https://www.sei.cmu.edu/library/insider-threat-test-dataset/). Releases r4.2 and r5.2 are simulated organizations from the same family of generators. Read the repository terms and accompanying notices before obtaining them. Copyright © 2011 ExactData, LLC, All Rights Reserved. We publish code, derived measurements and aggregate results only. Keep the inputs and all scratch files private. Never navigate to any address in the material. No source rows are copied into this repository or provided to the model.

The [public CERT UEBA implementation](https://github.com/hugo-kte/insider-threat-ueba) informed our choice of budgets, personal deviations and exclusion of raw web volume, which can reflect how events were injected. The conventional forest control is based on [Liu, Ting and Zhou](https://www.lamda.nju.edu.cn/publication/tkdd11.pdf). Different coverage, time boundaries, features and label joins prevent a direct comparison with published scores. All readers and scoring code here are our own.

## What is measured

- Each covered date closes before ranking. Include every account on any of the five streams, even with no retained signal. One row covers one account's day. No personality, message content, file name, full URL, role, staff attribute or external threat feed. The web feature counts previously unseen site categories per account. It does not inspect which specific sites they represent.
- Use the first sixty calendar dates as history. Select on r4.2 dates 61–240 only. Freeze code, winners and all measurements before the two evaluations. Evaluate later dates in r4.2 and dates 61 onward in r5.2. The latter starts with its own history. The forest carries only frozen splits from the first release's warm-up.
- A case is one official detail file. Match on channel, event ID, timestamp, recorded account and computer. An observably affected account can differ from the named person. A matched review credits that account-day once. A case is reached on the first selected day with matching evidence. A review does not prove that a person diagnosed the incident. Unmatched markers remain in the denominator. Report both cases already underway at the boundary and new cases. The delay is relative to the first marked day in the evaluation span.
- Six GPT-5.5 calls produced twelve complete proposals. Only clipped summaries for groups of eight or more development records, comparison counts and prior bounded expressions were supplied. The measured total was 25,921 input and 22,731 output tokens. The author cannot change the grading program. The on-device evaluator supports bounded integer expressions, no execution of Python strings. Reproduction needs no key.
- The trial is the development winner, [frozen before evaluation](https://github.com/dkssudgo112/dynamic-immunity/commit/bf7255aace2629a7f90ee53ec6a96363ff245afa). In development it reached 20 of 25 exercise files versus 16 for the selected fixed control and 11 for login deviations alone. No later generation replaced it. This fails the requirement for repeated improvement.
- [Later dates](../../results/workday/later.json) and [transfer](../../results/workday/transfer.json) contain all choices at depths 1, 5 and 10, positive overlap, gains and losses, timing, account breadth, input hashes, period breakdowns and decision gates. Uncertainty is the empirical interval of 2,000 paired samples of seven-date blocks including any partial last block. The 95% preservation checks concern individual positive account-days and incident files. Higher totals do not restore previous losses.
- Sensitivity checks mask variables in the already chosen algorithm with the same population. They do not estimate performance after retraining or a deployment where a missing sensor also removes rows. The separate [earlier](../../results/workday/later-allowance.json) and [transfer](../../results/workday/transfer-allowance.json) schedules use prior scores, a weekday comparison and saved slots. They were specified after inspecting the first evaluation. Neither diagnostic selects a new policy.

## Verification

The [quick check](../check_workday.py) validates the path, budgets, signs of net changes, totals and installed artifact without data or NumPy. In the full replay the fast reader builds 16 counts without accessing any answers. Only the grader reads the answer key. A second Python reader checks entire histories on accounts with a fixed two-digit suffix, separately from the compiled parser. Vector arithmetic is cross-checked against two scalar evaluators on sampled rows. The installed implementation rebuilds all 52 base inputs, all seven simple controls, the chosen trial's scores, and the exact ordered lists for every graded day. This checks two implementations in a shared project. It cannot establish independent third-party validation.

Use CPython 3.13, curl and a C++17 compiler on a little-endian Mac or Linux machine. Allow approximately 25 GiB of private scratch space for both releases. The two raw archives are 4.82 and 11.14 GB. The reader streams the larger uncompressed data directly from the archives without materializing member paths. No upstream project code is executed.

```sh
set -eu
umask 077
PYTHONPATH=src python3 benchmarks/external/check_workday.py
work="$(mktemp -d)"
python3.13 -m venv "$work/env"
py="$work/env/bin/python"
"$py" -m pip install --no-deps .
"$py" -m pip install --require-hashes --only-binary=:all: -r .github/workday-replay.txt
export PYTHONPATH=benchmarks/external
r=benchmarks/external/workday
"$py" "$r/selftest.py"
"$py" "$r/corpus.py" "$work" answers --fetch
for name in r4.2 r5.2; do
  "$py" -u "$r/corpus.py" "$work" "$name" --fetch
  "$py" -u "$r/crosscheck.py" "$work" "$name"
done
"$py" "$r/grade.py" "$work" development
"$py" "$r/study.py" "$work" --verify
for part in later transfer; do
  "$py" "$r/grade.py" "$work" "$part"
  "$py" "$r/audit.py" "$work" "$part" --verify
  "$py" "$r/allowance.py" "$work" "$part" --verify
  "$py" "$r/parity.py" "$work" "$part"
done
```

Remove the private workspace when finished. If you already have the archives, put them in `$work/source/` as `r4.2.tar.bz2`, `r5.2.tar.bz2` and `answers.tar.bz2`. The reader checks each archive against the size and SHA-256 pinned from the publisher. All exported findings are empirical results on these fixtures. No model is contacted when running the installed review command.
