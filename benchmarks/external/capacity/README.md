# Adaptive workload for access review

[한국어 결과](../../../docs/access-capacity.ko.md) · [Design before recalculating the schedules](PLAN.md) · [Shift measurements](results.json) · [Cross-source design](CONTEXT.md) · [Additional observations](context.json)

Use the same 58 days of [LANL data](https://csr.lanl.gov/data/cyber1/) and account orderings as the [earlier study](../AUTH.md). Credit Alexander D. Kent, [Comprehensive, Multi-Source Cyber-Security Events](https://doi.org/10.17021/1179829), 2015. We had already seen this corpus, including the concentration of marked shifts on day nine. These are exploratory measurements on previously inspected outcomes. There is no new independent site in this study.

### What a decision can see

Three consecutive completed eight-hour windows share 30 review slots. Allocate 5–20 to each, preserving the remaining minimum and maximum. The last window spends the remaining capacity when all queues are populated. No deferrals, rewrites or future arrivals. The first six windows have fixed quotas. Missing windows do not create extra slots. History is bounded to 21 previous windows. For the live CLI comparison a cold window has no selections until prior accounts exist, while the original benchmark includes a ten-place tie on the first window. The later twenty scored days have full capacity in either case.

Compute the current upper tail of the rarity ranking relative to its median and ninetieth percentile. Compare that distribution to the previous 21 windows, and separately to the same period on earlier days. The pressure method apportions the remaining budget proportionally to the number of accounts above the historical tenth-place level, assuming a demand of ten for each remaining window. A second comparison uses a fixed calendar chosen from all 136 feasible triples on the first ten days.

One additional metered Claude Opus 5.5 call proposed [two constrained quota programs](../../../src/dynamic_immunity/control/access_allocation.json). The input contains only feature definitions and the four existing development counts in [the prompt](propose.py). There is no raw evidence, credential or host access by these programs. The first uses historical deviation and breadth. The second smooths demand with volume and changes in relationships. This call was separate from the [six-generation verdict study](../FEEDBACK.md). All default access rankings remain unchanged.

### Findings

Choose among fixed, pressure and the two authored proposals on days 1–10. Keep the fixed calendar as a separate comparator. The [selected plan](dev-choice.json) found 21 of 72 marks in development against 19. All of its net gain came on one day. During days 11–30 it recovered 17 of 129 marked account-shifts, losing three and gaining none. No alternative passed the test for sustained improvement. Days 31–58 have no marks and are included for workload only.

| Thirty daily reviews | Rarity | Prior AI ranking | Rank fusion |
|---|---:|---:|---:|
| Ten per shift | 20 | 10 | 14 |
| Pressure | 20 | 13 | 20 |
| Authored 1, selected | 17 | 8 | 13 |
| Authored 2 | 21 | 11 | 15 |
| Calendar 5, 13, 12 | 21 | 11 | 19 |

The perfect-label upper bound at a fixed rarity order was only 30 hits. Even a perfect ranking could recover at most 89 with fixed quotas or 111 with flexible quotas. The fixed ten-per-shift benchmark has 600 slots. Unmatched tickets cannot be counted as false positives because the exercise markers are incomplete evidence.

A separate cross-source test counted the eight combinations of DNS queries for the destination, completed same-direction flows, and process events by the same account on the destination. We used the same eight-hour boundaries and scored against past frequencies only. The reader preserves exact equality of all nonmissing source aliases. An early attempt that required numeric suffixes rejected some valid endpoint aliases and stopped. The corrected merge was checked against the original account-window relationship counts and, for the opening eight hours, a second four-source reader. Co-occurrence does not establish that a specific query, process or flow is malicious. Adding all eight features reduced the fixed ranking to 18 hits and the selected allocation to 16.

### Reproduce

From the root of a clean checkout with CPython 3.13, curl, a C++17 compiler and zlib, use a private temporary directory with at least 15 GB free. Check LANL's terms first. The original inputs and all intermediate files are private. The optional [manual workflow](../../../.github/workflows/capacity-evidence.yml) uses the same steps. No model calls are needed for replay.

```sh
set -eu
umask 077
work=$(mktemp -d)
python3.13 -I -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -I -m pip install --no-deps .
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=benchmarks/external
study=benchmarks/external/capacity
"$py" "$study/download.py" "$work"
for phase in prepare dev audit; do
  "$py" benchmarks/external/auth_prepare.py "$work" "$phase"
done
"$py" "$study/shift_study.py" "$work" --verify
"$py" "$study/check_install.py" "$work"
"$py" "$study/context_study.py" "$work" --build
"$py" "$study/context_study.py" "$work" --verify
python3.13 -S "$study/independent.py" "$work" --joined
python3.13 -S "$study/verify_join.py" "$work"
```

Delete the temporary data after verification. The independent scorer recomputes scheduling and all 27 ordered list hashes from the prepared features, sharing the original input conversion. The operator check uses temporary HMAC aliases. No exercise marks are available to the scheduler. No part of this experiment authorizes a live action.
