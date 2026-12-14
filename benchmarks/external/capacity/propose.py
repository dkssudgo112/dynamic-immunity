"""Optional single, metered research request. No event rows, labels by account or secrets in the prompt."""

from __future__ import annotations

import argparse
from pathlib import Path

from auth_author import call_research
from flow_independent import arithmetic, check
from flow_prepare import digest, write

from dynamic_immunity.control.access_allocation import FEATURES, policy

BRIEF = {
    "development_days": 10,
    "marked_account_shifts": 72,
    "peak_day_marked": 55,
    "fixed_recovered": 19,
    "fixed_quota": 10,
    "daily_budget": 30,
    "minimum": 5,
    "maximum": 20,
}
PROMPT = """Design two original causal daily resource allocation algorithms for DEFENSIVE analyst staffing.
Keep the order of an already-ranked, pseudonymized queue. Use only the supplied aggregate counts.
Return only JSON {"proposals":["program A","program B"]}. Each string is under 1500 ASCII
characters and begins with exactly this signature, replacing the body with your logic:
def rank(counts):
    return [10]
Only simple variable assignments, integer literals, arithmetic + - * //, comparisons and if/else
statements, min(a,b),max(a,b),abs(a), literal counts[i]. No imports, loops, chained comparisons,
comments, tuples, powers, floats, inline if expressions, strings or reassignment of counts.
Always return a list with ONE integer 5..20. Inputs 0..1000000. Guard all denominators even for
all-zero and all-million test cases. Do not write more than 1500 characters per proposal.

A day has three consecutive 8-hour shifts. Decide how many top-ranked accounts to review in the
current shift at its close. The daily total is fixed to 30, always at least 5 per shift and at most
20. The harness keeps the later minimum, clips requests to feasibility and fills any remainder at
day end. Unexamined cases expire at each shift. No future or adjudicated data at runtime. First six
shifts are fixed. Seek greater coverage when rare activity concentrates but guard against wasting
attention on commonplace activity. Compare each shift to the prior 21 shifts, including same-period
history. Avoid constants specific to a particular site or seed. No calendar/identifier input.
The candidate list is ranked descending by an existing histogram rarity score. A tail value at
rank j is 1000*(score[j]-median)/(90th percentile - median) clipped to 0..1000000. 'above'
features count up to 200 accounts strictly exceeding the historical median tail at the indicated
rank. The same-period median uses only the corresponding position in prior days. current_top20
features count how many of the 20 highest ranking accounts have the given property. previous_quota
is the actual most recent prior allocation. Current remaining_daily_slots includes this shift.
The simple comparator spends the current remaining slots proportionally to above_past_tail10
versus an expectation of 10 per later shift. Consider different evidence and robust shrinkage.
Do not request raw inputs. Return two distinctly reasoned staffing rules in code only.
Inputs: """ + ", ".join(f"{i} {key}" for i, key in enumerate(FEATURES))

if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("home", type=Path)
    cli.add_argument("profile")
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    check(not args.output.exists())
    try:
        answer = call_research(args.home, args.profile, PROMPT, BRIEF)
        check(answer["request"] == digest(BRIEF))
        for code in answer["proposals"]:
            policy(code)
            arithmetic(code)
    except Exception as exc:  # noqa: BLE001 - provider responses are not logs
        raise SystemExit("No valid proposals: " + type(exc).__name__) from None
    write(args.output, answer)
    print(answer["author"], answer["usage"], len(answer["proposals"]))
