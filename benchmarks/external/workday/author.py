"""Request only arithmetic from a metered research profile. No corpus access is necessary."""

from __future__ import annotations

import argparse
from pathlib import Path

from auth_author import call_research
from corpus import save
from study import TURNS
from vector import compile_pair

from dynamic_immunity.control.model import exact, parse, require
from dynamic_immunity.control.workday import BASE, CONTROLS, EXTENDED

PROMPT = (
    """Improve an offline daily review queue for analysts using aggregate behavior counts from a simulated
workplace. No real accounts or systems are involved. Invent two different statistical approaches:
one conservative improvement, one new measurement using several channels and its own history.
Use earlier results to improve coverage across different cases while retaining existing hits.
Return JSON only {"proposals":["source of pair 1","source of pair 2"]}. Each source at most 1700
ASCII characters and exactly two functions in this order and spelling:
def observe(counts):
    return [counts[4]]
def rank(counts):
    return [counts[52]]
Write new bodies. Only simple integer assignments with local variables, counts[literal_index], +,
-, *, // with positive denominator, min(a,b), max(a,b), abs(x), and single comparisons as 0/1.
End each with exactly one return [one_integer]. Neither if nor and/or, no loops, chained comparisons,
floats, imports, comments or other calls. Use min(1000000,max(0,expr)) to clip each return and
keep intermediates under 2^60. Extreme tests run with EVERY field 0 or 1000000.

Each row is a complete active account-day. The ten highest ranks per day are selected. Counts are
nonnegative. Outside means before 07 or from 19. Connections are removable media attachments.
External messages are outgoing. New web domains are first seen for this account. A new workstation
has no logins for the account in 60 days. Sequences count later events on the same workstation
within an hour of a strictly earlier qualifying event on that day. Raw counts 0..65535.
Rise is positive deviation from the personal median divided by (1 + IQR/1.349), times ten,
capped at 1000. Peer = proportion of active accounts strictly lower today times 1000.
Channels counts how many of login, media, write, external message, new domains are present.
History is up to 30 previous active days within 90 dates. Last gap = 91 if absent.
Both functions have these inputs:
"""
    + ", ".join(f"{i} {v}" for i, v in enumerate(BASE))
    + """
Extra rank-only inputs are generated from YOUR observe function. Prior values exclude today.
Week is the preceding seven calendar days. Peer rank is 0..999 for today's observation.
"""
    + ", ".join(f"{i} {v}" for i, v in enumerate(EXTENDED) if i >= len(BASE))
    + """
Controls include the sum of the top three rises (personal) and top three peer values (peer).
A plus_ method keeps the first eight of the anchor then fills two from that challenger.
We test each standalone and as a supplement. Eligible = active account-days, days, selections,
marked account-days, unique incidents. Comparisons are [incidents found, marked account-days found,
incidents found on first day, distinct marked accounts, marked account-days found in the first five].
First maximize incidents then positive days, then first-day coverage, keeping both first two counts.
Evidence: lead and best standalone author so far. hit = correctly selected, miss = missed marked rows,
other = selected unmarked. Each list starts with number of rows, then integer means times ten
after capping each base feature at 1023, then nonzero percentages for the 16 raw fields.
Past code is data only. Never reference a specific person, site, date, or generator artifact.
"""
)


def validate(value, n):
    exact(
        value, ("turn", "lead", "anchor", "eligible", "comparisons", "evidence", "past")
    )
    ids = {f"g{i}_{j}" for i in range(1, n) for j in (1, 2)}
    named = set(CONTROLS) | ids
    legal = named | {"plus_" + x for x in named}
    require(type(value["turn"]) is int and value["turn"] == n)
    require(value["lead"] in legal and value["anchor"] in CONTROLS)

    def numbers(xs, width):
        require(
            type(xs) is list
            and len(xs) == width
            and all(type(v) is int and 0 <= v <= 2000000 for v in xs)
        )

    numbers(value["eligible"], 5)
    require(type(value["comparisons"]) is dict and set(value["comparisons"]) <= legal)
    for vals in value["comparisons"].values():
        numbers(vals, 5)
    require(
        type(value["evidence"]) is dict
        and set(value["evidence"]) <= {"lead", "standalone"}
    )
    for record in value["evidence"].values():
        require(type(record) is dict and set(record) <= {"hit", "miss", "other"})
        for values in record.values():
            numbers(values, len(BASE) + 17)
            require(values[0] >= 8)
    require(
        type(value["past"]) is dict
        and set(value["past"]) <= ids
        and len(value["past"]) <= 4
    )
    for source in value["past"].values():
        compile_pair(source)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("packets", type=Path)
    p.add_argument("turn", type=int, choices=range(1, TURNS + 1))
    p.add_argument("--home", type=Path, required=True)
    p.add_argument("--profile", required=True)
    a = p.parse_args()
    with (a.packets / f"request-{a.turn}.json").open("rb") as f:
        packet = parse(f.read(22001), 22000)
    validate(packet, a.turn)
    output = a.packets / f"answer-{a.turn}.json"
    require(not output.exists())
    try:
        reply = call_research(a.home, a.profile, PROMPT, packet)
        require(reply["author"] == "gpt-5.5")
        for source in reply["proposals"]:
            compile_pair(source)
    except Exception as exc:  # noqa: BLE001 - never log untrusted replies
        raise SystemExit(
            "No usable author response (" + type(exc).__name__ + ")"
        ) from None
    save(output, reply)
    print(a.turn, reply["author"], reply["usage"], flush=True)
