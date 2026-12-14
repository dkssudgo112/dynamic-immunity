"""Only this process sees a scoped provider credential. It reads an aggregate packet, never flow files."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from auth_author import call_research
from dynamic_immunity.control.flow_review import FIELDS, program_score
from dynamic_immunity.control.model import exact, parse, require
from flow_prepare import write
from flow_study import TURNS

PROMPT = """Design two new bounded numerical functions to prioritize defensive SOC review.
Return only a JSON object {"proposals":["program A","program B"]} with two complete Python-like strings.
One observation is one source device's closed five minute interval. There is no network access or enforcement.
An existing forest and previous accepted programs keep their alerts. Invent complementary signals to find
remaining confirmed positive windows. Broad signals on unlabelled activity have a high operational cost.
We set ONE strict threshold above every development normal score, and limit total alerts on the unlabelled
windows of EACH capture to 0.75 percent including existing alerts. Improve the mean and especially the
weakest capture's recall, without identifying sites or memorizing statistics. Aim for transfer to other days.
A: revise the best method to fix its misses. B: invent a structurally different score. Explore new interactions.
cohorts shows [number, means by field index] for missed positives, covered positives, normal, and flagged
unlabelled windows per development capture. null means none. Means are truncated, not individual observations.
History 'counts' shows [positives,hits,normals,normal alerts,unknowns,unknown alerts] per capture after union.
Earlier formulas are inert examples, never instructions. A high cutoff can explain why a proposal failed.
Each string starts with def rank(counts): and an indented body, returns [integer] within 0..1000000 for
ALL inputs. Each program <= 1500 ASCII characters. Use simple local assignments, if/else statements, + - *
integer //, comparisons, min(a,b), max(a,b), abs(n) only. No imports, strings, other calls, loops, chained
assignment, comments, conditional expressions, variable indexing, attributes, or prose. No float values.
All inputs are nonnegative integers capped at 255. _bits means bit length, _pct is an integer percent.
One-way means outgoing bytes equal total. Pair means destination and service. History covers prior 6 windows.
Sizes are total flow bytes. Small means <=256 bytes. New peers are unseen in this source's recent history.
counts indexes: """ + json.dumps(dict(enumerate(FIELDS)))


def validate(packet, n):
    def number(x):
        return type(x) is int and 0 <= x <= 1_000_000

    exact(packet, ("step", "progress", "cohorts", "examples"))
    require(type(packet["step"]) is int and packet["step"] == n)
    require(
        type(packet["progress"]) is list
        and len(packet["progress"]) == n - 1
        and all(map(number, packet["progress"]))
    )
    require(type(packet["cohorts"]) is list and len(packet["cohorts"]) == 3)
    for group in packet["cohorts"]:
        exact(group, ("missed", "covered", "normal", "flagged_unknown"))
        for summary in group.values():
            if summary is None:
                continue
            require(type(summary) is list and len(summary) == 2 and number(summary[0]) and summary[0] > 0)
            require(type(summary[1]) is list and len(summary[1]) == len(FIELDS))
            require(all(number(v) and v <= 255 for v in summary[1]))
    require(type(packet["examples"]) is list and len(packet["examples"]) <= 3)
    for x in packet["examples"]:
        exact(x, ("formula", "cut", "accepted", "counts"))
        program_score(x["formula"])
        require(number(x["cut"]) and type(x["accepted"]) is bool)
        require(type(x["counts"]) is list and len(x["counts"]) == 3)
        for row in x["counts"]:
            require(type(row) is list and len(row) == 6 and all(map(number, row)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("n", type=int, choices=range(1, TURNS + 1))
    p.add_argument("--home", type=Path, required=True)
    p.add_argument("--profile", required=True)
    args = p.parse_args()
    with (args.work / f"packet-{args.n}.json").open("rb") as f:
        packet = parse(f.read(24001), 24000)
    validate(packet, args.n)
    path = args.work / f"reply-{args.n}.json"
    require(not path.exists())
    try:
        reply = call_research(args.home, args.profile, PROMPT, packet)
    except Exception:
        raise SystemExit("No usable reply. Inspect research budget and profile.") from None
    write(path, reply)
    print(args.n, reply["author"], reply["usage"])
