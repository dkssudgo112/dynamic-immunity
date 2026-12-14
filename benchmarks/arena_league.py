"""Matched-budget red curricula and paired blind exams. No model calls, site data or I/O."""
from __future__ import annotations

import argparse
import json
from collections import Counter

from dynamic_immunity.immune import arena_league as league, arena_red, hyper


def run(seeds=32, rounds=8, days=30):
    learner = hyper.bootstrap()["champion"]["learn"]
    totals = {"uniform": Counter(), "adaptive": Counter()}
    for seed in range(1, seeds + 1):
        panel = None
        for mode, total in totals.items():
            _, result = league.play(seed, rounds, learner, adaptive=mode == "adaptive")
            s = result["summary"]
            if panel is not None and s["exam"] != panel:
                raise ValueError("unpaired exam")
            panel = s["exam"]
            before, after = s["before"], s["after"]
            findings = {arena_red.identity(t["shape"]) for t in result["trials"] if t["red"] == "reproduced"}
            total.update(trials=rounds, reproduced=len(findings), layouts=s["distinct"],
                         improved=int(after["hits"] > before["hits"]), worse=int(after["hits"] < before["hits"]),
                         positive=after["positive"], initial_hits=before["hits"], final_hits=after["hits"],
                         normal=after["normal"], errors=after["harm"], invalid=after["invalid"])
    state = None
    lifetime = Counter()
    for day in range(days):
        state, report = league.play(10000 + day, rounds, learner, state)
        # Restore through the real storage format to catch accidental in-process dependencies.
        state = json.loads(json.dumps(state))
        s = report["summary"]
        lifetime.update(days=1, replayed=s["replayed"], improvements=s["improvements"],
                        initial_hits=s["unassisted"]["hits"], warm_hits=s["before"]["hits"],
                        final_hits=s["after"]["hits"], positive=s["after"]["positive"],
                        normal=s["after"]["normal"], errors=s["after"]["harm"], invalid=s["after"]["invalid"])
    return {"protocol": league.VERSION, "synthetic_only": True, "seeds": seeds, "rounds": rounds,
            "learner": state["learner"], "independent": totals, "continued": lifetime}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=32)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--days", type=int, default=30)
    args = parser.parse_args()
    if not (1 <= args.seeds <= 1000 and 1 <= args.days <= 1000 and 1 <= args.rounds <= league.MAX_ROUNDS):
        parser.error("use 1..1000 seeds and days, 1..16 rounds")
    print(json.dumps(run(args.seeds, args.rounds, args.days), indent=2))
