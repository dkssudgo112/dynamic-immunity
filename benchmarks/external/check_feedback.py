"""Offline integrity checks for review, feedback lag, false flags and the untouched profiles."""

from __future__ import annotations

from collections import Counter

from feedback_audit import metrics, track, winners
from feedback_author import validate
from feedback_data import CAP, ROOT, TASKS
from feedback_study import ROLES, ROUNDS, programs_in, request
from flow_independent import check, fingerprint, load

from dynamic_immunity.control.daily_review import study
from dynamic_immunity.control.review_cycle import CONTROLS, programs


def verify():
    state = load(ROOT / "trajectory.json")
    usage = load(ROOT / "usage.json")
    check(len(state["turns"]) == ROUNDS == usage["accepted"]["calls"])
    check(ROUNDS <= usage["calls"] <= 8)
    for k in ("input", "output", "calls", "estimated_calls"):
        check(sum(x[k] for x in usage["attempts"]) == usage[k])
        if k != "estimated_calls":
            check(sum(t["usage"][k] for t in state["turns"]) == usage["accepted"][k])
    codes = programs_in(state)
    for code in codes.values():
        programs(code)
    for n, turn in enumerate(state["turns"], 1):
        earlier = {
            **state,
            "turns": state["turns"][: n - 1],
            "leaders": {
                t: {r: state["leaders"][t][r][:n] for r in ROLES} for t in TASKS
            },
        }
        packet = request(earlier)
        validate(packet, n)
        check(turn["request"] == fingerprint(packet))
    for task in TASKS:
        raw = load(ROOT / (task + ".json"))
        traces = load(ROOT / (task + "-history.json"))
        extra = load(ROOT / "first-day.json")[task]
        check(not raw["deployment"] and raw["frozen"] == fingerprint(state))
        policies = raw["policies"]
        check(set(CONTROLS) <= policies.keys())
        check(len({r["total"]["review"]["reviews"] for r in policies.values()}) == 1)
        for name, record in policies.items():
            check(set(record["panels"]) == set("1234"))
            check(
                record["threshold"]
                == state["results"][task][name]["detection"]["threshold"]
            )
            totals = Counter()
            for k, row in record["panels"].items():
                x = row["review"]
                y = row["detect"]
                check(
                    sum(
                        x[s] for s in ("positive", "other", "unknown", "false_positive")
                    )
                    == x["reviews"]
                )
                check(
                    x["positive"]
                    <= x["representative_bound"]
                    <= x["capacity_bound"]
                    <= x["reviews"]
                    <= x["days"] * CAP[task]
                )
                check(y["tp"] + y["fn"] == x["positive_population"])
                check(
                    sum(y[m] for m in ("tp", "tn", "fp", "fn", "unknown"))
                    == x["groups"]
                    == raw["inputs"]["population"][k]
                )
                totals.update({m: y[m] for m in ("tp", "tn", "fp", "fn", "unknown")})
            check(metrics(totals) == record["total"]["detect"])
            for key, v in record["total"]["review"].items():
                if key != "breadth":
                    check(
                        v
                        == sum(row["review"][key] for row in record["panels"].values())
                    )
        for r in ROLES:
            proof = raw["comparisons"][r]
            baseline = winners(state, task, r)
            challenge = winners(state, task, r, True)
            required = track(
                r,
                baseline,
                challenge,
                policies,
                {k: {"total": v} for k, v in raw["lag_seven"].items()},
                proof["changes"],
            )
            check(all(v == proof[k] for k, v in required.items()))
            field = "tp" if r == "detect" else "positive"
            original = policies[baseline[0]]["total"][r][field]
            for tag, name in (
                ("changes", baseline[-1]),
                ("challenger_change", challenge[-1]),
            ):
                change = proof[tag]
                check(original == change["kept"] + change["lost"])
                check(
                    policies[name]["total"][r][field] == change["kept"] + change["gain"]
                )
                check(
                    change["paired"]["clusters"] > 0
                    and change["paired"]["low_ppm"] <= change["paired"]["high_ppm"]
                )
        det = raw["comparisons"]["detect"]
        for kind, name in (
            ("control", det["leaders"][0]),
            ("authored", det["authored"][-1]),
        ):
            p, _ = study(task + "-" + kind)
            ref = policies[name]
            check(
                p
                == {
                    "name": name,
                    "source": codes.get(name),
                    "budget": CAP[task],
                    "threshold": ref["threshold"],
                }
            )
            tally = Counter()
            for bin_counts in traces[name].values():
                tally.update(bin_counts)
            check(metrics(tally) == ref["total"]["detect"])
        for lag, v in extra.items():
            old, new, diff = (v["total"][h] for h in ("old", "new", "changes"))
            n = det["leaders"][0]
            prev = policies[n]["total"] if lag == "2" else raw["lag_seven"][n]
            check({**old, "unknown": diff["unknown"]} == prev["detect"])
            check(
                new["tp"] - old["tp"] == diff["positive_gained"] - diff["positive_lost"]
            )
            check(
                new["fp"] - old["fp"]
                == diff["negative_added"] - diff["negative_removed"]
            )
        print(
            task,
            "review and detection checks",
            *[raw["comparisons"][r]["passed"] for r in ROLES],
        )


if __name__ == "__main__":
    verify()
