"""Offline accounting checks. Only a full raw-data replay can establish ranking parity."""

from __future__ import annotations

from pathlib import Path

from dynamic_immunity.control import flow_review as review
from dynamic_immunity.control.model import require
from flow_followup import gates
from flow_independent import arithmetic
from flow_prepare import ROOT, DEV, TEST, digest
from flow_study import ANCHOR_BP, CAL, TOTAL_BP, TURNS, chosen, load, utility


def check_row(row, inputs):
    require(len(bytes.fromhex(row["decisions"])) == 32)
    for k in (
        "marked",
        "normal",
        "unknown",
        "tp",
        "fp",
        "actors",
        "actors_found",
        "gained",
        "lost",
        "new_normal",
        "reviewed",
        "unconfirmed",
    ):
        require(type(row[k]) is int and row[k] >= 0)
    require(row["tp"] <= row["marked"] and row["fp"] <= row["normal"] and row["unconfirmed"] <= row["unknown"])
    require(row["actors_found"] <= min(row["actors"], row["tp"]))
    require(row["reviewed"] == row["tp"] + row["fp"] + row["unconfirmed"])
    require(row["marked"] == inputs["windows"].get("1", 0) and row["normal"] == inputs["windows"].get("2", 0))
    require(row["unknown"] == inputs["windows"].get("0", 0) + inputs["windows"].get("3", 0))


def check():
    s = load(ROOT / "frozen.json")
    a = load(ROOT / "audit.json")
    counts = load(ROOT / "usage.json")
    post = load(ROOT / "followup.json")
    forest = load(ROOT / "trees.json")
    require(a["frozen"] == digest(s) and s["forest"] == digest(forest) and post["audit"] == digest(a))
    require(set(s["inputs"]) == set(map(str, DEV)) and set(a["inputs"]) == set(map(str, TEST)))
    require(set(map(int, forest["training"])) == set(DEV) - set(CAL))
    require(all(s["inputs"][k]["sha256"] == v for k, v in forest["training"].items()))
    require(TURNS == len(s["turns"]) == len(a["generations"]))
    require(sum(r["calls"] for r in counts["usage"]) == counts["calls"] <= 8)
    for k in ("input", "output", "calls"):
        require(sum(r["usage"][k] for r in s["turns"]) == sum(v[k] for v in counts["usage"] if v["state"] == "ok"))
    for data, indices in ((s, CAL), (a, TEST)):
        for name, control in data["controls"].items():
            require(control["cut"] == s["controls"][name]["cut"])
            require(set(control["stats"]) == set(map(str, indices)))
            for i, row in control["stats"].items():
                check_row(row, data["inputs"][i])
                if data is s:
                    cap = ANCHOR_BP if name == "anchor" else TOTAL_BP
                    require(row["fp"] == 0 and row["unconfirmed"] * 10000 <= cap * row["unknown"])
    prior = a["controls"]["anchor"]["stats"]
    current = s["controls"]["anchor"]["stats"]
    parent = "anchor"
    for n, (turn, advanced) in enumerate(zip(s["turns"], a["generations"], strict=True), 1):
        require(n == turn["generation"] and turn["parent"] == parent and 1 <= len(turn["trials"]) <= 2)
        winner = None
        score = utility(current)
        for row in turn["trials"]:
            if "code" not in row:
                require(len(bytes.fromhex(row["rejected"])) == 32)
                continue
            method = review.program_score(row["code"])
            other = arithmetic(row["code"])
            for v in (0, 1, 100, 255):
                x = (v,) * len(review.FIELDS)
                require(method(x) == other(x))
            require(utility(row["stats"]) == row["utility"] and row["stats"].keys() == current.keys())
            for i, m in row["stats"].items():
                check_row(m, s["inputs"][i])
                require(m["fp"] == 0 and m["lost"] == 0 and m["tp"] >= current[i]["tp"])
                require(m["unconfirmed"] * 10000 <= TOTAL_BP * m["unknown"])
            if row["utility"] > score:
                score = row["utility"]
                winner = row
        require(
            turn["utility"] == score
            and turn["accepted"] == advanced["accepted"] == (winner["id"] if winner else None)
        )
        if winner:
            parent, current = winner["id"], winner["stats"]
        else:
            require(advanced["stats"] == prior)
        require(advanced["stats"].keys() == prior.keys())
        for i, m in advanced["stats"].items():
            check_row(m, a["inputs"][i])
            require(m["lost"] == 0 and m["tp"] >= prior[i]["tp"] and m["fp"] >= prior[i]["fp"])
            require(m["tp"] == m["gained"] + a["controls"]["anchor"]["stats"][i]["tp"])
        prior = advanced["stats"]
    profile = load(Path(review.__file__).with_name("flow_trial.json"))
    require(profile["trees"] == forest["trees"] and profile["fields"] == s["features"] == list(review.FIELDS))
    require(all(profile[name] == s["controls"][name]["cut"] for name in ("anchor", "relaxed", "volume")))
    require(profile["extras"] == [{k: p[k] for k in ("code", "cut")} for p in chosen(s)])
    review.study()
    require(post["post_hoc"] and post["assessment"] == gates(post, a))
    require(set(post["arms"]) == set(review.ARMS))
    for name, rows in post["arms"].items():
        require(rows.keys() == prior.keys())
        for i, row in rows.items():
            check_row(row, a["inputs"][i])
            require(row["marked_at_open"] <= row["cards"] <= row["reviewed"])
            require(len(row["delay_windows"]) == row["actors_found"])
            if name != "combined":
                original = prior[i] if name == "candidate" else a["controls"][name]["stats"][i]
                require(all(row[k] == v for k, v in original.items()))
            else:
                for k in ("tp", "fp", "reviewed", "unconfirmed", "actors_found"):
                    one, two = prior[i][k], a["controls"]["volume"]["stats"][i][k]
                    require(max(one, two) <= row[k] <= one + two)
    print("Network comparison and installed study checked", post["assessment"]["tp_by_generation"])


if __name__ == "__main__":
    check()
