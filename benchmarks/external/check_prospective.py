"""Cheap consistency and interpreter checks in CI. The full audit requires pinned source data."""
from __future__ import annotations

from dynamic_immunity.immune import web_install
from dynamic_immunity.innate import web_profile as web
from host_replay import score_fingerprint
from prospective import PARENTS, alerts, candidate, digest, eligible, identity, load, require, winner
from prospective_audit import lineage
from prospective_author import validate_packet
from prospective_groups import request

DIRECTORY = PARENTS / "prospective"


def counts(row):
    return sum(row[k] for k in ("tp", "fp", "tn", "fn"))


def paired(before, after):
    require(all(type(n) is int and n >= 0 for n in after.values()))
    require(before["tp"] + after["gained"] - after["lost"] == after["tp"])
    require(before["fp"] + after["new_false"] - after["restored"] == after["fp"])
    for keys in (("tp", "fn"), ("fp", "tn")):
        require(sum(before[k] for k in keys) == sum(after[k] for k in keys))


def check_parity(state, audit, proof):
    require(proof["study"] == digest(state) and proof["audit"] == digest(audit))
    require(proof["models"].keys() == {t["name"] for t in eligible(state)})
    expected = 0
    for trial in eligible(state):
        key = trial["name"]
        model = proof["models"][key]
        require(model["numpy"]["utility"] == trial["utility"])
        for stage, metrics in (("cal", trial["calibration"]), ("dev", trial["dev"]["all"])):
            expected += counts(metrics)
            drift = model[stage + "_drift"]
            require(0 <= drift["count"] <= counts(metrics) and 0 <= drift["max"] <= 10000)
            require(bool(drift["max"]) == bool(drift["count"]) ==
                    (model["numpy"][stage] != model["native"][stage]))
        for name, panel in audit["panels"].items():
            require((key in panel["scores"]) == (name in model))
            if name in model:
                expected += panel["alerts"]
                require(model["numpy"] == model["native"] and len(bytes.fromhex(model[name])) == 32)
    require(proof["scores"] == expected)
    # Swapping two scores can leave all aggregate decisions unchanged.
    require(score_fingerprint([(1,), (2,)], 3) != score_fingerprint([(2,), (1,)], 3))
    require(score_fingerprint([(1,), (2,)], 3) != score_fingerprint([(1,), (2,)], 2))


def check():
    corpus = {p.stem: load(p) for p in DIRECTORY.glob("*.json")}
    check_parity(corpus["guide-frozen"], corpus["guide-audit"], corpus["guide-parity"])
    proof = {}
    for task in ("web", "guide"):
        state, result = (corpus[task + "-" + key] for key in ("frozen", "audit"))
        names = lineage(state)
        require(result["frozen"] == digest(state))
        for record in state["rounds"]:
            proof[task, record["generation"]] = record["request"], record["author"]
        for trial in eligible(state):
            if task == "guide":
                require(trial["utility"] == round(alerts.rank(trial["dev"]), 8))
            else:
                scores = trial["dev"].values()
                benefit = sum(v["extra"]/max(1, v["positive"]) for v in scores)/len(scores)
                require(trial["utility"] == round(benefit - sum(v["harm"] for v in scores), 8))
        for panel in result["panels"].values():
            require(names == panel["selected_by_generation"])
            if task == "guide":
                base = panel["scores"][names[0]]["metrics"]["all"]
                for report in panel["scores"].values():
                    require(counts(report["direct"]) == panel["alerts"])
                    require(report["protected"]["lost"] == 0)
                    for k in ("direct", "protected"):
                        paired(base, report[k])
                    for key in ("tp","fp","tn","fn"):
                        require(report["direct"][key] == report["metrics"]["all"][key])
                        require(report["direct"][key] == sum(v[key] for v in report["daily"].values()))
            else:
                for report in panel["scores"].values():
                    require(counts(report["all"]) == panel["cases"])
                    require(counts(report["new_unique"]) == panel["new_unique"])
                    paired(panel["base"], report["all"])
    groups = corpus["groups-frozen"]
    require(groups["base"] == digest(corpus["guide-frozen"]))
    prefix = dict(groups, rounds=[])
    selections = [winner(prefix)["name"]]
    for record in groups["rounds"]:
        packet = request(prefix)
        validate_packet(packet, "guide")
        require(digest(packet) == record["request"] and record["parent"] == winner(prefix)["signature"])
        proof["groups", record["generation"]] = record["request"], record["author"]
        prefix["rounds"].append(record)
        require(winner(prefix)["signature"] == record["selected"])
        selections.append(winner(prefix)["name"])
    for trial in eligible(groups):
        require(identity("guide", trial["code"]) == trial["signature"])
        ranks = trial["slices"]
        require(trial["utility"] == round((min(ranks)+sum(ranks)/len(ranks))/2, 8))
    reserve = corpus["groups-audit"]
    require(reserve["lineage"] == selections and reserve["frozen"] == digest(groups))
    for row in reserve["scores"].values():
        paired(reserve["scores"]["original_previous"]["metrics"]["all"], row["direct"])
    local = corpus["local-audit"]
    require(local["study"] == digest(corpus["guide-frozen"]))
    for row in local["scores"].values():
        for field in ("paired", "conservative"):
            paired(row["prior"]["all"], row[field])
            require(counts(row[field]) == local["alerts"])
    usage = corpus["usage"]
    require(len(proof) == len(usage["completed"]) == 10)
    require(usage["gateway_calls"] == len(proof) + sum(r["calls"] for r in usage["incomplete"]))
    for row in usage["completed"]:
        require(proof.pop((row["track"], row["round"])) == (row["packet"], row["author"]))
    frozen = corpus["web-frozen"]
    require(digest(frozen) == web_install.GUARDED["study"])
    require(winner(frozen)["code"] == candidate()["score"][:-1] + ", " + web_install.GUARDED["extension"] + ")")
    web.Program(dict(candidate(), score=web_install.GUARDED["extension"]))
    checks = corpus["web-guarded"]
    standalone = corpus["web-extension"]
    require(standalone["control"] == digest(checks) and standalone["exploratory"])
    require(standalone["sites"].keys() == checks["sites"].keys())
    require(set(standalone["installation"]) == {"csic", "ecml", "sr-bh"})
    for name, site in checks["sites"].items():
        arm = site["guarded"]
        require(list(map(web_install.guarded_cut, arm["peaks"])) == arm["cuts"])
        single = standalone["sites"][name]
        require(single["peaks"] == arm["peaks"][1] and single["cut"] == arm["cuts"][1])
        require(single["metrics"]["threshold"] == single["cut"])
        for k in ("positive", "negative", "blocked", "cost"):
            require(single["metrics"][k] == arm["metrics"][k] == site["previous"]["metrics"][k])
        for k in ("gained", "new_cost"):
            a, b = single["metrics"][k], site["previous"]["metrics"][k]
            require(max(a, b) <= arm["metrics"][k] <= a+b)
        if name in standalone["installation"]:
            check = standalone["installation"][name]
            trial, excluded = check["trial"], check["excluded"]
            evidence = trial["evidence"]
            require(trial["eligible"] and trial["withdrawn"] and web_install.eligible(evidence))
            require(evidence["clean"] + evidence["positive"] + excluded["test"] + excluded.get("outside_sample", 0)
                    == arm["metrics"]["positive"] + arm["metrics"]["negative"])
            require(trial["restart"]["additional"] == evidence["additional"])
            require(trial["restart"]["total_clean_hits"] == evidence["prior_clean"])
        if name in checks["installation"]:
            receipt = checks["installation"][name]["trial"]
            require(receipt["eligible"] and receipt["withdrawn"] and not receipt["evidence"]["additional_clean"])
            require(receipt["restart"]["additional"] == arm["metrics"]["gained"])
    require(corpus["extra-controls"]["normal"] == 520362)


if __name__ == "__main__":
    check()
    print("Study lineage, program parsing and recorded outcome arithmetic checked. No corpus replay.")
