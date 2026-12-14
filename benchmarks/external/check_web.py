"""Verify all web research decisions and the contents of the shipped opt-in templates offline."""
from __future__ import annotations

import json
from pathlib import Path

from dynamic_immunity import memory
from dynamic_immunity.immune import web_install as site, web_research as lab
from dynamic_immunity.innate import web_profile as web
from web_motifs import freeze, supported
from web_release import derive

HERE = Path(__file__).resolve().parents[1] / "results/web-research"


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def check():
    record = read("study")
    data = record["data"]
    web.require(memory.fingerprint(data) == record["digest"])
    web.require(memory.fingerprint(data["card"]) == record["id"] and record["phase"] == "assessed")
    lab.validate(data, "assessed")
    snap = {k: data[k] for k in ("card", "rounds", "selected")}
    programs = {key: item["program"] for b in data["rounds"] for key, item in b["drafts"].items()}
    web.require(len(programs) == 6 and len(data["selected"]) == 2)
    templates = site.templates()
    context = templates["context"]["origin"]
    web.require(context in data["selected"] and web.Program(programs[context]).timed)
    web.require(templates["context"]["program"] == programs[context])
    web.require(data["findings"][context] == {k: "supported" if k == "ecml" else "refuted" for k in lab.PANELS})
    timed = data["outcome"]["scores"][context]["sr-bh"]
    web.require((timed["gained"], timed["new_cost"], timed["untimed_gain"]) == (310, 190, 0))
    induction = read("induction")
    web.require(freeze(snap, induction["comparison"]) == induction)
    web.require(all(x["controls"] == 339153 for x in induction["comparison"].values()))
    recipe = derive(data, induction)
    web.require(recipe == templates["patterns"] and len(recipe["fragments"]) == 20)
    web.Motifs(recipe["program"], recipe["fragments"])
    first, location = read("held-out"), read("location")
    web.require(set(first) == set(location) == set(lab.PANELS))
    for name, results in first.items():
        reference = data["outcome"]["scores"][context][name]
        stats = results["patterns"]
        web.require(all(stats[k] == reference[k] for k in ("positive", "negative", "blocked", "cost")))
        web.require(supported(stats) == (name != "sr-bh"))
        web.require(location[name]["new_cost"] == 0)
        web.require(location[name]["gained"] == (0 if name == "sr-bh" else stats["gained"]))
        web.require(bool(results["contract"]) == (name == "csic") == bool(results["schemas"]))
    web.require((first["sr-bh"]["patterns"]["gained"], first["sr-bh"]["patterns"]["new_cost"]) == (147, 321))
    web.require([location[k]["gained"] for k in lab.PANELS] == [270, 28, 6873, 0])
    web.require(first["csic"]["schemas"] == 36 and first["csic"]["contract"]["gained"] == 11512)
    fresh = read("fresh")
    web.require((fresh["negative"], fresh["cost"], fresh["new_cost"]) == (520362, 2666, 0))
    web.require(read("novelty") == {"rows": fresh["negative"], "new_request_triples": 376434})
    crs = read("crs")
    web.require((crs["positive"], crs["negative"], crs["gained"], crs["new_cost"]) == (4029, 1031, 13, 7))
    deployments = read("site")
    for kind in ("patterns", "contract", "context"):
        trial = deployments[kind]
        evidence = trial["evidence"]
        web.require((evidence["clean"], evidence["positive"], evidence["conflicting"]) == (36000, 25065, 10))
        web.require(site.eligible(evidence) == trial["eligible"] == (kind != "context"))
        if kind == "context":
            academic = data["outcome"]["scores"][context]["csic"]
            web.require(evidence["additional_clean"] == academic["new_cost"] == 4)
            web.require(evidence["additional"] == academic["gained"] and "restart" not in trial)
        else:
            result = first["csic"][kind]
            web.require(trial["withdrawn"] and trial["restart"] == {"prior": result["blocked"],
                        "additional": result["gained"], "total_clean_hits": 0})
            web.require(evidence["additional"] == result["gained"])
    return {"models": len(programs), "value_fragments": len(recipe["fragments"]),
            "fresh_controls": fresh["negative"], "automatic_activation": False}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
