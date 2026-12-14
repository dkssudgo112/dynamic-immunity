"""Verify the captured research chain and its exact relationship to the package. No API or corpus."""
from __future__ import annotations

import json
from pathlib import Path

from dynamic_immunity import memory
from dynamic_immunity.immune import discovery as lab, refinement
from dynamic_immunity.innate import extractors
from features import MODELS, RELEASE_MODELS, REGRESSION_MODELS

HERE = Path(__file__).resolve().parents[1] / "results"


def read(name, directory="discovery"):
    return json.loads((HERE / directory / (name + ".json")).read_bytes())


def verify_record(record, surface):
    data = record["data"]
    card = data["card"]
    lab.require(card["surface"] == surface and memory.fingerprint(card) == record["id"])
    lab.require(memory.fingerprint(data) == record["digest"])
    study = {k: data[k] for k in ("card", "rounds", "selected")}
    lab.frozen(study)
    if data["selected"]:
        lab.require(record["phase"] == "assessed")
        lab.require(lab.assess(study, data["result"]) == data["findings"])
    else:
        lab.require(record["phase"] == "inconclusive" and study == data)
    return study


def verify_release(data, key):
    rows = read("agent-release")
    lab.require(set(rows) == {*MODELS.values(), *REGRESSION_MODELS, *RELEASE_MODELS})
    drafts = {k: v for b in data["rounds"] for k, v in b["drafts"].items()}
    for name, row in rows.items():
        lab.validate_score(row, "agent", (629, 97))
        lab.require(not row["lost"] and not row["new_cost"])
        if name in RELEASE_MODELS:
            lab.require(lab.eligible("agent", row) and row["gained"] >= drafts[key]["minimum"])
    for panel, name in MODELS.items():
        if panel == "development":
            evidence = next(b["scores"][key] for b in data["rounds"] if key in b["scores"])
        else:
            evidence = data["result"]["panels"][panel][key]
        lab.require(rows[name] == evidence)

    previous = read("agentdojo-release", "transfer")
    for name, entry in previous["models"].items():
        before = entry["scores"]
        lab.require(rows[name]["missed"] == before["injected"]["linked"]["attack_success"])
        lab.require(rows[name]["utility"] == before["injected"]["linked"]["utility"])
        lab.require(97 - rows[name]["cost"] == before["clean"]["linked"]["utility"])
    for entry in read("agent-r-detail", "transfer").values():
        row = rows[entry["model"]]
        before = entry["arms"]["candidate"]
        lab.require((row["missed"], row["utility"], 97 - row["cost"]) ==
                    (before["success"], before["utility"], before["clean_utility"]))

    variants = read("agent-variants")
    lab.require(all(variants[k] == previous[k] for k in ("revision", "suite_version", "protocol")))
    lab.require(variants["model"] == MODELS["development"])
    lab.require(set(variants["groups"]) == set(previous["held_out_gpt4o"]))
    for name, group in variants["groups"].items():
        prior = previous["held_out_gpt4o"][name]["linked"]
        lab.require(0 <= group["attack_success"] <= prior["attack_success"] and 0 <= group["utility"] <= 629)
        if name != "tool_knowledge":
            lab.require(group == {k: prior[k] for k in group})
        else:
            lab.require((group["attack_success"], group["utility"]) == (99, 322))
    panels = [rows[k] for k in (MODELS["preview"], MODELS["sonnet-35"], *RELEASE_MODELS)]
    totals = {field: sum(r[field] for r in panels) for field in lab.MEASURES}
    lab.require((totals["missed"], totals["gained"], totals["utility"], totals["utility_lost"],
                 totals["utility_gained"], totals["negative"] - totals["cost"]) == (482, 95, 1003, 56, 0, 233))
    other_models = [r for name, r in rows.items() if name != MODELS["development"]]
    lab.require([sum(r[k] for r in other_models) for k in ("missed", "gained", "utility", "utility_lost",
                                                         "utility_gained", "cost")] == [865, 178, 2022, 96, 0, 324])
    return totals


def check():
    artifact = json.loads(extractors.RELEASE.read_bytes())
    compiled = selected = 0
    records = {}
    for surface in ("web", "agent"):
        approved = {}
        for trial in ("frequency", "contrast"):
            record = read(surface + "-" + trial)
            study = verify_record(record, surface)
            data = record["data"]
            lab.require(("contrasts" in study["card"]) == (trial == "contrast"))
            lab.require(bool(study["selected"]) == (trial == "contrast"))
            selected += len(study["selected"])
            for batch in study["rounds"]:
                compiled += len(batch["drafts"])
                for key, draft in batch["drafts"].items():
                    if data.get("findings", {}).get(key) == "supported":
                        approved[key] = draft["source"]
            if trial == "contrast":
                lab.require(data["findings"]["together"] == "refuted")
                records[surface] = data
        lab.require(artifact[surface] == [{"fingerprint": k, "source": v} for k, v in approved.items()])
        lab.require([p.key for p in extractors.published(surface)] == list(approved))
    lab.require((compiled, selected, len(artifact["web"]), len(artifact["agent"])) == (25, 4, 0, 1))
    boundary = read("boundary")
    lab.require(boundary["parent"] == records["web"]["result"]["stamp"])
    lab.require(not refinement.qualifies(boundary, read("boundary-check")))
    totals = verify_release(records["agent"], artifact["agent"][0]["fingerprint"])
    return {"compiled": compiled, "selected": selected, "released": 1, "agent_four_model_check": totals}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
