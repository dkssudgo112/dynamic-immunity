"""Offline publication checks, including the retraining worker and a 120-day account simulation."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from dynamic_immunity import memory
from dynamic_immunity.immune import web_install, web_research
from dynamic_immunity.innate import web_transfer
from dynamic_immunity.innate.web_profile import require
from crossfit import candidate

BASE = Path(__file__).resolve().parents[1]
HERE = BASE / "results/adaptation"
sys.path.insert(0, str(BASE))
from web_adaptation import run  # noqa: E402


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def check():
    model = json.loads(web_install.ADAPTIVE.read_bytes())
    require(model["origin"] == web_research.identifier(candidate()) and candidate() == model["cross_fit"])
    require(model["version"] == web_transfer.VERSION)
    web_transfer.validate(model["patterns"])
    fitting = read("fitting")
    require(memory.fingerprint(model["patterns"]) == fitting["source"]["digest"])
    require(len(model["patterns"]) == fitting["source"]["size"] == 305)
    require(fitting["source"]["controls"] == 267865 and fitting["history"]["controls"] == 83815)
    reports = read("transfer")
    normal = read("normal")
    require(set(normal) == set(web_research.PANELS))
    require(set(reports) == {"paired", "single", "separate"})
    for variant, records in reports.items():
        require(set(records) == {"wcp", "ecml", "sr-bh"})
        for site, record in records.items():
            scores, models = record["scores"], record["models"]
            require(set(scores) == set(models) == {"wcp":{"cold"}, "ecml":{"cold", "calibrated"},
                                                    "sr-bh":{"cold", "calibrated", "history"}}[site])
            for arm, row in scores.items():
                if arm != "calibrated":
                    info = fitting[("history" if arm == "history" else "source") +
                                   ("2" if variant == "separate" else "")]
                    require(models[arm] == {"digest":info["digest"], "count":info["size"]})
                require((row["positive"], row["negative"]) == web_research.PANELS_SIZE[site])
                require(0 <= row["novel_gain"] <= row["gain"] <= row["positive"]-row["blocked"])
                require(0 <= row["novel_extra"] <= row["extra"] <= row["negative"]-row["cost"])
                require(all(row[k] == normal[site]["max"][k] for k in ("positive", "negative", "blocked", "cost")))
                if variant == "paired":
                    first = reports["single"][site]
                    require(models == first["models"])
                    require(all(row[k] <= first["scores"][arm][k] for k in ("gain", "extra")))
    for name, baseline in normal.items():
        peaks = baseline["peaks"]
        require(len(peaks) == 4 and baseline["max"]["threshold"] == max(peaks)+1)
        require(baseline["margin"]["threshold"] == (5*max(peaks)+3)//4+1)
        for key in ("max", "margin"):
            row = baseline[key]
            require((row["positive"], row["negative"]) == web_research.PANELS_SIZE[name])
            require(row["gained"] == row["untimed_gain"] and row["new_cost"] == row["untimed_cost"])
    ecml = normal["ecml"]["max"]
    require((ecml["gained"], ecml["new_cost"]) == (3315, 1))
    local = read("site")
    evidence = local["profile"]["evidence"]
    require(evidence["positive"] + local["excluded_non_origin_form"]["test"] == ecml["positive"])
    require(web_install.eligible(evidence) and local["profile"]["withdrawn"])
    require(local["profile"]["restart_gain"] == reports["paired"]["ecml"]["scores"]["calibrated"]["gain"] == 167)
    historical = reports["paired"]["sr-bh"]["scores"]["history"]
    require((historical["gain"], historical["extra"]) == (7505, 29))
    for key, variant in (("forward", "paired"), ("forward2", "separate")):
        later = read(key)
        holdout = reports[variant]["sr-bh"]["scores"]["history"]
        require(later["pilot_rows"] + sum(later["later_original"][k] for k in ("positive", "negative"))
                == holdout["positive"] + holdout["negative"])
        require(all(later["later_recalibrated"][k] <= later["later_original"][k] <= holdout[k]
                    for k in ("gain", "extra")))
    require(read("fresh") == {"single":59, "paired":8, "additional":8, "negative":520362})
    sim = run()
    require(sim == read("behavior"))
    flow = sim["workflow"]
    require(flow["before"] == flow["after_rejection"] == flow["during_review"] == flow["rolled_back"] ==
            [False, True, True])
    require(flow["approved"] == flow["restarted"] == [False, False, True])
    require(flow["automatic_review"] == "review" and flow["restored"] == 1200 and not flow["lost_prior_detections"])
    require(sim["account_history"]["retained_days"] == 90 and sim["account_history"]["after_review"] == 0)
    return {"verified": True, "days": sim["account_history"]["days"], "accounts": sim["account_history"]["users"]}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
