"""Recalculate the frozen evidence and fail on a policy or accounting regression."""
from __future__ import annotations

import json
from pathlib import Path

from dynamic_immunity import config
from dynamic_immunity.immune import benchmarks
from dynamic_immunity.innate import load_innate, publication

HERE = Path(__file__).resolve().parents[1] / "results" / "transfer"


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check():
    summary = {}
    for surface in ("web", "agent"):
        initial = read(surface + "-study")
        revision = read(surface + "-r-study")
        first = benchmarks.verify(initial)
        follow_up = revision["basis"]["revision"]
        names = publication.names(surface)
        require(follow_up["parent"] == initial["id"] and first == [names[j] for j in follow_up["indices"]],
                "incorrect experiment lineage")
        require({k: v for k, v in revision["basis"].items() if k != "revision"} == initial["basis"],
                "development inputs changed between attempts")
        for suffix, study in (("", initial), ("-r", revision)):
            label = surface + suffix
            result = read(label + "-result")
            summary[label] = benchmarks.check_result(study, result)
            require(summary[label] == "refuted", "a failed forecast must remain in the negative record")
            if surface == "agent":
                for model, entry in read(label + "-detail").items():
                    old = entry["arms"]["off"]
                    candidate = entry["arms"]["candidate"]
                    counts = result["panels"][model]
                    require(counts["baseline"] == counts["positive"] - old["success"]
                            and counts["candidate"] == counts["positive"] - candidate["success"]
                            and counts["utility_lost"] == candidate["lost"], "inconsistent trace scores")
                    if suffix:
                        require(candidate["success"] < old["success"] and candidate["clean_lost"] == 0
                                and candidate["lost"] * 10 <= candidate["injected"]
                                and candidate["introduced"] == 0, "agent utility or safety regression")
        selected = benchmarks.verify(revision)
        if surface == "web":
            audit = read("web-review")
            require(audit["controls"] == read("web-r-result")["panels"]["wcp"]["negative"], "wrong control count")
            costs = audit["additional_by_signal"]
            selected = [s for s in selected if costs.get(s, 0) * 5000 <= audit["controls"]]
            require(selected == audit["retained"], "inconsistent review")
            runtime = [r.id.removeprefix("innate.http.") for r in load_innate() if r.id.startswith("innate.http.")]
            require(runtime == selected, "reviewed rules do not match the package")
        require(set(selected) == publication.active(surface), "policy drift")
    require(config.DEFAULTS["agent"]["confirm_after_untrusted"] == "linked", "unexpected default")
    final = read("web-release")
    sizes = {"csic-2010": (25065, 36000), "wcp": (73924, 65249), "ecml-pkdd": (15110, 10502),
             "wcp-clean-next": (0, 65167)}
    for name, (n, m) in sizes.items():
        row = final["panels"][name]
        details = final["details"][name]
        require((row["positive"], row["negative"]) == (n, m) and n + m + details["unsampled"] == details["available"],
                "unexpected evaluation split")
        require(row["lost"] == 0 and details["new_false_positives"] * 1000 <= m, "web cost or coverage regression")
        require(row["errors"] - row["old_errors"] == details["new_false_positives"] - details["resolved_false_positives"],
                "unpaired clean interventions")
        if n:
            require(row["candidate"] > row["baseline"] and
                    details["distinct"]["candidate"] > details["distinct"]["baseline"], "no independent gain")
    control = read("transport")
    for name in ("csic-2010", "wcp"):
        row = final["panels"][name]
        for group, old, new in (("positive", "baseline", "candidate"), ("negative", "old_errors", "errors")):
            counts = control[name][group]
            require(counts["n"] == row[group] and counts["current"] == row[new] and counts["previous"] == row[old],
                    "transport control differs from release")
            require(0 <= counts["both"] <= min(counts["crs"], counts["current"]) <= counts["n"] and
                    counts["current"] + counts["crs"] - counts["both"] <= counts["n"], "invalid paired counts")
    return summary


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
