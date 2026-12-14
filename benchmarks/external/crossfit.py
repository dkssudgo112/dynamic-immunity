"""Normal-only cross-fitting with an earlier frozen model. Do not tune on the test results."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dynamic_immunity.immune import web_research
from dynamic_immunity.innate import web_profile as web, web_transfer
from web_study import connect, evaluate

HERE = Path(__file__).resolve().parents[1] / "results/web-research"


def candidate():
    data = json.loads((HERE / "study.json").read_bytes())["data"]
    web_research.validate(data, "assessed")
    selected = [v["program"] for batch in data["rounds"] for k, v in batch["drafts"].items()
                if k in data["selected"] and not web.Program(v["program"]).timed]
    web.require(len(selected) == 1)
    return selected[0]


def replay(directory, site):
    program = web.Program(candidate())
    db = connect(directory, site)
    samples = [(ref, json.loads(row)) for ref, row in db.execute(
        "SELECT ref,sample FROM cases WHERE phase IN ('fit','cal') ORDER BY rowid")]
    profile, peaks = web_transfer.cross_fit(program, samples)
    result = {"peaks": peaks, "fit": len(samples)}
    for label, threshold in (("max", max(peaks)+1), ("margin", (5*max(peaks)+3)//4 + 1)):
        result[label] = evaluate(db, program, profile, "test", threshold)
    db.close()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("site", choices=web_research.PANELS)
    args = parser.parse_args()
    print(json.dumps(replay(args.directory, args.site), sort_keys=True, indent=2))
