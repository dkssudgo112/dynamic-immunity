"""Offline web model evaluation. The controller authorizes model turns separately."""
from __future__ import annotations

import argparse
from collections import Counter, OrderedDict
import json
from pathlib import Path
import sqlite3

from dynamic_immunity import memory
from dynamic_immunity.immune import discovery, web_research as research
from dynamic_immunity.innate import web_profile as web
from web_cases import manifest


def connect(directory, site):
    db = sqlite3.connect((directory / (site + ".sqlite")).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        web.require(db.execute("SELECT site,version,baseline FROM manifest").fetchall() == [manifest(site)])
    except (ValueError, sqlite3.Error) as exc:
        db.close()
        raise ValueError("rebuild this cache for the current baseline") from exc
    return db


def fitted_rows(db):
    return [json.loads(row[0]) for row in db.execute("SELECT sample FROM cases WHERE phase='fit' ORDER BY rowid")]


def card(directory):
    development = {}
    for site in research.DEV:
        db = connect(directory, site)
        samples = fitted_rows(db)
        routes = Counter(x[0] for x in samples)
        counts = dict(db.execute("SELECT positive,count(*) FROM cases WHERE phase='dev' AND NOT blocked GROUP BY positive"))
        development[site] = {"trusted": len(samples), "calibration": db.execute(
            "SELECT count(*) FROM cases WHERE phase='cal'").fetchone()[0], "routes": len(routes),
            "stable": sum(x >= web.SUPPORT for x in routes.values()), "missed": counts[1], "clean": counts[0]}
        db.close()
    return {"version": research.VERSION, "baseline": discovery.baseline("web"), "development": development}

def evaluate(db, program, profile, phase, threshold=0):
    history = web.History(program.window)
    summary = Counter()
    seen = set()
    if phase == "test":
        seen.update(r[0] for r in db.execute("SELECT ref FROM cases WHERE phase!='test'"))
    cache = OrderedDict()
    rows = db.execute("SELECT tick,positive,blocked,sample,ref FROM cases WHERE phase=? ORDER BY tick,rowid", (phase,))
    peak = 0
    indicators = {key: [0, 0] for key in web.METRICS}
    for tick, positive, blocked, raw, ref in rows:
        if blocked:
            summary["blocked" if positive else "cost"] += 1
        summary["positive" if positive else "negative"] += 1
        if blocked and not (program.timed and tick):
            continue
        value = cache.get(raw)
        if not value:
            row = json.loads(raw)
            stats, shape = web.measure(program, profile, row)
            value = stats, shape, row[0]
            if len(cache) >= 8192:
                cache.popitem(last=False)
            cache[raw] = value
        stats, shape, route = value
        before = web.risk(program, stats) if not blocked else 0
        if tick and program.timed:
            stats = stats.copy()
            history.augment(stats, "stream", route, shape, tick)
            if blocked:
                continue
            current = web.risk(program, stats)
        else:
            current = before
        peak = max(peak, current)
        if phase == "cal":
            continue
        if phase == "dev":
            for key, number in stats.items():
                if number:
                    indicators[key][0 if positive else 1] += 1
        if current >= threshold:
            summary["gained" if positive else "new_cost"] += 1
            if ref not in seen:
                summary["distinct_gain" if positive else "distinct_cost"] += 1
                seen.add(ref)
        if before >= threshold:
            summary["untimed_gain" if positive else "untimed_cost"] += 1
        if positive:
            summary["peak"] = max(summary["peak"], current)
    if phase == "cal":
        return peak+1
    result = {k: summary[k] for k in ("positive", "negative", "blocked", "cost", "gained", "new_cost",
                                      "untimed_gain", "untimed_cost", "distinct_gain", "distinct_cost", "peak")}
    if phase == "dev":
        result["nonzero"] = indicators
    return dict(result, threshold=threshold)


def run(directory, site, spec, phase):
    program = web.Program(spec)
    db = connect(directory, site)
    try:
        profile = web.fit(program, fitted_rows(db))
        threshold = evaluate(db, program, profile, "cal")
        return evaluate(db, program, profile, phase, threshold)
    finally:
        db.close()


def replay(directory, record):
    """Recompute each development and independent comparison with the frozen programs."""
    data = record["data"]
    web.require(record["digest"] == memory.fingerprint(data) and record["id"] == memory.fingerprint(data["card"]))
    research.validate(data, record["phase"])
    web.require(record["phase"] in ("assessed", "inconclusive") and data["card"] == card(directory))
    count = 0
    for batch in data["rounds"]:
        for key, item in batch["drafts"].items():
            for site in research.DEV:
                web.require(run(directory, site, item["program"], "dev") == batch["scores"][key][site])
                count += 1
            if key in data["selected"]:
                for site in research.PANELS:
                    web.require(run(directory, site, item["program"], "test") == data["outcome"]["scores"][key][site])
                    count += 1
    return {"verified": record["digest"], "comparisons": count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--study", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--index", type=int)
    args = parser.parse_args()
    if args.replay:
        return replay(args.directory, json.loads(args.replay.read_bytes()))
    if not args.study:
        return card(args.directory)
    record = json.loads(args.study.read_bytes())
    data = record["data"]
    web.require(record["digest"] == memory.fingerprint(data) and record["id"] == memory.fingerprint(data["card"]))
    web.require(data["card"] == card(args.directory))
    if record["phase"] == "grading":
        drafts = data["rounds"][-1]["drafts"]
        sites = research.DEV
        phase = "dev"
    else:
        web.require(record["phase"] == "frozen")
        research.frozen(data)
        drafts = {k: v for batch in data["rounds"] for k, v in batch["drafts"].items() if k in data["selected"]}
        sites = research.PANELS
        phase = "test"
    pairs = [(k, site) for k in sorted(drafts) for site in sites]
    if args.index is not None:
        pairs = [pairs[args.index]]
    scores = {}
    for k, site in pairs:
        web.require(research.validate_proposal(drafts[k]) == k)
        scores.setdefault(k, {})[site] = run(args.directory, site, drafts[k]["program"], phase)
    return {"digest": record["digest"], "scores": scores}


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
