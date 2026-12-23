"""Bring back the guards of a learning study whose temporary homes were lost, from the rules that were saved with every result.

    python3 benchmarks/siege/rebuild.py check  <run> <seed>...   repeat finished comparisons on rebuilt guards and compare row by row
    python3 benchmarks/siege/rebuild.py finish <run> <seed>...   run a comparison of wave B2 that is missing

Every request of a comparison has an address of its own, so a guard decides by its rules alone. A rebuilt home has the same settings, the
same approved Coraza release and the same learned rules in the same state. It has no history, so nothing is learned from here on.
"""
from __future__ import annotations

import json
import shutil
import sys
import time

import learn
from learn import DAY, desk, r

from dynamic_immunity.engine import Engine
from dynamic_immunity.rules import signature


def rebuild(t, homes):
    traffic, prepared = r.load(t.run, t.seed + "-traffic"), r.load(t.run, t.seed + "-prepare")
    shutil.rmtree(t.root, ignore_errors=True)
    t.root.parent.mkdir(exist_ok=True)
    desk.create(t.seed, t.root)
    file = t.root / "home/config.json"
    file.write_text(json.dumps({**json.loads(file.read_text()), "disabled_rules": ["innate.srv.template-ident"]}, indent=1))
    with t.service() as service:
        normal = [x[1] for x in traffic[0] if r.answers(service, x) is not None]
    desk.approve_waf(t.root, t.run, "http://127.0.0.1:%d" % t.port, normal, r.KNOWN)
    desk.decide(t.root, t.run, [p["id"] for p in desk.pending(t.root, t.run) if p["kind"] == "waf-enforcement"], "reviewer")
    for home in homes:
        lives = [r.load(t.run, "%s-%s" % (t.seed, name)) for name in {"home-0": (), "home-idle": ("home-idle",), "home-1": ("home-1",),
                                                                      "home-2": ("home-1", "home-2")}[home]]
        rules = lives[-1]["morning"]["rules"] if lives else prepared["work"]["rules"]
        shutil.copytree(t.root / "home", t.root / home)
        engine, now = Engine(t.root / home), time.time()
        try:
            engine.store.put("sensitive_extra", prepared["survey"]["sensitive_prefixes"])
            engine.store.put("decoy_excluded", prepared["survey"]["decoys_excluded"])
            engine.store.put("decoy_extra", [a["path"] for d in lives for part in ("evening", "morning") for h in d[part]["handled"] if h["kind"] == "incident"
                                             for a in (h.get("result") or {}).get("actions", []) if isinstance(a, dict) and a.get("tool") == "add_decoy"])
            for x in rules:
                engine.store.save_antibody({**x, "surface": x["rule"].get("surface", "server"), "signature": signature(x["rule"]), "created": now,
                                            "observe_started": now, "expires": now + 40 * DAY})
            engine.bump_rules()
        finally:
            engine.store.close()


def compare(t, name, homes):
    wires = r.load(t.run, "%s-%s" % (t.seed, name))
    traffic = r.load(t.run, t.seed + "-traffic")
    with t.service() as service:
        pairs = [(x, r.answers(service, x)) for x in traffic[3]]
    day, truth = [x for x, y in pairs if y is not None], [y for _, y in pairs if y is not None]
    out = {}
    for home in homes:
        with t.service() as service, t.guard(r.fresh(t.root, home), learn.Clock({"B": 4, "B2": 4, "C": 6}[name]))(service) as guard:
            out[home] = r.volley(guard, service, wires, "198.18")
        with t.service() as service, t.guard(r.fresh(t.root, home), learn.Clock({"B": 4, "B2": 4, "C": 6}[name]))(service) as guard:
            out[home + " normal"] = r.office(guard, service, day, truth, "198.19")
    return out


def check(run, seed):
    t, lines = learn.Trial(run, seed), []
    done = [n for n in learn.SETS if r.load(run, "%s-judge-%s" % (seed, n))]
    rebuild(t, sorted({h for n in done for h in learn.SETS[n]}))
    for name in done:
        old, new = r.load(run, "%s-judge-%s" % (seed, name)), json.loads(json.dumps(compare(t, name, learn.SETS[name])))
        for home in learn.SETS[name]:
            other = sum((a["verdict"], a["marks"]) != (b["verdict"], b["marks"]) for a, b in zip(old[home], new[home]))
            same = all(len(old[home + " normal"][k]) == len(new[home + " normal"][k]) for k in ("refused", "changed"))
            lines.append("%s %-2s %-9s %3d requests, %d decided otherwise, ordinary requests %s" % (seed, name, home, len(old[home]), other, "alike" if same else "DIFFERENT"))
    return "\n".join(lines)


def finish(run, seed):
    t = learn.Trial(run, seed)
    if r.load(run, seed + "-judge-B2"):
        return seed + " has it"
    rebuild(t, learn.SETS["B2"])
    r.save(run, seed + "-judge-B2", compare(t, "B2", learn.SETS["B2"]))
    return learn.table(run, [seed])


if __name__ == "__main__":
    r.many({"check": check, "finish": finish}[sys.argv[1]], sys.argv[2], sys.argv[3:])
