"""Where the gain of the learning study comes from: rules written before the attack, or rules written from it.

    python3 benchmarks/siege/split_learn.py [benchmarks/results/siege/learning.json]

This was added after the results were known. It is not one of the registered criteria. Every published attack is judged again with a chosen
part of the published rules. The guards differ in nothing else, so an attack gets through if it had an effect behind the guard that was not
attacked, whose rules only observe, and none of the chosen rules stops it. No service runs and nothing is sent.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import warnings
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import world as w

from dynamic_immunity import config
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.rules import signature

warnings.simplefilter("ignore", FutureWarning)      # a set in a model's expression that later Python versions may read differently
DATA = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else HERE.parent / "results/siege/learning.json").read_text(encoding="utf-8"))
SPLIT = {
    "no learned rule (not attacked)": ("home-idle", lambda rule: False),
    "all written before the attack": ("home-idle", lambda rule: True),
    "all that block after the attack": ("home-1", lambda rule: rule["state"] == "active"),
    "of these, written before it": ("home-1", lambda rule: rule["state"] == "active" and rule["origin"] == "survey"),
    "of these, written from it": ("home-1", lambda rule: rule["state"] == "active" and rule["origin"] != "survey"),
}


def refused(rules, wires):
    """Which requests a new guard with these rules refuses, each from an address of its own."""
    with tempfile.TemporaryDirectory() as tmp:
        home, now = Path(tmp) / "home", time.time()
        config.init_home(home, {"mode": "enforce", "outbox": {"channels": {}}, "disabled_rules": ["innate.srv.template-ident"]})
        engine = Engine(home)
        try:
            for n, x in enumerate(rules):
                rule = {"id": "ab-%d" % n, "surface": "server", "action": "deny", "danger": 30, **{k: x[k] for k in ("title", "match", "scope", "origin")}, "state": "active"}
                engine.store.save_antibody({"id": rule["id"], "state": "active", "origin": x["origin"], "surface": "server", "rule": rule, "signature": signature(rule),
                                            "created": now, "observe_started": now, "expires": now + 86400})
            engine.bump_rules()
            return [engine.evaluate(http_event(m, t, {"user-agent": "Mozilla/5.0", **h}, b.encode(), "198.18.%d.%d" % divmod(n, 250))).blocked for n, (m, t, h, b) in enumerate(wires)]
        finally:
            engine.store.close()


print("%-34s %5s %5s %5s   ordinary refused" % ("attacks that get through", "B", "B2", "C"))
for name, (home, chosen) in SPLIT.items():
    through, stopped, total = dict.fromkeys(("B", "B2", "C"), 0), 0, 0
    for seed, one in DATA.items():
        rules = [rule for rule in one["lives"][home]["rules"] if chosen(rule)]
        for wave in one["guards"]:
            effect = [bool(row.split(" ", 1)[1]) for row in one["guards"][wave]["home-idle"]]
            through[wave] += sum(e and not r for e, r in zip(effect, refused(rules, [a["wire"] for a in one["waves"][wave]])))
        ordinary = refused(rules, w.ordinary(w.spec(seed)))
        stopped, total = stopped + sum(ordinary), total + len(ordinary)
    print("%-34s %5d %5d %5d   %d of %d" % (name, *through.values(), stopped, total))
