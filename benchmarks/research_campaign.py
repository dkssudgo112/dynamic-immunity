"""Two prospective research waves on synthetic signed events. No external providers or deliveries."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control import adapters, observation, stream
from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import observer, research_lab
from dynamic_immunity.immune.program import check
from dynamic_immunity.outbox import Outbox

ALLOCATOR = """def allocate(state):
    score = state[0] + 200 * state[10]
    if state[3] > 0:
        score = score // 2
    if state[10] > 0:
        return [score, 3]
    return [score, 1]"""

TOOL = """def observe(counts):
    return [counts[4]]"""


def plan():
    def trial(name, priority, code, *, after=(), tools=(), sample=None):
        return {
            "name": name,
            "family": name,
            "priority": priority,
            "hypothesis": "Can evidence shape separate the two groups?",
            "concepts": ["device"],
            "topic": "triage",
            "after": list(after),
            "tools": list(tools),
            "sample": sample,
            "code": "def observe(counts):\n    return [" + code + "]",
        }

    # Intentionally put uninformative features first to measure a scheduler counterexample.
    return {
        "problem": "Which observation can explain a changing device mix?",
        "tools": {
            "device": TOOL,
            "aggregate": "def observe(counts):\n    return [min(255,counts[25] + counts[0])]",
        },
        "allocator": ALLOCATOR,
        "finish": True,
        "experiments": [
            trial("constant", 99, "counts[0]"),
            trial("device_presence", 40, "counts[25]", tools=["device"]),
            trial("invalid", 20, "counts[88]"),
            trial("frequency", 96, "counts[10]", after=["constant"]),
            trial(
                "weighted",
                40,
                "counts[26]",
                after=["device_presence"],
                tools=["device", "aggregate"],
                sample="def sample(row):\n    return [1 + row[0]]",
            ),
            trial("dependent", 20, "counts[1]", after=["invalid"]),
        ],
    }


def run(*, legacy=False):
    env = {"DI_LAB_SOURCE": secrets.token_hex(32), "DI_LAB_NAMES": secrets.token_hex(32)}
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, env):
        home = Path(directory)
        config.init_home(home, {"mode": "observe", "defender": {"providers": []}, "outbox": {"channels": {}}})
        instant = 1800000000

        def clock():
            return instant

        engine = Engine(home, clock=clock)
        cfg = {
            "tenant": "example",
            "audience": "central",
            "identity_env": "DI_LAB_NAMES",
            "sources": {
                "desktop": {
                    "domain": "vdi",
                    "format": "json",
                    "key_env": "DI_LAB_SOURCE",
                    "zone": "desktop",
                    "map": {"notice": "vdi.risk"},
                }
            },
        }
        try:
            stream.bind(engine.store, cfg)
            observer.configure(engine, True)
            for i in range(150):
                row = {"event": "notice", "time": instant, "actor": f"person-{i}"}
                if i % 2:
                    row["asset"] = "device"
                event = adapters.normalize(cfg, "desktop", row)
                stream.accept(engine.store, cfg, [adapters.seal(cfg, event)], instant)
                stream.process(engine.store, "example", instant)
                observation.label(engine.store, instant, event["id"], "incident" if i % 2 else "normal")
                instant += 60
            sizes = observer.start(engine)["sizes"]
            if legacy:
                # Reconstruct the persisted pre-upgrade study schema in this
                # disposable lab. Its original signed-event fixture stays pinned.
                study, _ = observer._read(engine)
                check(study["baseline"].pop("preserve_development") is True)
                observer._save(engine, study)
            initial = plan()
            result = observer.write(
                engine, proposal={**initial, "experiments": initial["experiments"][:3], "finish": False}
            )
            waves = result["round"]["waves"]
            check(not engine.store.get(research_lab.ARCHIVE)["promotions"])
            engine.store.close()
            engine = Engine(home, clock=clock)
            previous = observer.brief(engine)["campaign"]["reusable_tools"]
            check(TOOL in previous.values())
            follow = plan()["experiments"][3:]
            follow[1]["tools"][0] = next(k for k, v in previous.items() if v == TOOL)
            result = observer.write(
                engine,
                proposal={
                    **initial,
                    "tools": {"aggregate": initial["tools"]["aggregate"]},
                    "problem": "Can a prior measurement be reused with a different sampling strategy?",
                    "experiments": follow,
                    "allocator": None,
                },
            )
            waves += result["round"]["waves"]
            check(len(waves) == 2 and result["phase"] == "frozen")
            engine.store.close()
            engine = Engine(home, clock=clock)
            test = observer.assess(engine)
            bank = engine.store.get(research_lab.ARCHIVE)
            check(test["changes"]["passed"])
            evidence = {}
            if legacy:
                check(bank["promotions"] == 1)
            else:
                trials = {t["name"]: t for t in observer._read(engine)[0]["trials"]}
                repeated = {}
                for original, later in (("constant", "frequency"), ("device_presence", "weighted")):
                    a, b = trials[original], trials[later]
                    check(a["signature"] != b["signature"] and a["decision_digest"] == b["decision_digest"])
                    check(not a["repeated_decisions"] and b["repeated_decisions"] and b["gain"] == 0)
                    repeated[later] = original
                check(bank["comparisons"] == 1 and bank["promotions"] == 0)
                check(waves[0]["comparison"]["pairs"] == 1 and waves[1]["comparison"] is None)
                evidence = {"repeated_decisions": repeated}
            box = Outbox(engine.home, engine.config, engine.store, clock=clock)
            request = observer.request_review(engine, box)
            check(not engine.store.get(observation.ACTIVE))
            api = Api(engine, box)
            check(api.decide(request["approval"], "approved")["ok"])
            worker = Defender(engine, outbox=box)
            worker.pump()
            worker.tick()
            active = engine.store.get(observation.ACTIVE)
            check(active)
            observer.change(engine, active["proof"], withdraw=True)
            return {
                **evidence,
                "sizes": sizes,
                "units": result["units"],
                "dispatched": [w["jobs"] for w in waves],
                "policy_comparisons": [w["comparison"] for w in waves],
                "promotions": bank["promotions"],
                "tools": len(bank["tools"]),
                "test": test,
                "manual_approval_replayed": True,
                "withdrawn": not engine.store.get(observation.ACTIVE),
            }
        finally:
            engine.store.close()


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2))
