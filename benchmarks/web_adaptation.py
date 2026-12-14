"""Deterministic, isolated service exercise. No network, customer data, model calls or production changes."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from dynamic_immunity import config, edge
from dynamic_immunity.engine import Engine
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install as install, web_users as users, web_watch
from dynamic_immunity.innate.web_profile import require


class Calendar:
    now = 20000 * users.DAY + 3600

    def __call__(self):
        return self.now

    def set(self, day, hour=1):
        self.now = (20000 + day)*users.DAY + hour*3600


def accounts(home):
    clock = Calendar()
    config.init_home(home, {"mode": "observe", "defender": {"providers": []}, "learning": {"corpus_sample": 0}})
    engine = Engine(home, clock=clock)
    counts = {"events": 0, "restarts": 0, "routine_alerts": 0, "change_alerts": 0,
              "timing_alerts": 0, "after_review": 0}
    def visit(tenant, who, operation, addr):
        event = http_event("GET", "/" + operation, {}, client_ip=addr)
        decision = engine.evaluate_authenticated(event, tenant=tenant, subject=who)
        engine.feedback(event.id, status=200)
        counts["events"] += 1
        return {r.rule for r in decision.reasons if r.rule.startswith("web.user.")}
    try:
        ids = [("company-" + str(i//4), "member-" + str(i%4)) for i in range(12)]
        for day in range(120):
            clock.set(day)
            if day and day % 10 == 0:
                engine.store.close()
                engine = Engine(home, clock=clock)
                counts["restarts"] += 1
            for i, (tenant, account) in enumerate(ids):
                address = "192.0.2." + str(1 + day%3)
                changed = day >= 90 and i % 2 == 0
                endpoint = ("new" if changed else "usual") + str(i)
                rules = visit(tenant, account, endpoint, address)
                if changed and day < 93:
                    counts["change_alerts"] += int("web.user.operation" in rules)
                    if day == 92:
                        ref = users.reference(engine, tenant, account)
                        candidate = users.review(engine, ref)["candidate"]
                        require(candidate)
                        users.accept(engine, ref, candidate["proof"])
                elif changed:
                    counts["after_review"] += bool(rules)
                else:
                    counts["routine_alerts"] += bool(rules)
            if day == 105:
                clock.set(day, 19)
                for i, (tenant, account) in enumerate(ids):
                    rules = visit(tenant, account, ("new" if i%2 == 0 else "usual") + str(i), address)
                    counts["timing_alerts"] += int("web.user.schedule" in rules)
        counts["days"] = 120
        counts["users"] = len(users.review(engine)["recent"])
        counts["retained_days"] = len(users.review(engine, users.reference(engine, *ids[0]))["days"])
        clock.set(211)
        users.prune(engine)
        counts["retained_after_inactivity"] = len(users.review(engine)["recent"])
        return counts
    finally:
        engine.store.close()


def fixtures(directory, edition, training, valid):
    def row(i, field, label=False):
        return {"method": "GET", "target": "/orders?" + field + "=" + str(i), "positive": label}
    def file(name, records):
        path = directory / (edition + "-" + name + ".jsonl")
        path.write_text("".join(json.dumps(r)+"\n" for r in records), encoding="utf-8")
        return path
    return (file("train", [row(i, training[i%len(training)]) for i in range(1200)]),
            file("cal", [row(i, training[i%len(training)]) for i in range(1200, 1500)]),
            file("validation", [row(i, valid[0]) for i in range(1500, 2700)] +
                  [row(i, valid[1], True) for i in range(12)]))


def change(home):
    config.init_home(home, {"mode": "enforce", "defender": {"providers": []}})
    engine = Engine(home)
    result = {}
    def check():
        return [engine.evaluate(http_event("GET", "/orders?" + name + "=7300", {}, dry_run=True)).blocked
                for name in ("view", "format", "preview")]
    try:
        a, b, initial = fixtures(home, "initial", ["view"], ("view", "preview"))
        proof = install.prepare(engine, "contract", initial, a, b)["proof"]
        install.change(engine, proof)
        result["before"] = check()
        a, b, data = fixtures(home, "unsafe", ["view", "format", "preview"], ("format", "debug"))
        unsafe = install.prepare(engine, "contract", data, a, b, regression=[initial])
        require(unsafe["proof"] is None)
        result["lost_by_rejected_candidate"] = unsafe["regression"][0]["lost"]
        result["after_rejection"] = check()
        a, b, data = fixtures(home, "updated", ["view", "format"], ("format", "debug"))
        inbox = home / "local-inputs"
        inbox.mkdir(mode=0o700)
        web_watch.configure(engine, inbox)
        web_watch.stage(engine, "contract", a, b, data, [initial])
        Defender(engine)._handle("cycle", {})
        proposed = install.status(engine)["pending"]
        result["automatic_review"] = web_watch.status(engine)["outcome"]
        result["repeat"] = web_watch.refresh(engine)["skipped"]
        result["during_review"] = check()
        result["restored"] = proposed["changes"]["restored"]
        result["lost_prior_detections"] = proposed["regression"][0]["lost"]
        engine.store.close()
        engine = Engine(home)
        install.change(engine, proposed["proof"])
        result["approved"] = check()
        require(edge.snapshot(engine)["format"] == 2)
        engine.store.close()
        engine = Engine(home)
        result["restarted"] = check()
        install.change(engine, proposed["proof"], rollback=True)
        result["rolled_back"] = check()
        require(install.status(engine)["approved"]["proof"] == proof)
        return result
    finally:
        engine.store.close()


def run():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        return {"account_history": accounts(base/"users"), "workflow": change(base/"site")}


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2))
