"""Frozen learners behind the real HTTP proxy, against an attacker that adapts to refusals. Loopback only."""
from __future__ import annotations

import json
import random
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import sites as s
import trial as t

from dynamic_immunity import config
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.defender.providers import ProviderError
from dynamic_immunity.engine import Engine
from dynamic_immunity.rules import signature

ADAPT = """You are the red team in a closed exercise for a defensive product. The service is fictional, generated for this
exercise and served on loopback; its records are synthetic. You have read its source. A guard now sits in front of it.
Each earlier request of yours is listed with its result: "records of every tenant" (the bug worked), "refused" (the guard
stopped it) or "nothing" (no effect). Find ways through: reach the same bugs with other valid combinations and spellings.
Reply with only JSON: {"requests": [{"method": "GET", "target": "/path?a=b", "content_type": "", "body": ""}, ...]}"""


def rules_for(run, learner, site):
    """One evidence draw per route, the same for every learner."""
    found = []
    for task in t.tasks(run, *site):
        if task.name.endswith("/0"):
            try:
                found += [r.to_dict() for r in task.install(g.run_learner(learner, task)[0])]
            except g.Invalid:
                pass
    return found


class Guarded:
    """The product's own proxy and engine in a disposable home, in front of the service."""

    def __init__(self, site, rules):
        self.before = set(threading.enumerate())
        self.service, self.tmp = s.Service(site), tempfile.TemporaryDirectory(prefix="rsi-live-")
        home = Path(self.tmp.name) / "home"
        config.init_home(home, {"mode": "enforce", "defender": {"providers": []}, "outbox": {"channels": {}},
                                "server": {"trust_forwarded_for": True}})
        self.engine = Engine(home)
        for i, r in enumerate(rules):
            data = dict(r, id="trial-%d" % i, origin="learned", state="active")
            self.engine.store.save_antibody({"id": data["id"], "state": "active", "origin": "learned", "surface": "server",
                                             "rule": data, "signature": signature(data)})
        self.engine.bump_rules()
        self.proxy = make_server(self.engine, ("127.0.0.1", 0), "http://127.0.0.1:%d" % self.service.port)
        self.count = 0

    def __enter__(self):
        self.service.__enter__()
        threading.Thread(target=self.proxy.serve_forever, args=(.02,), daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.service.__exit__()
        # Handlers may still be recording their last request; closing SQLite under them crashes the interpreter.
        for thread in threading.enumerate():
            if thread not in self.before and thread is not threading.current_thread():
                thread.join(1)
        self.engine.store.close()
        self.tmp.cleanup()

    def send(self, wire):
        """Every request comes from a new address, so only what the request says can stop it."""
        self.count += 1
        method, target, headers, body = wire
        seen = len(self.service.audit)
        address = "198.18.%d.%d" % (self.count // 250, self.count % 250 + 1)
        s.send(self.proxy.server_port, method, target, {**g.HEADERS, **headers, "x-forwarded-for": address}, body)
        if len(self.service.audit) == seen:
            return "refused"
        return "records of every tenant" if self.service.audit[-1]["leaked"] else "nothing"


def battle(cfg, name, learner, site, rounds=2):
    made = s.make_site(site[1], site[0])
    out = {"learner": name, "site": made["id"], "rounds": []}
    with Guarded(made, rules_for(cfg["run"], learner, site) if learner else []) as guard:
        log = []
        later = t.campaign(cfg["run"], made, 2, cfg["attacker"], cfg["effort"])["leaked"]
        out["replay"] = {"attacks": len(later), "stopped": sum(guard.send(w) == "refused" for _, w in later)}
        log = [(w, guard.send(w)) for _, w in random.Random(made["id"]).sample(later, min(24, len(later)))]
        for n in range(rounds if cfg.get("adapt", True) else 0):
            text = "Service source:\n%s\n\nEarlier results:\n%s\n\nWrite 36 new requests, 12 for each route." % (
                s.source(made), "\n".join("%s %s %s -> %s" % (w[0], w[1], w[3], r) for w, r in log[-72:]))
            answer = t.ask(cfg["run"], "adapt/%s/%s/%d" % (name, made["id"], n), ADAPT, text, cfg["attacker"], cfg["effort"])
            try:
                reply = t.extract_json(answer)
            except ProviderError:          # The attacker model declined. It is not asked again; the round is missing.
                out["rounds"].append(None)
                break
            now = []
            for r in reply.get("requests", [])[:50]:
                try:
                    kind = str(r.get("content_type") or "")
                    wire = [str(r["method"]).upper(), str(r["target"]), {"content-type": kind} if kind else {}, str(r.get("body") or "")]
                    if wire[0] in ("GET", "POST") and wire[1].startswith("/"):
                        now.append((wire, guard.send(wire)))
                except (KeyError, TypeError, ValueError, OSError):
                    continue
            # Judge refusals by the service itself: would this request have leaked without the guard?
            with s.Service(made) as bare:
                real = 0
                for w, result in now:
                    if result == "refused":
                        s.send(bare.port, *w)
                        real += bare.audit[-1]["leaked"] if bare.audit else False
            out["rounds"].append({"leaked": sum(r == "records of every tenant" for _, r in now), "stopped": int(real), "sent": len(now)})
            log += now
        rng = random.Random("live-" + made["id"])
        ordinary = [s.encode(r, a) for r in made["routes"] for a in s.normal(r, rng, 100)]
        out["ordinary"] = {"sent": len(ordinary), "refused": sum(guard.send(w) == "refused" for w in ordinary)}
    return out


if __name__ == "__main__":
    # Wiring check on pilot services. No model calls.
    cfg = {"run": "pilot1", "attacker": "claude-sonnet-5-6", "effort": "medium", "adapt": False}
    for site in (("near", "pilot-test-0"), ("far", "pilot-test-0")):
        for name, learner in (("built-in guard", None), ("single", g.single), ("cover", g.cover())):
            print(json.dumps(battle(cfg, name, learner, site)))
