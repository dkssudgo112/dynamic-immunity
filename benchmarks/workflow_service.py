"""Accelerated calendar, real loopback HTTP and signed evidence. No network beyond localhost."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
from collections import Counter
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

from web_adaptation import (
    Calendar,
    Engine,
    config,
    fixtures,
    install,
    require,
    web_watch,
)

from dynamic_immunity.adapters.wsgi import ImmunityMiddleware
from dynamic_immunity.control import adapters, long_cases, stream
from dynamic_immunity.immune import meaning
from dynamic_immunity.immune import workflows as live


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


class Scripted:
    """Exercise approval and monitoring reproducibly, independent of the real BPI author."""

    turns = 0

    def complete(self, system, prompt, **kwargs):
        self.turns += 1
        question = {
            "question": "Is the first operation predictive?",
            "queries": [{"kind": "contrast", "terms": []}],
        }
        if self.turns > 1:
            question.update(
                concepts=[{"name": "entry", "members": [1]}], code="def encode(steps, gaps):\n    return [steps[0]]"
            )
        return json.dumps(question)


def service(home):
    clock = Calendar()
    config.init_home(home, {"mode": "enforce", "defender": {"providers": []}, "learning": {"corpus_sample": 0}})
    engine = Engine(home, clock=clock)
    counts = Counter()
    bindings = {
        "tenant": "example",
        "audience": "central",
        "identity_env": "DI_EXERCISE_ACTOR",
        "sources": {
            domain: {
                "domain": domain,
                "format": "json",
                "key_env": "DI_EXERCISE_" + domain.upper(),
                "zone": domain,
                "map": {"notice": signal},
            }
            for domain, signal in (("vdi", "vdi.risk"), ("database", "database.bulk"), ("iam", "iam.risk"))
        },
    }

    def emit(domain, person):
        event = adapters.normalize(
            bindings, domain, {"time": int(clock()), "event": "notice", "actor": person, "asset": "shared"}
        )
        frame = adapters.seal(bindings, event)
        accepted = stream.accept(engine.store, bindings, [frame, frame], clock())
        require(accepted == {"accepted": 1, "duplicates": 1})
        result = stream.process(engine.store, "example", clock())
        require(not result["cases"])
        return result.get("long_cases", [])

    def business(environ, start):
        start("200 OK", [("Content-Length", "2")])
        return [b"ok"]

    def http(environ, start):
        return ImmunityMiddleware(
            business,
            engine,
            authenticated_user=lambda _: ("example", person),
            workflow=lambda _: ("business-case", op, goal),
        )(environ, start)

    server = make_server("127.0.0.1", 0, http, handler_class=Quiet)
    thread = threading.Thread(target=server.serve_forever, args=(0.025,), daemon=True)
    thread.start()
    live.follow(engine, "example", True)
    try:
        for day in range(120):
            clock.set(day)
            if day and day % 10 == 0:
                engine.store.close()
                engine = Engine(home, clock=clock)
                counts["restarts"] += 1
            person = f"local-{day}"
            goal = None
            for op in ("invoice" if day % 2 else "booking", "open", "inspect", "confirm", "submit", "complete"):
                if op == "complete":
                    goal = "paid" if day % 2 else "reserved"
                http_request = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                try:
                    http_request.request("GET", "/" + op)
                    response = http_request.getresponse()
                    require(response.status == 200 and response.read() == b"ok")
                    counts["requests"] += 1
                finally:
                    http_request.close()
                clock.now += 15
            require(not emit("vdi", person))
            require(not emit("iam", "unrelated-" + str(day)))
            if day >= 4:
                (key,) = emit("database", f"local-{day - 4}")
                long_cases.adjudicate(engine.store, "example", key, "incident" if day % 3 else "normal")
                counts["linked"] += 1
            live.prune(engine)
            if day == 59:
                live.refresh(engine)
                key = engine.store._all("SELECT id FROM workflow_studies")[0]["id"]
                author = Scripted()
                for _ in range(3):
                    meaning.write(engine, author, only=key)
                require(meaning.evaluate(engine, key)["supported"])
                report = live.review(engine, key)
                live.activate(engine, key, report["proof"])
                live.follow(engine, "example", False)
        metrics = live.metrics(engine, "example")["days"]
        counts["days"] = 120
        counts["evaluated_days"] = len(metrics)
        counts["correct"] = sum(row["correct"] for row in metrics)
        counts["retained_reviews"] = len(long_cases.review(engine.store, "example", 500))
        require(not stream.examples(engine.store, "example"))
        require(counts["linked"] == 116 and counts["correct"] == 60)
        return dict(counts)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
        engine.store.close()


def corrections(home):
    config.init_home(home, {"mode": "enforce", "defender": {"providers": []}})
    engine = Engine(home)
    try:
        train, cal, archive = fixtures(home, "base", ["view"], ("view", "preview"))
        proof = install.prepare(engine, "contract", archive, train, cal)["proof"]
        install.change(engine, proof)
        inbox = home / "review"
        inbox.mkdir()
        web_watch.configure(engine, inbox)

        def review(field):
            record = home / "label.jsonl"
            record.write_text(
                json.dumps({"method": "GET", "target": "/orders?" + field + "=911", "positive": False}) + "\n"
            )
            _, _, panel = fixtures(home, "new", ["view"], (field, "future"))
            return record, panel

        record, panel = review("preview")
        weak = install.prepare(engine, "correction", panel, record, regression=[archive])
        require(not weak["proof"])
        record, panel = review("format")
        web_watch.stage(engine, "correction", record, None, panel, [archive])
        require(web_watch.refresh(engine)["outcome"] == "review")
        proposal = engine.store.get(install.PENDING)
        require(engine.store.get(install.ACTIVE)["proof"] == proof)
        install.change(engine, proposal["proof"])
        install.change(engine, proposal["proof"], rollback=True)
        require(engine.store.get(install.ACTIVE)["proof"] == proof)
        record = proposal["record"]
        return {
            "reviewed": record["evidence"]["reviewed"],
            "restored_distinct": record["evidence"]["restored_distinct"],
            "protected": record["regression"][0]["prior_extra"],
            "lost": record["regression"][0]["lost"],
            "rolled_back": True,
            "rejected_losses": weak["regression"][0]["lost"],
        }
    finally:
        engine.store.close()


def run():
    env = {"DI_EXERCISE_" + k: secrets.token_hex(32) for k in ("ACTOR", "VDI", "DATABASE", "IAM")}
    with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, env):
        home = Path(temp)
        return {"loopback": service(home / "application"), "correction": corrections(home / "correction")}


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2))
