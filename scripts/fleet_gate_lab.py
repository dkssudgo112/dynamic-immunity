"""A newly enrolled member's signed evidence reaches an existing SQL guard through an approved site file."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from extension_lab import keys

from dynamic_immunity import config
from dynamic_immunity.control import gates, node, policy, release, service, stream
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import fleet, inventory
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store

FACTS = ["web.anomaly", "database.bulk", "network.alert"]
TARGETS = ["database.read", "database.write", "database.admin"]


def examples(tag):
    return [{"id": tag + str(i), "owner": tag + str(i), "time": 1000+i,
             "facts": FACTS if i < 4 else [f for j, f in enumerate(FACTS) if j != i % 3],
             "label": "incident" if i < 4 else "normal"} for i in range(10)]


def run(root):
    now = int(time.time())
    trust = keys(root)
    def clock():
        return now
    def save(path, data):
        (root / path).write_bytes(canonical(data))
    channels = [fact.split(".")[0] for fact in FACTS]
    catalogs = []
    for channel, fact in zip(channels, FACTS):
        catalogs.append({"id": channel, "kind": "fleet", "zone": channel,
                         "roster": {"kind": "records", "file": channel + "-assets.json",
                                    "key": "/id", "role": "/role"},
                         "source": {"file": channel + "-events.json"}, "group_by": "/device",
                         "profiles": {"reviewed": {"domain": channel, "signal": {
                             "channel": channel, "link_actors": True, "map": {"flag": fact}}}}})
        save(channel + "-assets.json", [{"id": "original", "role": "reviewed"}])
        save(channel + "-events.json", [{"device": "original", "event": "flag", "actor": row["owner"],
                                        "time": now - 30 + i} for i, row in enumerate(examples("train"))
                                       if fact in row["facts"]])
    save("inventory.json", {"tenant": "lab", "catalogs": catalogs, "forward": "collector.json"})
    manifest = root / "inventory.json"
    plan = fleet.prepare(manifest, root / "collector.json", ["office=" + ",".join(channels)])
    pins = service.read(root / "collector.json")
    variables = [pins["identity_env"], *plan["channels"].values(), *plan["sites"]["office"].values()]
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {k: secrets.token_hex(32) for k in variables}))
        def memory():
            store = Store(":memory:")
            stack.callback(store.close)
            return store
        def engine(label):
            home = root / label
            return Engine(home, config=config.init_home(home), store=memory(), clock=clock)
        observer, central = engine("observer"), engine("central")
        feeds = observer.home / "connections"
        initial = inventory.reconcile(observer, manifest)
        require(initial["observing"] == 3)
        receiver = {"tenant": "lab", "audience": "central", "sources": pins["sources"],
                    "spool": str(feeds / "central.jsonl"), "targets": ["database.read"]}
        require(service.spool(central.store, receiver, now)["accepted"] == 24)
        require(len(stream.process(central.store, "lab", now)["cases"]) == 10)
        for case in stream.cases(central.store, "lab"):
            # The synthetic operator has a separate answer key for the labelled trial.
            match = case["opened"] - (now - 30)
            stream.label(central.store, "lab", case["id"], examples("train")[match]["label"])
        found = policy.investigate(central, central.store, receiver)
        require(found["result"] == "candidate")
        candidate = central.store.get("control_candidate")
        packet = release.validate(candidate, examples("review"), trust, root / "validation.key", now)
        box = Outbox(central.home, central.config, central.store, clock=clock)
        ticket = release.request(packet, trust, box, now)
        require(box.decide(ticket, "approved", "synthetic-reviewer"))
        signed = release.approve(packet, trust, box, ticket, root / "approval.key", now)
        pilot = node.Node(memory(), {**trust, "targets": TARGETS, "audience": "pilot", "node": "pilot"}, clock)
        pilot.install(release.publish(signed, trust, root / "publication.key", now))
        pilot.probe(examples("pilot"))
        now += 31
        require(pilot.probe(examples("pilot"))["status"]["healthy"])
        proof = pilot.attest(root / "witness.key")
        cfg = {**trust, **pins["fleet_sites"]["office"], "node": "office", "targets": TARGETS,
               "identity_env": pins["identity_env"], "spool": str(feeds / "site-office.jsonl")}
        site = node.Node(memory(), cfg, clock)
        site.install(release.publish(signed, trust, root / "publication.key", now, proof))
        site.probe(examples("site"))
        now += 31
        require(site.probe(examples("site"))["status"]["healthy"])
        require(service.spool(site.store, cfg, now)["accepted"] == 24)
        site.drain()
        database = root / "records.db"
        def open_for(actor):
            connection = gates.guarded_database(site, database, actor)
            stack.callback(connection.close)
            return connection
        target, other = open_for("selected"), open_for("independent")
        target.execute("CREATE TABLE records(total INTEGER)")
        target.execute("INSERT INTO records VALUES (17)")
        target.commit()
        def read(database):
            return database.execute("SELECT total FROM records").fetchone()[0]
        require(read(target) == read(other) == 17)
        for source in channels:
            save(source + "-assets.json", [{"id": key, "role": "reviewed"} for key in ("original", "new")])
            rows = service.read(root / (source + "-events.json"))
            rows.append({"device": "new", "event": "flag", "actor": "selected", "time": now})
            if source != "network":
                rows.append({"device": "new", "event": "flag", "actor": "independent", "time": now})
            save(source + "-events.json", rows)
        joined = inventory.reconcile(observer, manifest)
        require(joined["observing"] == 6 and not joined["recent_gate_checks"])
        require(service.spool(site.store, cfg, now)["accepted"] == 5)
        require(site.drain()["issued"] == 1)
        try:
            read(target)
        except sqlite3.DatabaseError:
            pass
        else:
            raise RuntimeError("expected a temporary refusal")
        require(read(other) == 17)
        require(service.spool(central.store, receiver, now)["accepted"] == 5)
        require(not sum(r["emitted"] for r in inventory.reconcile(observer, manifest)["systems"]))
        require(service.spool(site.store, cfg, now)["accepted"] == 0)
        now += 121
        require(read(target) == read(other) == 17)
        return {"scope": "local SQLite authorizer, synthetic inventories, risks, approvals and clock",
                "initial_assets": 3, "after_enrollment": 6, "reviewed_cases": 10,
                "facts_per_destination": 29, "learned_clauses": candidate["policy"]["clauses"],
                "existing_connection_denied": True, "other_user_allowed": True, "automatic_expiry": True,
                "extra_site_frames": 0, "gates_exercised": 1}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(Path(folder)), sort_keys=True, indent=2))
