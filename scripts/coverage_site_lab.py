"""Check scope against an independent directory and per-operation receipts from a real mTLS/SQLite site."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from managed_gate_lab import deployment, panel

from dynamic_immunity.control.model import canonical, require


def exercise(root):
    path = root/"reference.json"
    registry = root/"assets.csv"
    header = "id,role\n"
    approved = header+"ledger,books\norders,books\n"
    registry.write_text(approved)
    targets = ["database.read", "database.write"]
    rule = {"catalog": "branch", "domain": "database", "channel": "databases", "targets": targets}
    path.write_bytes(canonical({"tenant": "lab", "groups": [{"id": "reference", "profiles": {"books": [rule]},
        "roster": {"kind": "records", "key": "/id", "role": "/role", "file": registry.name}}]}))
    active = {"ledger": "databases"}
    with deployment(root, roles={"databases": "database.bulk"}, active=active, peers=["ledger", "orders"],
                    sensor_fact="network.alert", targets=targets, examples=panel) as trial:
        stack, update, poll, app, gate, _, advance = trial

        def compare():
            data = poll(scope=path)
            require("ledger" not in str(data["coverage"]) and "orders" not in str(data["coverage"]))
            return data["coverage"]

        initial = compare()
        require(initial["expected"] == 2 and initial["required_operations"] == 4)
        require(initial["gaps"] == {"missing": 1, "unverified_gate": 1})
        active["orders"] = "databases"
        update()
        compare()
        connections = []
        for member in active:
            db = root/(member+".db")
            with closing(sqlite3.connect(db)) as native, native:
                native.execute("CREATE TABLE report(value INTEGER)")
                native.execute("INSERT INTO report VALUES(42)")
            guarded = stack.enter_context(closing(app(member).database(db, "reader")))
            connections.append(guarded)
            require(guarded.execute("SELECT value FROM report").fetchall() == [(42,)])
        require(gate.refresh()["checked"] == 2)
        reads = compare()
        require(reads["checked"] == 0 and reads["confirmed_operations"] == 2)
        require(reads["gaps"] == {"missing_checks": 2})
        for db in connections:
            with db:
                db.execute("UPDATE report SET value=43")
            require(db.execute("SELECT value FROM report").fetchall() == [(43,)])
        require(gate.refresh()["checked"] == 2)
        complete = compare()
        require(complete["stage"] == "met" and complete["checked"] == 2 and complete["confirmed_operations"] == 4)
        # The latest signed receipt still includes both checks at t+299. Only the new reads survive t+301.
        advance(299)
        gate.site.probe(panel("next"))
        update()
        compare()
        for db in connections:
            require(db.execute("SELECT value FROM report").fetchall() == [(43,)])
        require(gate.refresh()["checked"] == 2)
        advance(2)
        expired = compare()
        require(expired["checked"] == 0 and expired["confirmed_operations"] == 2)
        require(expired["gaps"] == {"missing_checks": 2}, "a fresh read kept a stale write alive")
        for db in connections:
            with db:
                db.execute("UPDATE report SET value=44")
        gate.refresh()
        again = compare()
        require(again["recovered"] == 2 and again["checked"] == 2)
        registry.write_text(header)
        missing = compare()
        require(missing["stage"] == "unverified" and missing["checked"] == 0)
        require(missing["expected"] == 2 and missing["required_operations"] == 4 and missing["retired"] == 0)
        require(connections[0].execute("SELECT value FROM report").fetchall() == [(44,)])
        registry.write_text(approved)
        gate.refresh()
        recovered = compare()
        require(recovered["stage"] == "met" and recovered["recovered"] == 2)
        return {"scope": "Two application-owned SQLite databases, mutual TLS, signed per-operation receipts",
                "simulated": "reference and product directories, audit input, health, approvals and clock",
                "expected_assets": initial["expected"], "required_operations": initial["required_operations"],
                "initial_missing": initial["gaps"]["missing"], "read_only_proofs": reads["confirmed_operations"],
                "after_writes": complete["confirmed_operations"], "after_write_expiry": expired["confirmed_operations"],
                "reference_outage": {"retained_assets": missing["expected"], "requirements": missing["required_operations"],
                                     "verified": missing["checked"], "retired": missing["retired"]},
                "restored": recovered["checked"], "comparison_did_not_change_authorization": True}


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp).resolve()), sort_keys=True, indent=2))
