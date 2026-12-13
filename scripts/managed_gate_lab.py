"""Real TLS and SQL, disposable identities and separate policy review, observer and site stores."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from extension_lab import keys
from fleet_gate_lab import TARGETS
from kubernetes_lab import certificates
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control import managed, node, policy, release, service
from dynamic_immunity.control.managed_client import Client
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import fleet, inventory, membership, receiver
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store

DOMAIN = "admission.example.invalid"


def issue(root, alias, dns):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=root, capture_output=True, timeout=15, check=True)
    (root / "ext.cnf").write_text(f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n"
                                  "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                                  f"subjectAltName=DNS:{dns}\n")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", alias + ".key", "-out", alias + ".csr",
        "-subj", "/CN=disposable")
    run("x509", "-req", "-in", alias + ".csr", "-days", "1", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-extfile", "ext.cnf", "-out", alias + ".pem")
    (root / (alias + ".key")).chmod(0o600)


def panel(prefix):
    facts = ["database.bulk", "network.alert"]
    return [{"id": prefix + str(i), "owner": prefix + str(i), "time": 1000 + i,
             "facts": facts if i < 4 else [facts[i % 2]], "label": "incident" if i < 4 else "normal"}
            for i in range(8)]


@contextmanager
def deployment(root, *, roles, active, peers, sensor_fact, targets, examples, actor="operator", listen=True,
               host_input=None, database_group=None, follow_wall=False, hypervisor=None, broker=None, mesh=None):
    trust = keys(root)
    certificates(root, client_dns="sensor." + DOMAIN)
    for alias in ("server", "review"):
        (root / (alias + ".key")).chmod(0o600)
    for alias in peers:
        issue(root, alias, alias + ".branch." + DOMAIN)
        if host_input:
            issue(root, "endpoint-"+alias, alias + ".reports." + DOMAIN)
    now = int(time.time()) - 62
    live = False
    def clock():
        return time.time() if live else now
    def save(filename, data):
        (root / filename).write_bytes(canonical(data))
    def advance(seconds):
        nonlocal now
        now += seconds
    profiles = {code: {"domain": fact.partition(".")[0], "signal": {"channel": code, "map": {"alert": fact}}}
                for code, fact in roles.items()}
    def update():
        if database_group or hypervisor or broker or mesh:
            return  # The disposable server owns the actual resource list.
        save("roster.json", [{"id": k, "role": role} for k, role in active.items()])
        if not host_input:
            save("events.json", [{"key": k, "event": "alert", "actor": actor, "session": "login",
                                  "time": clock()} for k in active])
    group = {"id": "branch", "kind": "fleet", "zone": "application", "group_by": "/key",
             "roster": {"kind": "records", "file": "roster.json", "key": "/id", "role": "/role"},
             "source": {"file": "events.json"}, "profiles": profiles}
    if host_input:
        host_input.configure(group)
    if database_group:
        group = database_group
    port = available_port()
    if hypervisor:
        group = hypervisor(root, port)
    if broker:
        group = broker(root, port)
    if mesh:
        group = mesh(root, port)
    save("inventory.json", {"tenant": "lab", "forward": "collector.json", "catalogs": [group]})
    save("site.json", {**trust, "node": "office", "audience": "office", "targets": targets,
        "identity_env": "DI_FLEET_IDENTITY", "sources": {"edge": {"format": "json", "zone": "network",
        "domain": sensor_fact.partition(".")[0], "key_env": "DI_SENSOR_EDGE", "map": {"alert": sensor_fact}}}})
    save("sensors.json", [{"cert": "review.pem", "source": "edge", "channels": list(roles)}])
    path = root / "inventory.json"
    setup = fleet.prepare(path, root / "collector.json", ["office=" + ",".join(roles)], ["office"])
    env = [setup["identity_env"], "DI_SENSOR_EDGE", *setup["channels"].values(),
           *setup["sites"]["office"].values(), *setup["guards"]["office"].values()]
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {key: secrets.token_hex(32) for key in env}))
        def memory():
            store = Store(":memory:")
            stack.callback(store.close)
            return store
        home = root / "observer"
        engine = Engine(home, config=config.init_home(home), store=memory(), clock=clock)
        approvals = Outbox(root / "approval", config.init_home(root / "approval"), memory(), clock=clock)
        candidate = policy.learn("lab", examples("train"), targets, 1)
        packet = release.validate(candidate, examples("validation"), trust, root / "validation.key", now)
        ticket = release.request(packet, trust, approvals, now)
        require(approvals.decide(ticket, "approved", "synthetic-approver"))
        authorized = release.approve(packet, trust, approvals, ticket, root / "approval.key", now)
        pilot = node.Node(memory(), {**trust, "targets": targets, "node": "pilot", "audience": "pilot"}, clock)
        pilot.install(release.publish(authorized, trust, root / "publication.key", now))
        pilot.probe(examples("pilot"))
        now += 31
        pilot.probe(examples("pilot"))
        proof = pilot.attest(root / "witness.key")
        directory = home / "connections"
        directory.mkdir(mode=0o700)
        membership.prepare(path, root / "site.json", root / "office.json", directory,
            {"port": port, "cert": "server.pem", "key": "server.key", "client_ca": "ca.pem",
             "dns_suffix": DOMAIN}, sensors="sensors.json")
        cfg = service.read(root / "office.json")
        site = node.Node(memory(), cfg, clock)
        site.install(release.publish(authorized, trust, root / "publication.key", now, proof))
        site.probe(examples("site"))
        now += 31
        require(site.probe(examples("site"))["status"]["healthy"])
        live = follow_wall
        listeners = stack.enter_context(receiver.serving(engine, path)) if host_input else None
        def poll(**options):
            return inventory.reconcile(engine, path, require_gates=True, listeners=listeners, **options)
        update()
        if host_input:
            require(poll()["host_waiting"] == len(active))
            host_input.send(root, engine, group, active)
        initial = poll()
        require(initial["observing"] == len(active) and not initial["recent_gate_checks"])
        gate = managed.Managed(site)
        require(gate.refresh()["stage"] == "ready")
        if listen:
            http = stack.enter_context(gate.server(root))
            worker = threading.Thread(target=http.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join, 3)
            stack.callback(http.shutdown)
        def app(cert, channel="databases"):
            return Client(root, {"tenant": "lab", "node": "office", "channel": channel,
                                 "origin": f"https://127.0.0.1:{port}", "cert": cert + ".pem",
                                 "key": cert + ".key", "ca": "ca.pem"})
        yield stack, update, poll, app, gate, clock, advance


def exercise(root):
    active = {"a": "databases"}
    with deployment(root, roles={"databases": "database.bulk"}, active=active, peers=("a", "b", "unlisted"),
                    sensor_fact="network.alert", targets=TARGETS, examples=panel) as trial:
        stack, update, poll, app, gate, clock, advance = trial
        first, new, sensor = app("a"), app("b"), app("review")
        require(not app("unlisted").permits("database.read", actor="operator"))
        require(not sensor.permits("database.read", actor="operator"))
        require(not new.permits("database.read", actor="operator"))
        active["b"] = "databases"
        update()
        joined = poll()
        require(joined["total"] == 2 and joined["recent_gate_checks"] == 0)
        path_db = root / "data.db"
        with closing(sqlite3.connect(path_db)) as db, db:
            db.execute("CREATE TABLE accounts(value INTEGER)")
            db.execute("INSERT INTO accounts VALUES(42)")
        old = stack.enter_context(closing(first.database(path_db, "operator")))
        selected = stack.enter_context(closing(new.database(path_db, "operator")))
        unrelated = stack.enter_context(closing(new.database(path_db, "different")))
        def read(connection):
            return connection.execute("SELECT value FROM accounts").fetchone()[0]
        require(read(selected) == read(unrelated) == read(old) == 42)
        require(sensor.signal("b", {"event": "alert", "actor": "operator", "time": clock()})["accepted"] == 1)
        try:
            read(selected)
        except sqlite3.DatabaseError:
            pass
        else:
            raise RuntimeError("expected denial on the selected device")
        require(new.check("database.read", actor="operator")["decision"] == "deny")
        require(read(old) == read(unrelated) == 42)
        require(gate.refresh()["checked"] == 2)
        measured = poll()
        require(measured["stage"] == "connected" and measured["recent_gate_checks"] == 2)
        require(sum(r["gate"]["denied"] for r in measured["systems"]) >= 1)
        del active["b"]
        update()
        require(len(poll()["removed"]) == 1)
        require(not new.permits("database.read", actor="different") and read(old) == 42)
        advance(31)
        require(not first.permits("database.read", actor="operator"))
        return {"scope": "local mutual TLS, signed policy and SQLite, synthetic risk, approvals and soak",
                "joined_without_restart": True, "fresh_checks_before_requests": 0, "members_checked": 2,
                "same_user_on_other_device_allowed": True, "different_user_on_same_device_allowed": True,
                "selected_connection_denied": True, "unlisted_rejected": True,
                "removed_rejected": True, "expired_membership_rejected": True}


def git_receive(root):
    """A real, disposable Git server. Only its local hook knows the workload certificate."""
    root.mkdir()
    def scenarios(prefix):
        return [dict(record, facts=[f.replace("database.bulk", "service.change") for f in record["facts"]])
                for record in panel(prefix)]
    with deployment(root, roles={"repos": "service.change"}, active={"repo": "repos"}, peers=["repo"],
                    sensor_fact="network.alert", targets=["service.write"], examples=scenarios) as trial:
        _, _, poll, app, gate, clock, _ = trial
        client = app("repo", "repos")
        config_path = root / "client.json"
        config_path.write_bytes(canonical({**client.base, "origin": client.origin.geturl(), "cert": "repo.pem",
                                            "key": "repo.key", "ca": "ca.pem"}))
        work, server = root / "client", root / "remote.git"
        env = {"HOME": str(root), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
               "PYTHONPATH": str(Path(config.__file__).resolve().parents[1]), "PYTHONDONTWRITEBYTECODE": "1",
               "DI_FIXTURE_PYTHON": sys.executable, "DI_FIXTURE_CONFIG": str(config_path)}
        def git(*args, actor="operator", denied=False):
            result = subprocess.run(["git", "-c", "user.name=Lab", "-c", "user.email=lab@example.invalid", *args],
                                    cwd=root, env=dict(env, DI_GIT_ACTOR=actor), capture_output=True,
                                    check=False, timeout=15)
            if denied:
                require(result.returncode and b"refused by the managed site" in result.stderr, "unexpected Git refusal")
            else:
                require(result.returncode == 0, "Git fixture failed")
            return result.stdout
        git("init", "--bare", server)
        git("init", work)
        hook = server / "hooks" / "pre-receive"
        hook.write_text('#!/bin/sh\nexec "$DI_FIXTURE_PYTHON" -m dynamic_immunity control '
                        '--config "$DI_FIXTURE_CONFIG" fleet-hook git-receive\n')
        hook.chmod(0o700)
        ref = "refs/heads/work"
        git("-C", work, "commit", "--allow-empty", "-m", "first")
        git("-C", work, "push", server, "HEAD:" + ref)
        original = git("-C", server, "rev-parse", ref)
        require(app("review", "repos").signal("repo", {"actor": "operator", "event": "alert",
                                                       "time": clock()})["accepted"])
        git("-C", work, "commit", "--allow-empty", "-m", "next")
        git("-C", work, "push", server, "HEAD:" + ref, denied=True)
        require(git("-C", server, "rev-parse", ref) == original)
        git("-C", work, "push", server, "HEAD:" + ref, actor="separate")
        require(git("-C", server, "rev-parse", ref) == git("-C", work, "rev-parse", "HEAD"))
        require(gate.refresh()["checked"] == 1)
        receipt = poll()["systems"][0]["gate"]
        require(receipt["checks"] == 3 and receipt["denied"] == 1)
        return {"scope": "disposable bare Git repository, synthetic identities and approvals",
                "push_checks": 3, "ref_preserved_after_denial": True, "different_actor_push_accepted": True}


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        print(json.dumps({"sqlite": exercise(root), "git": git_receive(root / "git")}, sort_keys=True, indent=2))
