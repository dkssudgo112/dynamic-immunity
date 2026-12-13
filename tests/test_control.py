"""Isolated enterprise control plane. All keys are disposable and all actors are fictitious."""
import copy
import json
import os
import secrets
import shutil
import sqlite3
import time
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_engine import make_engine, tearDownModule
from dynamic_immunity.control import adapters, model, node, policy, release, stream
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store


FACTS = ["vdi.risk", "network.unusual", "host.process"]
OPERATIONS = sorted(set(model.TARGETS) - set(model.RECOVERY + model.IMMUTABLE))


def dataset(tag, facts=FACTS):
    return [{"id": f"{tag}-{i}", "owner": f"owner-{tag}-{i}", "time": 100 + i,
             "facts": facts if i < 4 else facts[:i % 3] + facts[i % 3 + 1:],
             "label": "incident" if i < 4 else "normal"} for i in range(8)]


def ingress(audience="central"):
    sources = {f.split(".")[0]: {"domain": f.split(".")[0], "format": "json",
               "key_env": "DI_SOURCE_" + str(i), "zone": "boundary" + str(i), "map": {"high": f}}
               for i, f in enumerate(FACTS)}
    return {"tenant": "example", "audience": audience, "identity_env": "DI_IDENTITY", "sources": sources,
            "targets": OPERATIONS}


def frames(config, now, actor="alex", facts=FACTS):
    return [adapters.seal(config, adapters.normalize(config, fact.partition(".")[0],
            {"event": "high", "time": int(now), "actor": actor, "asset": "work", "session": "one",
             "message": "private text"})) for fact in facts]


class Isolated(unittest.TestCase):
    def setUp(self):
        env = {k: secrets.token_hex(32) for k in ("DI_IDENTITY", "DI_SOURCE_0", "DI_SOURCE_1", "DI_SOURCE_2",
                                                "DI_GATE", "DI_ACTION")}
        keys = patch.dict(os.environ, env)
        keys.start()
        self.addCleanup(keys.stop)
        self.engine, self.clock = make_engine()
        self.store = self.engine.store
        self.addCleanup(self.store.close)
        self.config = ingress()

    def memory(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        return store


class Ingestion(Isolated):
    def test_minimal_evidence_durable_immutable_labels(self):
        data = frames(self.config, self.clock())
        for value in ("private text", "alex", '"work"', '"one"'):
            self.assertNotIn(value, json.dumps(data))
        self.assertEqual(stream.accept(self.store, self.config, data * 2, self.clock())["duplicates"], 3)
        self.assertEqual(stream.process(self.store, "example", self.clock())["processed"], 3)
        case, = stream.cases(self.store, "example")
        self.assertEqual(case["facts"], sorted(FACTS))
        stream.label(self.store, "example", case["id"], "incident")
        with self.assertRaises(model.Refused):
            stream.label(self.store, "example", case["id"], "normal")
        self.assertEqual(stream.process(self.store, "example", self.clock())["processed"], 0)
        self.assertEqual(len(stream.examples(self.store, "example")), 1)

    def test_authentication_atomic_failure_staleness_replay_and_isolation(self):
        data = frames(self.config, self.clock())
        for field, value in (("tenant", "untrusted"), ("fact", "cloud.access"), ("zone", "other"),
                             ("actor", "a" * 64), ("sql", "not allowed")):
            bad = copy.deepcopy(data)
            bad[-1]["event"][field] = value
            with self.assertRaises(model.Refused):
                stream.accept(self.store, self.config, bad, self.clock())
        self.assertEqual(stream.process(self.store, "example", self.clock())["processed"], 0)
        for now in (self.clock() - 6, self.clock() + model.WINDOW):
            with self.assertRaises(model.Refused):
                stream.accept(self.store, self.config, data, now)
        with self.assertRaises(model.Refused):
            stream.accept(self.memory(), ingress("site"), data, self.clock())
        with self.assertRaises(model.Refused):
            stream.bind(self.store, ingress("site"))
        with patch.dict(os.environ, DI_SOURCE_0=os.environ["DI_SOURCE_1"]), self.assertRaises(model.Refused):
            stream.accept(self.store, self.config, data, self.clock())
        with self.assertRaises(model.Refused):
            model.parse(b'{"a":1,"a":2}')

    def test_shared_device_and_same_trust_zone_do_not_form_a_case(self):
        data = frames(self.config, self.clock(), "a")[:1] + frames(self.config, self.clock(), "b")[1:2]
        data += frames(self.config, self.clock(), "")[2:]
        stream.accept(self.store, self.config, data, self.clock())
        self.assertFalse(stream.process(self.store, "example", self.clock())["cases"])
        for source in self.config["sources"].values():
            source["zone"] = "common"
        data = frames(self.config, self.clock(), "c")
        stream.accept(self.store, self.config, data, self.clock())
        self.assertFalse(stream.process(self.store, "example", self.clock())["cases"])

    def test_contrasts_and_unseen_qualification(self):
        training = dataset("train")
        learned = policy.learn("example", training, OPERATIONS, 1, learner=policy.hyper.current(self.engine))
        self.assertEqual(learned["policy"]["clauses"], [sorted(FACTS)])
        self.assertEqual(learned["authors"], [policy.hyper.current(self.engine)[0]])
        self.assertEqual(policy.qualify(learned, dataset("other"))["after"]["detected"], 4)
        with self.assertRaises(model.Refused):
            policy.qualify(learned, training)
        training[-1]["facts"] = FACTS
        self.assertEqual(policy.learn("example", training, OPERATIONS, 1)["result"], "failed_holdout")
        with self.assertRaises(model.Refused):
            policy.qualify(learned, [dict(r, id="e" + r["id"], owner="x" + r["owner"]) for r in training])
        for t in ("database.shell", "backup.delete", "recovery.failover"):
            with self.assertRaises(model.Refused):
                model.check_policy(dict(learned["policy"], targets=[t]))


@unittest.skipUnless(release.signing_tool(), "OpenSSH signing support required")
class Signed(Isolated):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.keys = {role: Path(temp.name) / role for role in release.ROLES}
        for key in cls.keys.values():
            subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", key.as_posix()],
                           check=True, capture_output=True)
        cls.trust = {"tenant": "example", "canary": "pilot", "soak_seconds": 30, "keys": {
            role: " ".join(key.with_suffix(".pub").read_text().split()[:2]) for role, key in cls.keys.items()}}

    def setUp(self):
        super().setUp()
        self.outbox = Outbox(self.engine.home, self.engine.config, self.store, clock=self.clock)
        self.pilot = self.create("pilot")
        self.live = self.create("site")

    def create(self, name, store=None):
        config = {**ingress(name), **self.trust, "node": name, "targets": list(model.TARGETS)}
        return node.Node(store or self.memory(), config, self.clock)

    def reviewed(self, revision=1, prior=None, train=None, external=None):
        candidate = policy.learn("example", train or dataset("t"), OPERATIONS, revision, prior=prior)
        packet = release.validate(candidate, external or dataset("e"), self.trust, self.keys["validation"],
                                  self.clock(), prior)
        ticket = release.request(packet, self.trust, self.outbox, self.clock())
        with self.assertRaises(model.Refused):
            release.approve(packet, self.trust, self.outbox, ticket, self.keys["approval"], self.clock())
        self.assertTrue(self.outbox.decide(ticket, "approved", "operator"))
        result = Defender(self.engine, outbox=self.outbox).execute_approval(self.outbox.get(ticket))
        self.assertFalse(result["done"])
        return release.approve(packet, self.trust, self.outbox, ticket, self.keys["approval"], self.clock())

    def deploy(self, *, with_evidence=True):
        granted = self.reviewed()
        pilot = release.publish(granted, self.trust, self.keys["publication"], self.clock())
        self.pilot.install(pilot)
        self.pilot.probe(dataset("health"))
        self.clock.now += 31
        self.pilot.probe(dataset("health"))
        proof = self.pilot.attest(self.keys["witness"])
        artifact = release.publish(granted, self.trust, self.keys["publication"], self.clock(), proof)
        self.live.install(artifact)
        if with_evidence:
            self.alert(self.live)
        return artifact

    def alert(self, site):
        stream.accept(site.store, site.cfg, frames(site.cfg, self.clock()), self.clock())
        site.drain()

    def test_signatures_scope_soak_and_integrity(self):
        signed = self.reviewed()
        wrong = {**self.trust, "keys": dict(self.trust["keys"], witness=self.trust["keys"]["publication"])}
        with self.assertRaises(model.Refused):
            release.pins(wrong)
        with self.assertRaises(model.Refused):
            release.publish(signed, self.trust, self.keys["approval"], self.clock())
        artifact = release.publish(signed, self.trust, self.keys["publication"], self.clock())
        with self.assertRaises(model.Refused):
            self.live.install(artifact)
        bad = copy.deepcopy(artifact)
        bad["release"]["signed"]["validated"]["body"]["policy"]["ttl"] += 1
        with self.assertRaises(model.Refused):
            self.pilot.install(bad)
        self.pilot.install(artifact)
        with self.assertRaises(model.Refused):
            self.pilot.install(artifact)
        self.pilot.probe(dataset("fresh"))
        self.pilot.probe(dataset("fresh"))
        with self.assertRaises(model.Refused):
            self.pilot.attest(self.keys["witness"])
        self.clock.now += 31
        self.pilot.probe(dataset("fresh"))
        proof = self.pilot.attest(self.keys["witness"])
        self.clock.now += 301
        with self.assertRaises(model.Refused):
            release.publish(signed, self.trust, self.keys["publication"], self.clock(), proof)

    def test_offline_restart_expiry_ack_and_unrelated_users(self):
        bundle = self.deploy()
        site = self.create("site", self.live.store)
        request = {"target": "database.read", "actor": "alex"}
        self.assertEqual(site.check(request)["decision"], "deny")
        self.assertEqual(site.check(dict(request, actor="bob"))["decision"], "pass")
        self.assertEqual(site.check({"target": "host.execute", "asset": "work"})["decision"], "deny")
        self.assertEqual(site.check({"target": "vdi.session", "session": "one"})["decision"], "deny")
        with self.assertRaises(model.Refused):
            site.check({"target": "database.read", "asset": "work"})
        lease = site.check(request)["lease"]
        site.acknowledge(lease, "applied")
        with self.assertRaises(model.Refused):
            site.acknowledge(lease, "applied")
        self.clock.now += 120
        self.assertEqual(site.check(request)["decision"], "pass")
        self.assertFalse(site.pending())
        self.clock.now += release.LIFETIME
        with self.assertRaises(model.Refused):
            self.create("other").install(bundle)
        site = self.create("site", site.store)
        self.alert(site)
        self.assertEqual(site.check(request)["decision"], "deny")

    def test_local_rollback_and_non_replay_on_new_lineage(self):
        artifact = self.deploy()
        bad = dataset("health")
        bad[-1]["facts"] = FACTS
        self.assertTrue(self.live.probe(bad)["rolled_back"])
        self.assertIsNone(self.live.active)
        self.assertFalse(self.live.pending())
        with self.assertRaises(model.Refused):
            self.live.install(artifact)
        self.pilot.probe(dataset("health"), service_ok=False)
        self.pilot.install(release.publish(self.reviewed(2), self.trust, self.keys["publication"], self.clock()))
        self.assertEqual(self.pilot.status()["active"], 2)

    def test_immutable_backup_and_bound_one_use_recovery(self):
        request = {"actor": "operator", "asset": "vault", "target": "backup.restore"}
        for target in model.IMMUTABLE + model.RECOVERY:
            self.assertEqual(self.live.check(dict(request, target=target))["decision"], "deny")
        ticket = node.recovery_ticket(self.live.cfg, request, self.keys["recovery"], self.clock())
        with self.assertRaises(model.Refused):
            self.live.check(dict(request, asset="other"), ticket)
        with self.assertRaises(model.Refused):
            self.pilot.check(request, ticket)
        self.assertEqual(self.live.check(request, ticket)["decision"], "pass")
        with self.assertRaises(model.Refused):
            self.live.check(request, ticket)
        with self.assertRaises(model.Refused):
            node.recovery_ticket(self.live.cfg, request, self.keys["approval"], self.clock())

    def test_protected_sql_rechecks_open_connections_and_common_adapter(self):
        from dynamic_immunity.control import gates
        db = gates.guarded_database(self.live, ":memory:", "alex")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE work(n INTEGER)")
        db.execute("INSERT INTO work VALUES (1)")
        self.assertEqual(db.execute("SELECT n FROM work").fetchone()[0], 1)
        cursor = db.cursor()
        cursor.executemany("INSERT INTO work VALUES (?)", [(2,), (3,)])
        self.assertEqual(cursor.execute("SELECT count(*) FROM work").fetchone()[0], 3)
        self.deploy()
        with self.assertRaises(sqlite3.DatabaseError):
            db.execute("SELECT n FROM work").fetchall()
        with self.assertRaises(sqlite3.DatabaseError):
            db.execute("INSERT INTO work VALUES (2)")
        with self.assertRaises(sqlite3.DatabaseError):
            cursor.execute("SELECT count(*) FROM work")
        with self.assertRaises(sqlite3.DatabaseError):
            cursor.executemany("INSERT INTO work VALUES (?)", [(4,)])
        with self.assertRaises(sqlite3.DatabaseError):
            db.executescript("SELECT * FROM work;")
        for target in model.TARGETS:
            request = dict(actor="alex", target=target, session="one", asset="work")
            expected = "pass" if target in ("iam.session", "pam.session") else "deny"
            self.assertEqual(self.live.check(request)["decision"], expected, target)
        self.assertEqual(gates.gerrit(self.live, ["--refname", "main", "--uploader-username", "alex"])["decision"],
                         "deny")
        self.assertEqual(gates.gerrit(self.live, ["--uploader-username", "bob"])["decision"], "pass")
        self.clock.now += 121
        self.assertEqual(db.execute("SELECT n FROM work ORDER BY n").fetchall(), [(1,), (2,), (3,)])

    @unittest.skipUnless(os.environ.get("IMMUNITY_OPA") or shutil.which("opa"), "needs OPA v1")
    def test_local_opa_matches_live_python(self):
        from dynamic_immunity.control import gates
        self.clock.now = int(time.time()) - 40
        self.deploy()
        path = self.engine.home / "bundle.tar.gz"
        gates.opa(self.live, path)
        for target in ("database.read", "host.execute", "backup.delete", "gerrit.push"):
            for actor in ("alex", "bob"):
                request = {"target": target, "actor": actor, "asset": "work" if actor == "alex" else "other"}
                result = subprocess.run([os.environ.get("IMMUNITY_OPA") or "opa", "eval", "--bundle", str(path),
                                         "--stdin-input", "--format", "raw", "data.dynamic_immunity.deny"],
                                        input=model.canonical(gates.context(self.live, request)),
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), self.live.check(request)["decision"] == "deny")

    def proxy(self):
        import threading
        from dynamic_immunity.control import gates
        self.live.cfg["clients"] = {"DI_GATE": ["gerrit.push", "web.request", "agent.tool", "mcp.call"]}
        server = gates.server(self.live, 0)
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_authorizer_requires_client_scope_and_identity(self):
        from http.client import HTTPConnection
        port = self.proxy()
        def status(headers):
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", "/check", headers=headers)
                return conn.getresponse().status
            finally:
                conn.close()
        headers = {"X-DI-Actor": "alex", "X-DI-Target": "web.request", "X-DI-Key": os.environ["DI_GATE"]}
        self.assertEqual(status(headers), 204)
        for k, v in (("X-DI-Actor", ""), ("X-DI-Target", "cloud.read"), ("X-DI-Key", "x")):
            self.assertEqual(status({**headers, k: v}), 403)
        self.deploy()
        self.assertEqual(status(headers), 403)
        self.assertEqual(status({**headers, "X-DI-Actor": "bob"}), 204)

    def test_individual_inventory_enforces_offline_and_central_review_is_independent(self):
        from dynamic_immunity.adapters.claude_code import handle
        from dynamic_immunity.control import service
        from dynamic_immunity.onboarding import inventory

        self.deploy(with_evidence=False)
        observer, _ = make_engine()
        observer.clock = self.clock
        self.addCleanup(observer.store.close)
        root = observer.home.parent
        keys, systems = {}, []
        for name, source in self.live.cfg["sources"].items():
            source["key_env"] = keys[name] = "DI_SITE_" + name.upper()
            systems.append({"id": name, "source": {"file": name + ".json"}})
            (root / (name + ".json")).write_bytes(model.canonical({
                "event": "high", "time": int(self.clock()), "actor": "alex", "notes": "never transmitted"}))
        (root / "collector.json").write_bytes(model.canonical(dict(self.config, site_keys={"site": keys})))
        manifest = root / "systems.json"
        manifest.write_bytes(model.canonical({"tenant": "example", "systems": systems, "forward": "collector.json"}))
        tool = {"hook_event_name": "PreToolUse", "session_id": "session", "tool_name": "Read",
                "tool_input": {"file_path": "README.md"}}
        with patch.dict(os.environ, {k: secrets.token_hex() for k in keys.values()}):
            settings = {"key_env": "DI_GATE", "port": self.proxy(), "actor": "alex"}
            self.engine.config["agent"]["control_client"] = settings
            self.assertIsNone(handle(tool, self.engine))
            report = inventory.reconcile(observer, manifest)
            self.assertEqual(report["recent_gate_checks"], 0)
            self.assertEqual(sum(row["site_emitted"]["site"] for row in report["systems"]), 3)
            folder = observer.home / "connections"
            self.live.cfg["spool"] = str(folder / "site-site.jsonl")
            self.assertEqual(service.local_tick(self.live)["input"]["accepted"], 3)
            self.assertEqual(handle(tool, self.engine)["hookSpecificOutput"]["permissionDecision"], "deny")
            settings["actor"] = "bob"
            self.assertIsNone(handle(tool, self.engine))
            settings["actor"] = "alex"
        central = self.memory()
        cfg = dict(self.config, spool=str(folder / "central.jsonl"))
        del cfg["identity_env"]
        self.assertEqual(service.spool(central, cfg, self.clock())["accepted"], 3)
        self.assertEqual(len(stream.process(central, "example", self.clock())["cases"]), 1)
        self.assertFalse(stream.examples(central, "example"))
        self.clock.now += 120
        self.assertIsNone(handle(tool, self.engine))

    def test_signed_sidecar_hooks_for_agent_and_mcp(self):
        from dynamic_immunity.adapters.claude_code import handle
        from dynamic_immunity.adapters.mcp_proxy import McpGuard
        from dynamic_immunity.control import client
        config = {"key_env": "DI_GATE", "port": self.proxy(), "actor": "alex"}
        self.engine.config["agent"]["control_client"] = config
        event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Read",
                 "tool_input": {"file_path": "README.md"}}
        self.assertIsNone(handle(event, self.engine))
        self.assertFalse(client.permits(config, "database.read", actor="alex"))
        self.assertFalse(client.permits(dict(config, key_env="DI_ACTION"), "agent.tool", actor="alex"))
        self.deploy()
        self.assertEqual(handle(event, self.engine)["hookSpecificOutput"]["permissionDecision"], "deny")
        guard = McpGuard(self.engine, "example", session="agent")
        call = {"id": 1, "method": "tools/call", "params": {"name": "list", "arguments": {}}}
        self.assertFalse(guard.check_call(call)[0])
        config["actor"] = "bob"
        self.assertTrue(client.permits_tool(config, mcp=True))
        self.assertIsNone(handle(event, self.engine))
        config["actor"] = "alex"
        self.engine.config["mode"] = "observe"
        self.assertIsNone(handle(event, self.engine))

    @unittest.skipUnless(os.environ.get("IMMUNITY_NGINX") or shutil.which("nginx"), "needs nginx with auth_request")
    def test_nginx_observes_containment_and_expiry(self):
        from http.client import HTTPConnection
        from test_nginx import free_port, wait_for
        root = self.engine.home
        port, auth = free_port(), self.proxy()
        (root / "logs").mkdir(exist_ok=True)
        (root / "tmp").mkdir(exist_ok=True)
        (root / "ok").write_text("ordinary", encoding="ascii")
        config = """
        error_log logs/error.log;
        pid nginx.pid;
        events {}
        http {
          access_log off;
          client_body_temp_path tmp/body;
          proxy_temp_path tmp/proxy;
          fastcgi_temp_path tmp/fastcgi;
          uwsgi_temp_path tmp/uwsgi;
          scgi_temp_path tmp/scgi;
          server {
            listen 127.0.0.1:PORT;
            location = /ok { root "ROOT"; auth_request /guard; }
            location = /guard {
              internal;
              proxy_pass http://127.0.0.1:AUTH/check;
              proxy_pass_request_body off;
              proxy_pass_request_headers off;
              proxy_set_header Content-Length "";
              proxy_set_header X-DI-Target web.request;
              proxy_set_header X-DI-Actor alex;
              proxy_set_header X-DI-Key KEY;
            }
          }
        }
        """.replace("PORT", str(port)).replace("AUTH", str(auth)).replace("ROOT", str(root))
        (root / "nginx.conf").write_text(config.replace("KEY", os.environ["DI_GATE"]), encoding="utf-8")
        proc = subprocess.Popen([os.environ.get("IMMUNITY_NGINX") or "nginx", "-p", str(root),
                                 "-c", "nginx.conf", "-g", "daemon off;"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait, 5)
        self.addCleanup(proc.terminate)
        try:
            wait_for(port)
        except RuntimeError:
            proc.terminate()
            detail = proc.communicate(timeout=5)[1].decode("utf-8", "replace")
            self.fail(detail.replace(os.environ["DI_GATE"], "[redacted]")[:400])
        def status():
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", "/ok", headers={"X-DI-Actor": "different"})
                return conn.getresponse().status
            finally:
                conn.close()
        self.assertEqual(status(), 200)
        self.deploy()
        self.assertEqual(status(), 403)
        self.clock.now += 120
        self.assertEqual(status(), 200)

    @unittest.skipUnless(shutil.which("git") and os.name == "posix", "needs local POSIX git hook")
    def test_local_git_receive_hook(self):
        import shlex
        import sys
        root = self.engine.home
        dest = root / "remote.git"
        origin = root / "source"
        port = self.proxy()
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_TERMINAL_PROMPT="0", DI_TEST_PORT=str(port))
        for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY"):
            env.pop(key, None)

        def git(*args, cwd=root, check=True):
            return subprocess.run(["git", *args], cwd=cwd, capture_output=True, env=env, check=check, timeout=10)

        git("init", "--bare", str(dest))
        git("init", str(origin))
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty",
            "-m", "work", cwd=origin)
        program = root / "guard.py"
        program.write_text("""import http.client, os
conn = http.client.HTTPConnection("127.0.0.1", int(os.environ["DI_TEST_PORT"]), timeout=3)
conn.request("GET", "/check", headers={"X-DI-Actor": "alex", "X-DI-Target": "gerrit.push",
                                       "X-DI-Key": os.environ["DI_GATE"]})
raise SystemExit(0 if conn.getresponse().status == 204 else 1)
""", encoding="utf-8")
        hook = dest / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, str(program)]) + "\n", encoding="utf-8")
        hook.chmod(0o700)
        self.deploy()
        self.assertNotEqual(git("push", str(dest), "HEAD:refs/heads/main", cwd=origin, check=False).returncode, 0)
        self.assertFalse(git("for-each-ref", cwd=dest).stdout)
        self.clock.now += 120
        git("push", str(dest), "HEAD:refs/heads/main", cwd=origin)
        self.assertTrue(git("for-each-ref", cwd=dest).stdout)

    def test_watched_bundle_explicit_local_service_failure_and_rollback(self):
        from dynamic_immunity.control import service
        cfg, home = self.live.cfg, self.engine.home
        cfg.update(probe_path=home / "probes", health_path=home / "health", release_path=home / "release",
                   opa_path=home / "opa.tar.gz", bridge_path=home / "bridge", bridge_env="DI_ACTION")
        artifact = self.deploy()
        cfg["release_path"].write_bytes(model.canonical(artifact))
        cfg["probe_path"].write_bytes(model.canonical(dataset("check")))
        for i, ok in enumerate((True, True, False)):
            self.clock.now += 31
            cfg["health_path"].write_bytes(model.canonical({"ok": ok, "at": int(self.clock()), "node": "site",
                                                            "revision": 1}))
            status = service.local_tick(self.live)
            self.assertFalse(status["errors"])
            self.assertEqual(bool(status["probe"]["rolled_back"]), not ok)
            self.assertEqual(status["healthy"], i == 1)
            self.assertEqual(bool(status["bridge"]["leases"]), ok)
            self.assertEqual(bool(status["opa"]["leases"]), ok)
        self.assertEqual(service.local_tick(self.live)["errors"], ["install"])
        self.assertEqual(self.live.status()["rollback"], 1)

    def test_site_preflight_and_missing_local_probes_cannot_authorize_fleet(self):
        from dynamic_immunity.control import service
        bundle = self.deploy()
        other = self.create("new-site")
        path = self.engine.home / "probe.json"
        artifact = self.engine.home / "artifact.json"
        artifact.write_bytes(model.canonical(bundle))
        other.cfg.update(release_path=artifact, probe_path=path)
        bad = dataset("local")
        bad[-1]["facts"] = FACTS
        path.write_bytes(model.canonical(bad))
        self.assertIn("install", service.local_tick(other)["errors"])
        self.assertIsNone(other.active)
        path.write_bytes(model.canonical(dataset("local")))
        self.assertEqual(service.local_tick(other)["active"], 1)
        path.unlink()
        self.clock.now += 31
        self.assertEqual(service.local_tick(other)["rollback"], 1)
        self.assertEqual(other.history()[0]["kind"], "rollback")

    def test_subject_budget_and_observation_clock_are_site_owned(self):
        artifact = self.deploy()
        other = self.create("limited")
        other.cfg["max_subjects"] = 1
        other.install(artifact)
        self.clock.now += 40
        other.probe(dataset("late"))
        self.assertFalse(other.probe(dataset("late"))["status"]["healthy"])
        stream.accept(other.store, other.cfg, frames(other.cfg, self.clock()), self.clock())
        self.assertGreater(other.drain()["over_budget"], 0)
        self.assertEqual(len({a["subject"] for a in other.pending()}), 1)
        self.assertIn("budget_exceeded", [r["kind"] for r in other.history()])

    def test_vendor_bridge_receipts_budget_and_withdrawal(self):
        from dynamic_immunity.control import bridge, gates, service
        self.deploy()
        self.live.cfg["bridge_env"] = "DI_ACTION"
        config = {"tenant": "example", "node": "site", "bridge_env": "DI_ACTION", "identity_env": "DI_IDENTITY",
                  "targets": ["host.egress", "vdi.session", "network.connect", "database.export"],
                  "inventory": {"actor": {"alex": "local-account"}, "asset": {"work": "local-device"},
                                "session": {"one": "local-session"}}}
        path = self.engine.home / "actions"
        gates.export_actions(self.live, path)
        data = service.read(path)
        store = self.memory()
        calls = []
        def apply(actions):
            calls.append(actions)
            return True
        for invalid in (dict(config, node="pilot"), dict(config, max_actions=1),
                        dict(config, targets=["backup.delete"]), dict(config, inventory={})):
            with self.assertRaises(model.Refused):
                bridge.reconcile(store, invalid, data, self.clock(), apply)
        with self.assertRaises(model.Refused):
            bridge.reconcile(store, config, data, self.clock() + 30, apply)
        altered = copy.deepcopy(data)
        altered["data"]["leases"].clear()
        with self.assertRaises(model.Refused):
            bridge.reconcile(store, config, altered, self.clock(), apply)
        self.assertFalse(calls)
        with self.assertRaises(model.Refused):
            bridge.reconcile(store, config, data, self.clock(), lambda _: False)
        result = bridge.reconcile(store, config, data, self.clock(), apply)
        self.assertEqual(len(result["applied"]), 4)
        self.assertEqual({a["handle"] for a in calls[0]}, {"local-account", "local-device", "local-session"})
        with self.assertRaises(model.Refused):
            bridge.reconcile(store, config, data, self.clock(), apply)
        self.live.probe(dataset("service"), service_ok=False)
        gates.export_actions(self.live, path)
        bridge.reconcile(store, config, service.read(path), self.clock(), apply)
        self.assertEqual(calls[-1], [])

    def test_second_release_rolls_back_to_last_healthy_and_does_not_cascade(self):
        self.deploy()
        prior = self.pilot.active
        other = ["database.bulk", "iam.risk", "pam.privilege"]
        train = dataset("t1") + dataset("t2", other)
        external = dataset("e1") + dataset("e2", other)
        signed = self.reviewed(2, prior, train, external)
        self.pilot.install(release.publish(signed, self.trust, self.keys["publication"], self.clock()))
        self.alert(self.pilot)
        self.assertEqual(self.pilot.status()["active"], 2)
        with self.assertRaises(model.Refused):
            self.pilot.probe(dataset("partial"))
        self.pilot.probe(external, service_ok=False)
        self.assertEqual(self.pilot.active, prior)
        with self.assertRaises(model.Refused):
            self.pilot.probe(external, service_ok=False)
        self.assertEqual(self.pilot.check({"target": "database.read", "actor": "alex"})["decision"], "deny")
        self.assertEqual(self.pilot.status()["high"], 2)


class Adapters(Isolated):
    def test_field_maps_survive_normal_vendor_envelopes(self):
        ts = "2025-03-21T01:02:03.123456789+0000"
        aws = {"eventTime": ts, "eventName": "flag", "userIdentity": {"arn": "person"}}
        generic = {"event": "flag", "time": ts, "actor": "person"}
        fixtures = {
            "falco": ("host.process", {"rule": "flag", "time": ts, "output_fields": {"user.name": "person"}}),
            "tetragon": ("host.syscall", {"process_kprobe": {"policy_name": "flag"}, "node_name": "pc", "time": ts}),
            "suricata": ("network.alert", {"timestamp": ts, "alert": {"signature_id": 7}, "flow_id": 77}),
            "gerrit": ("gerrit.merge", {"type": "change-merged", "submitter": {"username": "person"},
                                        "eventCreatedOn": 12345}),
            "jenkins": ("jenkins.deploy", {"event": "flag", "timestamp": ts, "user": "person"}),
            "jenkins-build": ("jenkins.build", {"number": 2, "result": "flag", "timestamp": 12345000,
                                                 "actions": [{"causes": [{"_class": "hudson.model.Cause$UserIdCause",
                                                                          "userId": "person"}]}]}),
            "gerrit-commit": ("gerrit.ref", {"commit": "a" * 40, "committer": {"date": "2025-01-01 12:00:00"}}),
            "keycloak": ("iam.risk", {"realmId": "one", "userId": "person", "type": "flag", "time": 12345000}),
            "winlog": ("host.file", {"@timestamp": ts, "winlog": {"event_id": 7, "computer_name": "pc"}}),
            "journal": ("host.process", {"__REALTIME_TIMESTAMP": "1700000000123456", "SYSLOG_IDENTIFIER": "flag",
                                         "_MACHINE_ID": "node"}),
            "kubernetes": ("cloud.policy", {"apiVersion": "audit.k8s.io/v1", "verb": "flag",
                                            "stageTimestamp": ts, "user": {"username": "person"}}),
            "aws-drs": ("recovery.change", dict(aws, eventSource="drs.amazonaws.com")),
            "vault-audit": ("pam.privilege", {"type": "request", "time": ts,
                                               "request": {"id": "step", "operation": "flag"}}),
            "restic": ("backup.access", {"time": ts, "id": "a" * 64, "short_id": "a" * 8, "paths": ["/app"]}),
            "nginx-http": ("web.anomaly", {"time_iso8601": ts, "http_status": "flag", "request_id": "req"}),
            "nginx-stream": ("network.alert", {"time_iso8601": ts, "stream_status": "flag", "connection": 1}),
            "qmp": ("virtualization.configuration", {"timestamp": {"seconds": 12345, "microseconds": 1},
                                                       "event": "flag", "instance": "vm"}),
            "qmp-vnc": ("vdi.new_session", {"timestamp": {"seconds": 12345, "microseconds": 1},
                                            "event": "VNC_CONNECTED", "instance": "vm"}),
            "avd": ("vdi.risk", {"State": "flag", "TimeGenerated": ts, "UserName": "person"}),
            "vsphere": ("virtualization.console", {"eventTypeId": "flag", "createdTime": ts, "userName": "person"}),
            "cloudtrail": ("cloud.policy", aws),
            "aws-iam": ("iam.privilege", dict(aws, eventSource="iam.amazonaws.com")),
            "aws-backup": ("backup.delete", dict(aws, eventSource="backup.amazonaws.com")),
            "postgresql": ("database.admin", {"command_tag": "flag", "timestamp": "2025-01-01 12:00:00.100 UTC",
                                              "user": "person"}),
            "pgaudit": ("database.sensitive", {"message": "AUDIT: SESSION,1,1,READ,SELECT,TABLE,work,sensitive",
                                               "timestamp": ts, "user": "person"}),
            "modsecurity": ("web.anomaly", dict(generic, transaction={"messages": [{"details": {"ruleId": "7"}}]})),
            "ocsf": ("pam.risk", {"time": 12345000, "class_uid": 7, "actor": {"user": {"uid": "person"}}}),
            "json": ("service.bulk", generic)}
        self.assertEqual(set(fixtures), set(adapters.FORMATS))
        for fmt, (fact, row) in fixtures.items():
            with self.subTest(fmt=fmt):
                src = dict(domain=fact.partition(".")[0], format=fmt, zone="team", key_env="DI_SOURCE_0",
                           map=dict.fromkeys(["flag", "7", "change-merged", "SELECT", "commit",
                                              "snapshot", "VNC_CONNECTED"], fact))
                cfg = dict(self.config, sources={"sensor": src})
                event = adapters.normalize(cfg, "sensor", row)
                self.assertEqual(event["fact"], fact)
                self.assertNotIn("person", json.dumps(event))
                self.assertNotIn("SESSION,", json.dumps(event))
                self.assertEqual(adapters.verify(cfg, adapters.seal(cfg, event), event["time"]), event)
                if fmt in adapters.MILLISECONDS:
                    self.assertEqual(event["time"], 12345)
                self.assertIsNone(adapters.normalize(cfg, "sensor", {}))

    def test_durable_cursor_rotation_partial_records_oversized_line_and_recovery(self):
        from dynamic_immunity.control import service
        path = self.engine.home / "spool"
        config = dict(self.config, spool=path)
        encoded = [model.canonical(d) + b"\n" for d in frames(config, self.clock())]
        path.write_bytes(b"junk\n" + b"X" * 70000 + b"\n" + encoded[0] + encoded[1][:40])
        first = service.spool(self.store, config, self.clock())
        self.assertEqual(first, {"accepted": 1, "rejected": 2, "duplicates": 0})
        with path.open("ab") as file:
            file.write(encoded[1][40:])
        self.assertEqual(service.spool(self.store, config, self.clock())["accepted"], 1)
        self.assertEqual(service.spool(self.store, config, self.clock())["duplicates"], 0)
        path.rename(path.with_suffix(".old"))
        path.write_bytes(b"".join(encoded))
        self.assertEqual(service.spool(self.store, config, self.clock()), {"accepted": 1, "rejected": 0, "duplicates": 2})
        path.write_bytes(encoded[-1])
        self.assertEqual(service.spool(self.store, config, self.clock())["duplicates"], 1)
        self.assertEqual(len(stream.process(self.store, "example", self.clock())["cases"]), 1)

    def test_defender_automatically_learns_only_after_adjudication(self):
        from dynamic_immunity.control import service
        from unittest.mock import Mock
        outbox = Mock()
        self.engine.config["control"] = dict(self.config, enabled=True)
        worker = Defender(self.engine, outbox=outbox)
        worker.setup()
        self.assertIn("control", {row["name"] for row in worker.inbox.timers()})
        empty = worker._handle("control", {})
        self.assertEqual(empty["research"]["result"], "waiting_for_labels")
        self.assertEqual(empty["exercise"]["source"], "synthetic")
        self.assertIsNone(self.store.get("control_candidate"))
        self.assertFalse(stream.examples(self.store, "example"))
        for n, row in enumerate(dataset("worker")):
            self.clock.now += 1
            data = frames(self.config, self.clock(), "owner" + str(n), row["facts"])
            stream.accept(self.store, self.config, data, self.clock())
            case, = worker._handle("control", {})["cases"]
            service.adjudicate(self.engine, self.config, case, row["label"])
        report = worker._handle("control", {})
        self.assertEqual(self.store.get("control_candidate")["policy"]["clauses"], [sorted(FACTS)])
        self.assertIn(report["research"]["result"], ("unchanged", "candidate"))
        self.assertIsNone(self.store.get("control_slot"))
        self.assertTrue(outbox.notify.called)
        self.assertEqual(worker._handle("control", {})["research"]["result"], "unchanged")
        self.assertEqual(len(self.store.get("control_exercises")), 1)
        self.assertEqual(len(self.store._all("SELECT * FROM defense_outcomes WHERE family='enterprise'"
                                              " AND kind='incident'")), 4)
        self.engine.config["control"]["enabled"] = False
        worker = Defender(self.engine)
        worker.setup()
        self.assertNotIn("control", {row["name"] for row in worker.inbox.timers()})

    def test_enterprise_arena_reproducible_and_incomplete_observations_visible(self):
        from dynamic_immunity.control import arena
        result = arena.evaluate(5)
        self.assertEqual(result, arena.evaluate(5))
        self.assertGreater(result["evolved"]["contained"], arena.evaluate(5, 1)["evolved"]["contained"])
        self.assertGreater(result["evolved"]["incidents"], result["evolved"]["detected"])
        self.assertLess(result["evolved"]["mean_affected_systems"], result["baseline"]["mean_affected_systems"])
        self.assertEqual(result["evolved"]["interruptions"], 0)
        self.assertEqual(set(result["domains"]), set(model.OPERATIONS) - {"service"})
        self.assertEqual(result["episodes"], 288)
        self.assertIsNone(self.store.get("control_candidate"))
