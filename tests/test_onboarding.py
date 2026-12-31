"""Registration from native and previously unseen products with disjoint operator-owned examples."""
import copy
import json
import os
import secrets
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401 - unittest module cleanup

from dynamic_immunity.control import adapters, arena, client, gates, model, node, release, stream
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import OpenAICompatible
from dynamic_immunity.demo.onboarding import SPEC, paired, panel, product_spec, record
from dynamic_immunity.immune import hyper
from dynamic_immunity.immune.program import Invalid, Program
from dynamic_immunity.onboarding import adapter, discovery, learning, setup, site, trial, workflow
from dynamic_immunity.outbox import Outbox


def native_sample(tag="audit"):
    result = []
    for i in range(10):
        who = f"{tag}-{i}"
        op = "push" if i % 2 else "merge"
        value = {"type": "ref-updated" if i % 2 else "change-merged", "submitter": {"username": who},
                 "eventCreatedOn": 1200000 + i, "message": "private text"}
        result.append({"id": who, "actor": who, "target": "gerrit." + op, "time": 1200000 + i,
                       "event": value, "label": "normal"})
    return result


class Discovery(unittest.TestCase):
    def test_builtin_selection_requires_unambiguous_product_marker(self):
        items = [{"details": {"ruleId": "100"}}]
        record = {"time": 1700000000, "actor": "alice", "transaction": {"messages": items}}
        self.assertEqual(discovery.discover([record])["source_type"], "modsecurity")
        items.append({"details": {"ruleId": "101"}})
        self.assertEqual(discovery.discover([record])["source_type"], "custom")
        self.assertEqual(adapters.extract({"format": "modsecurity", "map": {"101": "web.anomaly"}},
                                          record)[0], "101")

    def test_native_format_and_openapi_are_evidence_not_authority(self):
        records = [r["event"] for r in native_sample()]
        self.assertEqual(discovery.discover(records)["source_type"], "gerrit")
        status = discovery.discover([r["event"] for r in panel("s")], SPEC["openapi"])
        self.assertEqual(status["source_type"], "custom")
        self.assertEqual(status["declared_methods"], {"get": 1, "post": 2})
        self.assertEqual(status["possible_targets"], sorted(SPEC["targets"]))
        self.assertEqual(status["veto_targets"], [])
        contract = {"tenant": "test", "system": "review", "targets": ["gerrit.push", "gerrit.merge"]}
        provider = Mock()
        result, calls = trial.inspect_candidate(contract, native_sample(), provider=provider)
        self.assertEqual(calls, 0)
        provider.complete.assert_not_called()
        rule = result["policy"]
        self.assertEqual(rule["mapping"]["format"], "gerrit")
        self.assertEqual(rule["mode"], "observe")
        self.assertNotIn("private text", json.dumps(rule))
        self.assertTrue(trial.good(arena.replay_adapter(rule, native_sample("external"))))

    def test_program_validation_and_fuel(self):
        for source in ("import os", "return list(fields)", "return [fields.__class__]",
                       "return [1, 2]", "return [True]", "return [987]", "while True:\n        pass"):
            with self.subTest(source=source), self.assertRaises(Invalid):
                Program("def adapt(fields):\n    " + source, "adapt").run([1], fuel=512)

    def test_program_generated_from_only_integer_examples(self):
        rows = panel("employee")
        for r in rows:
            r["event"]["message"] = "untrusted text never sent"
            r["event"]["username"] = r["actor"]
        spec = dict(SPEC, actor="/trace/0/member")
        local, _ = adapter.fit(spec, rows)
        writer = Mock(name="adapter")
        writer.name = "openai"
        writer.complete.side_effect = ['{"code":"def adapt(fields): return [0]"}',
                                       json.dumps({"code": local["code"]})]
        policy, calls = trial.inspect_candidate(spec, rows, provider=writer)
        self.assertEqual(calls, 2)
        self.assertEqual(policy["policy"]["mapping"]["author"], "openai")
        for call in writer.complete.call_args_list:
            prompt = call.args[1]
            for secret in ("employee", "synthetic", "pathway", "untrusted", "service.", "ledger",
                           "approved", "/trace", str(rows[0]["time"]), "member"):
                self.assertNotIn(secret, prompt)
            self.assertEqual(call.kwargs["role"], "adapter")
        for secret in ("member-employee", "synthetic-only", "untrusted text", "approved"):
            self.assertNotIn(secret, json.dumps(policy))

    def test_wrong_or_unavailable_model_cannot_silently_pass_as_ai(self):
        writer = Mock()
        writer.name = "openai"
        for raw in ('{}', '{"code":"def adapt(fields): return [3]"}', '{"code":null}',
                    '{"code":"def adapt(fields): return [1]","extra":"shell"}',
                    '{"code":"def adapt(fields): return [1]","code":"other"}'):
            writer.complete.return_value = raw
            with self.assertRaises(Invalid):
                adapter.fit(SPEC, panel("a"), writer, attempts=1)

    def test_reject_spurious_inputs_and_ambiguous_principals(self):
        rows = panel("training")
        for row in rows:
            row["event"]["other"] = row["actor"]
        with self.assertRaisesRegex(model.Refused, "unique actor"):
            adapter.fit(SPEC, rows)
        for bad in (dict(SPEC, fields=["/secret"]), dict(SPEC, targets=["backup.delete"]),
                    dict(SPEC, fields=["/label"]), dict(SPEC, fields=["/a/../x"]),
                    dict(SPEC, targets=["service.write", "host.execute"]), dict(SPEC, fields=["/token"]),
                    dict(SPEC, mode="admin"), dict(SPEC, url="private")):
            with self.assertRaises(model.Refused):
                discovery.contract(bad)

    def test_novelty_is_not_a_deny_and_audit_does_not_veto(self):
        now = 1700000000
        gate = trial.inspect_candidate(SPEC, panel("initial"))[0]["policy"]
        monitor = trial.inspect_candidate(dict(SPEC, mode="observe"), panel("initial"))[0]["policy"]
        fresh = record("member", now, "export", bulk=True, expired=True)
        ordinary = learning.evaluate(gate, fresh, "member", "service.export", now)
        self.assertTrue(ordinary["novel"])
        self.assertEqual(ordinary["decision"], "pass")
        abnormal = record("member", now, "export", broad=True, manual=True)
        result = learning.evaluate(monitor, abnormal, "member", "service.export", now)
        self.assertTrue(result["would_deny"])
        self.assertEqual(result["decision"], "pass")
        for who, op, moment in (("wrong", "export", now), ("member", "read", now), ("member", "export", now + 10)):
            with self.assertRaises(model.Refused):
                learning.evaluate(gate, abnormal, who, "service." + op, moment)

    def test_normal_only_and_temporal_holdout(self):
        normal = [r for r in panel("a") if r["label"] == "normal"]
        policy = trial.inspect_candidate(SPEC, normal)[0]["policy"]
        self.assertTrue(policy["normal"])
        self.assertFalse(any(policy["rules"].values()))
        rows = panel("b")
        last = [r for r in rows if r["label"] == "incident"][-1]
        last["event"]["scope"] = "own"
        with self.assertRaises(trial.HeldOutFailure):
            trial.inspect_candidate(SPEC, rows)
        with self.assertRaises(model.Refused):
            trial.inspect_candidate(SPEC, normal + [normal[-1]])

    def test_no_rule_removal_and_independent_gain(self):
        current = trial.inspect_candidate(SPEC, panel("a"))[0]["policy"]
        proposed = trial.inspect_candidate(SPEC, panel("a", 2), prior=current, revision=2)[0]["policy"]
        challenge = panel("external", 2)
        self.assertEqual(arena.replay_adapter(current, challenge)["missed"], 12)
        self.assertEqual(arena.replay_adapter(proposed, challenge)["missed"], 0)
        self.assertTrue(trial.good(arena.replay_adapter(proposed, challenge)))
        proposed["rules"]["service.export"].clear()
        with self.assertRaisesRegex(model.Refused, "cannot remove"):
            learning.follows(proposed, current, discovery.contract(SPEC))

    def test_archived_real_provider_program_replays_offline(self):
        for scenario in ("onboarding", "onboarding-upgrade"):
            with self.subTest(scenario=scenario):
                self.replay(scenario)

    def replay(self, scenario):
        data = json.loads((Path(__file__).resolve().parents[1] /
                           f"benchmarks/results/{scenario}.json").read_text(encoding="utf-8"))
        author = Mock()
        author.name = "openai"
        engine, _ = make_engine()
        self.addCleanup(engine.store.close)
        prior = None
        for generation, row in enumerate(data["rounds"], 1):
            author.complete.return_value = json.dumps({"code": row.get("program") or data["program"]})
            development = panel("development", generation, schema_change=data.get("schema_change", False))
            review = panel("review", generation, schema_change=data.get("schema_change", False))
            candidate, calls = trial.inspect_candidate(SPEC, development, hyper.current(engine), author, prior, generation)
            if prior:
                self.assertEqual(row["independent_before"], arena.replay_adapter(prior, review))
            prior = candidate["policy"]
            self.assertEqual(row["model_calls"], calls)
            self.assertEqual(model.digest(prior["mapping"]), row["adapter"])
            self.assertEqual(row["holdout"], candidate["holdout"])
            self.assertEqual(row["independent_after"], arena.replay_adapter(prior, review))


@unittest.skipUnless(release.signing_tool(), "needs OpenSSH")
class Enrollment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.keys = {role: Path(temp.name) / role for role in release.ROLES}
        pins = {}
        for role, path in cls.keys.items():
            subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", path.as_posix()],
                           check=True, capture_output=True)
            pins[role] = " ".join(path.with_suffix(".pub").read_text().split()[:2])
        cls.trust = {"tenant": "lab", "canary": "trial", "keys": pins, "soak_seconds": 30}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "setup"
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in (
            "DI_PANEL_KEY", "DI_SITE_CLIENT", "DI_PILOT_CLIENT", "DI_SENSOR", "DI_IDENTITY")})
        env.start()
        self.addCleanup(env.stop)
        self.intent = {"spec": SPEC, "trust": self.trust, "node": "office"}
        setup.prepare(self.intent, self.path)
        self.configs, self.roles = {}, {}
        self.engines = []
        for role in workflow.ROLES:
            config = workflow.config_at(self.path / (role + ".json"))
            if "key" in config:
                config["key"] = str(self.keys[Path(config["key"]).stem])
            self.configs[role] = config
            engine, clock = make_engine()
            self.addCleanup(engine.store.close)
            self.engines.append(engine)
            self.roles[role] = workflow.Worker(engine, config,
                Outbox(engine.home, engine.config, engine.store, clock=clock))
        self.populate(1)

    def populate(self, generation):
        for name in ("training", "review", "pilot-cases", "site-cases"):
            self.write(name + ".json", panel(name, generation))

    def write(self, filename, obj):
        gates.atomic_write(self.path / filename, model.canonical(obj))

    def advance(self, seconds=31):
        for e in self.engines:
            e.clock.now += seconds

    def tick(self, role):
        return self.roles[role].tick()

    def heartbeat(self, role, revision=1, ok=True):
        node = self.configs[role]["node"]
        self.write(role + "-health.json", {"node": node, "system": "ledger", "ok": ok,
                                           "revision": revision, "at": int(self.roles[role].clock())})
        return self.tick(role)

    def submit(self):
        draft = self.tick("designer")
        self.assertEqual(draft["stage"], "candidate")
        self.assertEqual(self.tick("validator")["stage"], "validated")
        ticket = self.tick("approver")["ticket"]
        self.assertEqual(ticket, self.tick("approver")["ticket"])
        return ticket

    def approve(self, identifier):
        reviewer = self.roles["approver"]
        self.assertTrue(reviewer.outbox.decide(identifier, "approved", "operator"))
        reviewer.sign(identifier, self.keys["approval"])
        self.assertEqual(self.tick("publisher")["stage"], "pilot_published")

    def deploy(self, revision=1):
        self.approve(self.submit())
        self.assertEqual(self.tick("pilot")["active"], revision)
        self.assertFalse(self.heartbeat("pilot", revision)["healthy"])
        self.advance()
        self.assertTrue(self.heartbeat("pilot", revision)["healthy"])
        self.assertEqual(self.tick("publisher")["stage"], "fleet_published")
        self.assertEqual(self.tick("site")["active"], revision)
        self.heartbeat("site", revision)
        self.advance()
        self.assertTrue(self.heartbeat("site", revision)["healthy"])

    def test_requires_independent_approval_and_pilot(self):
        ticket = self.submit()
        reviewer = self.roles["approver"]
        with self.assertRaises(model.Refused):
            reviewer.sign(ticket, self.keys["approval"])
        self.assertIsNone(self.tick("site")["active"])
        self.approve(ticket)
        self.assertEqual(self.tick("publisher")["stage"], "awaiting_pilot")
        self.assertIsNone(self.tick("site")["active"])
        self.assertFalse(self.heartbeat("pilot")["healthy"])
        self.assertEqual(self.heartbeat("pilot")["stage"], "same_health")
        self.advance(15)
        self.assertFalse(self.heartbeat("pilot")["healthy"])
        self.advance(16)
        self.assertTrue(self.heartbeat("pilot")["healthy"])
        self.assertEqual(self.heartbeat("pilot", ok=False)["stage"], "rollback")
        self.assertEqual(self.tick("publisher")["stage"], "awaiting_pilot")
        self.assertIsNone(self.tick("site")["active"])

    def use_api(self):
        for role, worker in self.roles.items():
            cfg = dict(self.configs[role], spec=product_spec())
            self.roles[role] = workflow.Worker(worker.engine, cfg, worker.outbox)
        for name in ("training", "review", "pilot-cases", "site-cases"):
            self.write(name + ".json", paired(name))

    def test_precall_binding_requires_active_signed_policy_and_fresh_identity(self):
        self.use_api()
        worker = self.roles["site"]
        endpoint = site.Endpoint(worker)
        row = next(row for row in paired("external")
                   if row["target"] == "service.export" and row["label"] == "normal")
        request = {k: worker.profile[k] for k in ("tenant", "system", "contract")}
        request.update(row["request"], actor="member", target=row["target"], at=int(worker.clock()))
        with self.assertRaises(model.Refused):
            endpoint.check(request)
        self.deploy()
        request["at"] = int(worker.clock())
        self.assertEqual(endpoint.check(request)["decision"], "pass")
        observed = endpoint.telemetry()
        self.assertEqual(observed["observations"]["target_at"], {"service.export": int(worker.clock())})
        self.assertEqual(set(observed["targets"]), set(SPEC["targets"]))
        for change in ({"contract": "other"}, {"system": "other"}, {"tenant": "other"}, {"target": "service.read"},
                       {"operation": "writeEntry"}, {"actor": ""}, {"at": int(worker.clock()) - 6}):
            with self.assertRaises(model.Refused):
                endpoint.check({**request, **change})
        request["body"]["report"].update(range="wide", approval="manual")
        self.assertEqual(endpoint.check(request)["decision"], "deny")
        request["body"] = {}
        self.assertTrue(endpoint.check(request)["schema_drift"])
        self.assertEqual(self.heartbeat("site", ok=False)["stage"], "rollback")
        with self.assertRaises(model.Refused):
            endpoint.check(request)

    def test_validator_derives_projected_fields_and_rejects_changed_binding(self):
        self.use_api()
        self.tick("designer")
        work = self.roles["designer"]
        candidate = work._read("candidate")
        projection = candidate["policy"]["projection"]["exportReport"]
        projection["code"] = "def project(fields):\n    return [fields[1], fields[0]]"
        work._write("candidate", candidate)
        with self.assertRaisesRegex(model.Refused, "unverified request projection"):
            self.tick("validator")
        self.assertIsNone(work._read("validated"))

    def test_independent_panels_and_anti_tamper(self):
        designer = self.roles["designer"]
        self.tick("designer")
        self.write("review.json", panel("training"))
        with self.assertRaisesRegex(model.Refused, "overlaps"):
            self.tick("validator")
        self.populate(1)
        packet = designer._read("candidate")
        packet["policy"]["normal"] = {}
        designer._write("candidate", packet)
        with self.assertRaises(model.Refused):
            self.tick("validator")

    def test_wrong_authority_replay_and_service_failure(self):
        self.deploy()
        worker = self.roles["site"]
        bundle = worker._read("fleet")
        with self.assertRaises(model.Refused):
            release.verify_release(bundle, self.trust, worker.clock())
        with self.assertRaises(model.Refused):
            node.Node(worker.store, worker.guard.cfg, worker.clock)
        with self.assertRaises(model.Refused):
            worker.guard.install(bundle, panel("new"))
        forged = copy.deepcopy(bundle)
        forged["release"]["signed"]["validated"]["body"]["policy"]["mapping"]["code"] = "def adapt(fields): return [3]"
        with self.assertRaises(model.Refused):
            release.verify_release(forged, worker.trust, worker.clock())
        self.advance()
        result = self.tick("site")
        self.assertEqual(result["stage"], "rollback")
        self.assertIsNone(result["active"])
        self.assertIsNone(self.tick("site")["active"])

    def test_real_site_restart_second_generation_and_rollback(self):
        self.deploy()
        worker = self.roles["site"]
        self.populate(2)
        self.deploy(2)
        guard = site.Guard(worker.store, workflow.site_config(self.configs["site"]),
                           worker.clock)
        def decision(**attrs):
            event = record("operator", int(worker.clock()), "export", **attrs)
            return guard.check(event, actor="operator", target="service.export")["decision"]
        self.assertEqual(decision(bulk=True, expired=True), "deny")
        self.assertEqual(decision(broad=True, manual=True), "deny")
        self.assertEqual(decision(), "pass")
        self.assertEqual(self.heartbeat("site", 2, ok=False)["stage"], "rollback")
        self.assertEqual(decision(bulk=True, expired=True), "pass")
        self.assertEqual(decision(broad=True, manual=True), "deny")
        self.assertEqual(guard.status()["high"], 2)
        self.assertEqual(guard.status()["active"], 1)
        self.assertEqual(self.tick("site")["active"], 1)

    def test_prestaged_probes_cannot_displace_active_monitoring(self):
        self.deploy()
        self.populate(2)
        for role in ("pilot", "site"):
            self.write(role + "-cases.json", {"1": panel(role), "2": panel(role, 2)})
            self.advance(1)
            self.assertEqual(self.heartbeat(role)["stage"], "healthy")
        self.deploy(2)
        self.write("site-cases.json", {"1": panel("site")})
        self.assertEqual(self.heartbeat("site", 2)["stage"], "rollback")

    def test_missing_rule_input_is_distinct_from_an_unseen_workflow(self):
        self.deploy()
        guard = self.roles["site"].guard
        event = record("employee", int(guard.clock()), "export", manual=True)
        params = {"actor": "employee", "target": "service.export"}
        event["volume"] = "unseen"
        self.assertEqual(guard.check(event, **params)["decision"], "pass")
        del event["scope"]
        blocked = guard.check(event, **params)
        self.assertEqual(blocked["decision"], "deny")
        self.assertTrue(blocked["schema_drift"])
        self.assertFalse(blocked["would_deny"])
        self.assertEqual(guard.status()["observations"]["drift"], 2)

    def test_existing_control_plane_ingests_signed_projection_without_raw_record(self):
        self.deploy()
        guard = self.roles["site"].guard
        config = {"identity_env": "DI_IDENTITY", "tenant": "lab", "audience": "central",
                  "sources": {"ledger": {"format": "json", "domain": "service", "zone": "finance",
                                          "key_env": "DI_SENSOR", "map": {"service.export": "service.bulk"}}}}
        now = int(guard.clock())
        args = {"source": "ledger", "destination": config, "actor": "person", "target": "service.export"}
        self.assertIsNone(guard.evidence(record("person", now, "export"), **args))
        frame = guard.evidence(record("person", now, "export", True, True), **args)
        self.assertEqual(adapters.verify(config, frame, now)["fact"], "service.bulk")
        self.assertFalse(any(token in json.dumps(frame) for token in ("secret", "person", "manual")))
        store = self.roles["designer"].store
        self.assertEqual(stream.accept(store, config, [frame], now)["accepted"], 1)
        self.assertEqual(stream.accept(store, config, [frame], now)["duplicates"], 1)
        with self.assertRaises(model.Refused):
            adapters.verify(dict(config, audience="wrong"), frame, now)

    def test_real_http_adapter_requires_authenticated_binding(self):
        self.deploy()
        worker = self.roles["site"]
        service = gates.server(site.Endpoint(worker), 0, signed_only=True)
        thread = threading.Thread(target=service.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(service.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(service.shutdown)
        cfg = {"port": service.server_port, "tenant": "lab", "system": "ledger", "key_env": "DI_SITE_CLIENT"}
        at = int(worker.clock())
        args = {"actor": "user", "target": "service.export"}
        ordinary = record("user", at, "export")
        self.assertTrue(client.permits_record(cfg, ordinary, **args))
        self.assertEqual(worker.guard.status()["observations"]["target_at"], {"service.export": at})
        for change in ({"system": "other"}, {"tenant": "different"}, {"key_env": "DI_PANEL_KEY"}):
            self.assertFalse(client.permits_record({**cfg, **change}, ordinary, **args))
        self.assertFalse(client.permits_record(cfg, record("user", at, "export", True, True), **args))
        self.assertFalse(client.permits_record(cfg, ordinary, actor="someone", target="service.export"))
        self.assertFalse(client.permits_record(cfg, ordinary, actor="user", target="service.read"))
        self.assertFalse(client.permits_record(cfg, {"missing": True}, **args))
        self.assertFalse(client.permits(cfg, "service.read", actor="user"))
        self.assertGreater(worker.guard.status()["observations"]["drift"], 0)

    def test_signed_command_result_binds_contract_release_health_and_verdict(self):
        self.deploy()
        worker = self.roles["site"]
        service = gates.server(site.Endpoint(worker), 0, signed_only=True)
        thread = threading.Thread(target=service.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(service.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(service.shutdown)
        cfg = {"port": service.server_port, "system": "ledger", "contract": worker.profile["contract"],
               "key_env": "DI_SITE_CLIENT"}
        for bad in (False, True):
            event = dict(record("user", int(worker.clock()), "export", bad, bad), event="service.export", actor="user")
            self.assertEqual(client.command_verdict(cfg, "lab", event), {"revision": 1, "denied": bad})
        for change in ({"system": "different"}, {"contract": "0"*64}, {"key_env": "DI_PANEL_KEY"}):
            self.assertIs(client.command_verdict(dict(cfg, **change), "lab", event), False)
        self.assertIs(client.command_verdict(cfg, "other", event), False)
        self.assertIs(client.command_verdict(cfg, "lab", dict(event, actor="other")), False)
        self.advance()
        expired = dict(record("user", int(worker.clock()), "export"), event="service.export", actor="user")
        self.assertIs(client.command_verdict(cfg, "lab", expired), False)

    def test_automatic_refresh_feedback_schedule_and_pinned_configuration(self):
        work = self.roles["designer"]
        raw = self.path / "designer.json"
        config = json.loads(raw.read_bytes())
        config.update(feedback="reviewed.jsonl", exercise_seconds=60)
        self.write("designer.json", config)
        feedback = self.path / "reviewed.jsonl"
        feedback.touch()
        result = workflow.register(work.engine, raw)
        self.assertEqual(result["stage"], "candidate")
        defender = Defender(work.engine)
        defender.setup()
        self.assertIn("onboard", {row["name"] for row in defender.inbox.timers()})
        self.assertEqual(workflow.refresh(work.engine)[0]["stage"], "unchanged")
        self.advance(61)
        exercise = defender._handle("onboard", {})["registrations"][0]
        self.assertEqual(exercise["stage"], "rehearsal")
        self.assertTrue(trial.good(exercise["replay"]))
        self.assertEqual(exercise["model_calls"], 0)
        self.assertFalse(work._read("validated"))
        additions = [r for r in panel("additions", 2, start=1_800_000_000) if r["label"] == "incident"
                     and r["event"]["volume"] == "many" and r["event"]["period"] == "closed"]
        feedback.write_bytes(model.canonical(additions[0])[:40])
        self.assertEqual(workflow.refresh(work.engine)[0]["stage"], "unchanged")
        feedback.write_bytes(b"".join(model.canonical(r) + b"\n" for r in additions))
        updated = defender._handle("onboard", {})["registrations"][0]
        self.assertEqual(updated["stage"], "candidate")
        self.assertEqual(updated["revision"], 2)
        self.assertEqual(updated["rules"], 2)
        self.assertIsNone(work._read("fleet"))
        self.write("designer.json", dict(config, role="publisher"))
        self.assertEqual(workflow.refresh(work.engine)[0]["stage"], "review_required")

    def test_simple_registration_infers_only_an_observation_scope(self):
        path = self.path / "minimal.json"
        config = {"spec": {"tenant": "lab", "system": "accounting"}, "training": "training.json"}
        self.write("minimal.json", config)
        draft = workflow.register(self.roles["designer"].engine, path)
        self.assertEqual(draft["capabilities"]["mode"], "observe")
        self.assertEqual(draft["capabilities"]["veto_targets"], [])
        self.assertEqual(draft["capabilities"]["targets"], sorted(SPEC["targets"]))
        config["spec"]["mode"] = "gate"
        self.write("minimal.json", config)
        with self.assertRaises(model.Refused):
            workflow.config_at(path)

    def test_inspect_exact_contents_before_approval(self):
        ticket = self.submit()
        worker = self.roles["approver"]
        review = worker.review()
        self.assertEqual(review["ticket"], ticket)
        self.assertEqual(review["binding"], worker.outbox.get(ticket)["payload"]["binding"])
        self.assertEqual(set(review["conditions"]["service.export"][0]), {"/scope", "/pathway"})
        self.assertNotIn("member-training", json.dumps(review))

    def test_new_signed_descendant_can_follow_local_rollback(self):
        self.deploy()
        self.populate(2)
        self.deploy(2)
        self.assertEqual(self.heartbeat("site", 2, ok=False)["active"], 1)
        for name in ("training", "review", "pilot-cases", "site-cases"):
            self.write(name + ".json", panel(name, 2, schema_change=True))
        self.deploy(3)
        worker = self.roles["site"]
        self.assertEqual(worker.guard.status()["active"], 3)
        self.assertEqual(self.heartbeat("site", 3, ok=False)["active"], 1)

    def test_rehearsal_can_find_simpler_program_but_cannot_publish(self):
        rows = panel("trial")
        params = trial.inspect_candidate(SPEC, rows)[0]["policy"]
        code = params["mapping"]["code"]
        params["mapping"]["code"] = code.replace("def adapt(fields):", "def adapt(fields):\n    cost = 0\n    cost = cost + 1")
        result, next_mapping = trial.rehearse(SPEC, params, rows)
        self.assertLess(result["steps_after"], result["steps_before"])
        self.assertEqual(result["selected"], "challenger")
        self.assertNotIn("cost", next_mapping["code"])
        self.assertIsNone(self.roles["designer"]._read("fleet"))

    def test_quiet_period_creates_an_equivalent_optimization_for_fresh_review(self):
        self.deploy()
        self.advance(21601)
        report = self.tick("designer")
        self.assertEqual((report["stage"], report["revision"], report["model_calls"]), ("candidate", 2, 0))
        measured = self.tick("validator")
        self.assertEqual(measured["before"], measured["after"])
        saved = measured["optimization"]
        self.assertEqual(saved["vectors"], 729)
        self.assertLess(saved["steps_after"], saved["steps_before"])
        self.assertEqual(self.tick("approver")["stage"], "awaiting_approval")
        self.assertEqual(self.roles["approver"].review()["optimization"], saved)
        self.assertEqual(self.roles["site"].guard.status()["active"], 1)

    def test_optimization_rejects_a_difference_outside_the_observed_rows(self):
        rows = panel("training")
        prior = trial.inspect_candidate(SPEC, rows)[0]["policy"]
        _, challenger = trial.rehearse(SPEC, prior, rows)
        challenger["code"] = challenger["code"].replace("return [0]", "return [1]", 1)
        self.assertIsNone(trial.optimization(prior, dict(prior, mapping=challenger), rows))

    def test_changed_vocabulary_regenerates_adapter_and_keeps_existing_behavior(self):
        self.deploy()
        worker = self.roles["designer"]
        original = worker._read("candidate")["policy"]
        train = panel("training")
        for r in panel("v2", start=1_800_000_000):
            if r["target"] == "service.export":
                r["event"]["task"]["book"] = "bundle"
                train.append(r)
        self.write("training.json", train)
        outcome = worker.tick()
        self.assertEqual(outcome["stage"], "candidate")
        candidate = worker._read("candidate")["policy"]
        self.assertNotEqual(original["mapping"]["code"], candidate["mapping"]["code"])
        self.assertTrue(trial.good(arena.replay_adapter(candidate, train)))
        self.assertGreater(arena.replay_adapter(original, train)["adapter_errors"], 0)
        self.assertEqual(self.roles["site"].guard.status()["active"], 1)

    def test_negative_ticket_and_mismatched_authority(self):
        ticket = self.submit()
        reviewer = self.roles["approver"]
        self.assertTrue(reviewer.outbox.decide(ticket, "denied", "operator"))
        with self.assertRaises(model.Refused):
            reviewer.renew()
        with self.assertRaises(model.Refused):
            reviewer.sign(ticket, self.keys["approval"])
        self.assertIsNone(reviewer._read("approved"))
        with self.assertRaises(model.Refused):
            workflow.Worker(reviewer.engine, self.configs["publisher"])

    def test_expiry_requires_fresh_validation_and_another_decision(self):
        original = self.submit()
        reviewer = self.roles["approver"]
        validator = self.roles["validator"]
        with self.assertRaises(model.Refused):
            reviewer.renew()
        with self.assertRaises(model.Refused):
            validator.renew()
        self.advance(1801)
        self.assertEqual(self.tick("approver")["stage"], "expired")
        renewed = reviewer.renew()
        self.assertNotEqual(renewed["ticket"], original)
        self.assertEqual(renewed["stage"], "awaiting_approval")
        self.advance(release.LIFETIME)
        with self.assertRaises(model.Refused):
            reviewer.renew()
        self.assertEqual(validator.renew()["stage"], "validated")
        new = self.tick("approver")
        self.assertNotEqual(renewed["binding"], new["binding"])
        self.assertEqual(new["stage"], "awaiting_approval")
        self.assertIsNone(reviewer._read("approved"))

    def test_tampered_baseline_and_overlapping_canary_are_not_installable(self):
        self.approve(self.submit())
        self.write("pilot-cases.json", panel("review"))
        self.assertTrue(self.tick("pilot")["installation_error"])
        self.assertIsNone(self.roles["pilot"].guard.active)
        self.write("pilot-cases.json", panel("other"))
        self.assertEqual(self.tick("pilot")["active"], 1)
        self.write("pilot-cases.json", [{"not": "evidence"}])
        self.assertEqual(self.heartbeat("pilot")["stage"], "rollback")
        self.assertEqual(self.tick("publisher")["stage"], "awaiting_pilot")

    def test_registration_binding_rejects_candidate_for_another_system(self):
        self.approve(self.submit())
        genuine = self.roles["publisher"]._read("pilot")
        profile = discovery.contract(dict(SPEC, system="other"))
        trust = dict(self.trust, registration=profile)
        with self.assertRaises(model.Refused):
            release.verify_release(genuine, trust, self.roles["site"].clock())

    def test_an_author_that_fails_is_paid_again_after_a_longer_and_longer_while(self):
        worker, cfg = self.roles["designer"], self.configs["designer"]
        cfg.update(provider="openai", model="demo")
        waits, now = [], worker.clock
        with patch.object(OpenAICompatible, "available", return_value=(True, "demo")), \
                patch.object(OpenAICompatible, "complete", return_value='{"code": "no"}') as produce:
            worker.scheduled = True         # as the timer runs it, once a minute
            for _ in range(4):
                with self.assertRaises(workflow.FAILURES):
                    worker.tick()
                calls, start = produce.call_count, int(now())
                result = worker.tick()
                self.assertEqual((result["stage"], produce.call_count), ("waiting_to_retry", calls))
                waits.append(result["until"] - start)
                self.advance(waits[-1])
            self.assertEqual(waits, [300, 600, 1200, 2400])
            with self.assertRaises(workflow.FAILURES):
                worker.tick()
            worker.scheduled, calls = False, produce.call_count
            with self.assertRaises(workflow.FAILURES):
                worker.tick()               # somebody who sits in front of it does not have to wait
            self.assertGreater(produce.call_count, calls)

    def test_paid_generation_is_explicit_budgeted_and_reusable(self):
        cfg = self.configs["designer"]
        worker = self.roles["designer"]
        cfg.update(provider="openai", model="demo", calls_per_day=1)
        value = adapter.fit(SPEC, panel("a"))[0]["code"]
        with patch.object(OpenAICompatible, "available", return_value=(True, "demo")), \
                patch.object(OpenAICompatible, "complete", return_value=json.dumps({"code": value})) as produce:
            self.assertEqual(worker.tick()["model_calls"], 1)
            self.assertEqual(worker.tick()["stage"], "unchanged")
            self.advance(21601)
            self.assertEqual(worker.tick()["model_calls"], 0)
            self.assertEqual(produce.call_count, 1)
            with self.assertRaisesRegex(model.Refused, "budget"):
                workflow.writer(cfg, worker.store, 1_000_001).complete("synthetic", "{}")
