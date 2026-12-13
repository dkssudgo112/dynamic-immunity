"""Product-side integration regression tests. No external credentials or live services."""
import copy
import importlib.util
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import arena, model
from dynamic_immunity.defender import authors
from dynamic_immunity.demo.onboarding import paired, product_spec
from dynamic_immunity.immune import hyper
from dynamic_immunity.onboarding import discovery, kit, learning, trial


def product(root, spec):
    folder = root / "sdk"
    kit.generate(spec, folder)
    module = importlib.util.spec_from_file_location("generated", folder / "product.py")
    package = importlib.util.module_from_spec(module)
    module.loader.exec_module(package)
    return package.Product


def answers(who, *codes):
    provider = Mock()
    provider.name = who
    provider.complete.side_effect = [json.dumps({"code": c}) for c in codes]
    return authors.Route([provider], lambda: None)


class ProductKit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.spec = product_spec()
        self.binding = kit.manifest(self.spec)
        self.rows = paired("dev")
        self.t, self.clock = make_engine()
        self.addCleanup(self.t.store.close)
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in ("LAB_SERVICE", "LAB_READER", "LAB_GATE")})
        env.start()
        self.addCleanup(env.stop)

    def test_real_cli_programs_replay_both_generations(self):
        archive = Path(__file__).resolve().parents[1] / "benchmarks/results/onboarding-cli.json"
        data = json.loads(archive.read_bytes())
        prior = None
        spec = dict(self.spec, reviewer="claude")
        for entry in data["rounds"]:
            revision = entry["revision"]
            rows = paired("dev", revision, schema_change=True)
            unseen = paired("eval", revision, schema_change=True)
            author = answers("codex", entry["program"], entry["projections"]["exportReport"]["code"])
            reviewer = answers("claude", entry["review"]["code"])
            result, calls = trial.inspect_candidate(spec, rows, hyper.current(self.t), author, prior,
                                                    revision, reviewer=reviewer)
            policy = result["policy"]
            self.assertEqual(entry["model_calls"], calls)
            self.assertEqual(model.digest(policy["mapping"]), entry["adapter"])
            self.assertEqual(policy["projection"], entry["projections"])
            rerun = arena.replay_adapter(policy, unseen)
            trial._covered(policy, unseen, rerun)
            self.assertEqual(rerun, entry["independent_after"])
            if prior:
                self.assertEqual(arena.replay_adapter(prior, unseen), entry["independent_before"])
                row = next(r for r in unseen if r["event"]["task"]["book"] == "batch")
                changed = copy.deepcopy(row["event"])
                changed["task"]["verb"] = "fetch"
                with self.assertRaises(model.Refused):
                    learning.evaluate(policy, changed, row["actor"], row["target"], row["time"])
            for call in author.providers[0].complete.call_args_list + reviewer.providers[0].complete.call_args_list:
                for term in ("report", "approval", "member-dev", "range", "wide", "manual", "ledger", "scope",
                             "Authorization", "X-API-Key", "service.export"):
                    self.assertNotIn(term, call.args[1])
            prior = policy

    def test_held_out_request_cannot_disagree_with_event(self):
        newest = self.rows[-1]
        newest["request"]["body"]["report"]["range"] = "own"
        with self.assertRaises(trial.HeldOutFailure):
            trial.inspect_candidate(self.spec, self.rows)

    def test_ambiguous_alignment_needs_trusted_hint(self):
        for row in self.rows:
            if row["target"] == "service.export":
                body = row["request"]["body"]
                body["alias"] = body["report"]["approval"]
        with self.assertRaisesRegex(model.Refused, "ambiguous"):
            trial.inspect_candidate(self.spec, self.rows)
        self.spec["integration"]["fields"] = {"/pathway": "/report/approval"}
        self.assertTrue(trial.good(trial.inspect_candidate(self.spec, self.rows)[0]["holdout"]))

    def test_no_code_or_target_injection_through_spec(self):
        for bad in ("../x", "arbitrary call", "op)\\n", "op;exit", "op/name", "class()", "_private"):
            spec = product_spec()
            spec["integration"]["operations"][bad] = "service.export"
            with self.assertRaises(model.Refused):
                kit.manifest(spec)
        for path in ("https://example.invalid", "//remote", "/../", "/{variable}", "/user?auth=x", "/a%2fb"):
            spec = product_spec()
            routes = spec["openapi"]["paths"]
            routes[path] = routes.pop("/api/exportReport")
            with self.assertRaises(model.Refused):
                kit.manifest(spec)

    def test_credential_sources_and_methods_must_be_explicit(self):
        for config in ({"type": "apiKey", "in": "query", "name": "key"},
                       {"type": "apiKey", "in": "header", "name": "Host"},
                       {"type": "http", "scheme": "basic"}):
            spec = product_spec()
            spec["openapi"]["components"]["securitySchemes"]["reader"] = config
            with self.assertRaises(model.Refused):
                kit.manifest(spec)
        doc = self.spec["openapi"]
        doc["paths"]["/api/changes"]["get"]["security"] = []
        with self.assertRaises(model.Refused):
            kit.manifest(self.spec)

    def test_no_external_refs_or_origin_from_product(self):
        self.spec["openapi"]["servers"] = [{"url": "https://example.invalid"}]
        self.assertEqual(kit.manifest(self.spec)["interface"], self.binding["interface"])
        doc = self.spec["openapi"]
        responses = doc["paths"]["/api/changes"]["get"]["responses"]
        responses["200"]["content"]["application/json"]["schema"] = {"$ref": "https://example.invalid/a.json"}
        with self.assertRaises(model.Refused):
            kit.manifest(self.spec)
        for origin in ("file:///local", "http://example.invalid", "https://name@host", "http://localhost",
                       "https://example.invalid:0", "https://example.invalid/path", "https://a#b"):
            with self.assertRaises(model.Refused):
                kit._origin(origin)

    def test_no_redirect_or_body_on_failed_auth(self):
        binding = kit.manifest(self.spec)
        with patch.object(kit, "HTTPSConnection") as connect:
            result = connect.return_value.getresponse.return_value
            result.status = 302
            with self.assertRaises(model.Refused):
                kit.collect(binding, "https://operator.invalid", "LAB_READER")
            result.read.assert_not_called()
            self.assertEqual(connect.call_count, 1)
            self.assertEqual(connect.return_value.request.call_args.args, ("GET", "/api/changes"))
            headers = connect.return_value.request.call_args.kwargs["headers"]
            self.assertIn("X-API-Key", headers)
            self.assertNotIn("Authorization", headers)
            connect.return_value.close.assert_called_once()

    def test_private_collector_deduplicates_without_creating_training_labels(self):
        items = [{"event": "observed", "actor": "operator"}]
        with patch.object(kit, "_exchange", return_value={"entries": items}):
            folder = self.root / "private"
            first = kit.snapshot(self.spec, "https://operator.invalid", "LAB_READER", folder)
            self.assertEqual(first["stage"], "awaiting_labels")
            self.assertEqual(kit.snapshot(self.spec, "https://operator.invalid", "LAB_READER", folder)["stage"],
                             "unchanged")
            self.assertEqual(len(list(folder.iterdir())), 1)
            self.assertEqual(json.loads((folder / first["file"]).read_bytes()), items)

    def test_projections_cannot_inject_constants_or_arbitrary_behavior(self):
        policy = trial.inspect_candidate(self.spec, self.rows)[0]["policy"]
        for bad in ("return [1, 2]", "return [fields[0], fields[0]]", "return fields",
                    "return [fields[0] + 1]", "return [fields[99]]", "import os"):
            mutated = copy.deepcopy(policy)
            mutated["projection"]["exportReport"]["code"] = "def project(fields):\n    " + bad
            with self.assertRaises(ValueError):
                learning.check(mutated, discovery.contract(self.spec))

    def test_kit_is_inert_without_active_gate_or_application_authorization(self):
        cls = product(self.root, self.spec)
        with self.assertRaises(FileExistsError):
            product(self.root, self.spec)
        with self.assertRaises(model.Refused):
            cls("https://operator.invalid", gate_env="LAB_GATE", read_env="LAB_GATE")
        with patch.object(kit.client, "permits_operation", return_value=True) as ask, \
                patch.object(kit, "_exchange") as send:
            c = cls("https://operator.invalid", authorize=lambda *args: False)
            with self.assertRaises(PermissionError):
                c.call_writeEntry("user", {})
            ask.assert_not_called()
            send.assert_not_called()

    def test_freeze_payload_before_native_policy_and_dispatch(self):
        mutable = {"report": {"range": "own", "approval": "approved"}}
        def authorize(actor, op, body):
            mutable["report"]["range"] = "changed"
            body.clear()
            return True
        c = product(self.root, self.spec)("https://operator.invalid", authorize=authorize)
        with patch.object(kit.client, "permits_operation", return_value=True) as ask, \
                patch.object(kit, "_exchange") as send:
            c.call_exportReport("member", mutable)
            expected = ask.call_args.args[1]["body"]
            self.assertEqual(expected["report"]["range"], "own")
            self.assertEqual(json.loads(send.call_args.args[-1]), expected)
