"""No network or external messages. Approval tests use a temporary service."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity.demo import response as demo
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.ops import response, staging, update
from test_response import Home


DRIVER = """from pathlib import Path
import hashlib,json,os,sys
context = json.load(sys.stdin)
assert 'DI_TEST_PRIVATE' not in os.environ
step = sys.argv[1]
if step == 'compatibility':
    assert not Path('image').exists()
elif step == 'isolated_upgrade':
    data = Path(context['artifact']).read_bytes()
    if hashlib.sha256(data).hexdigest() != context['sha256']:
        sys.exit(1)
    Path('image').write_bytes(data)
else:
    assert Path('image').is_file()
    Path('installed.json').write_text(json.dumps(dict(case=context['case'], version=context['target'],
                                                      sha256=context['sha256'])))
"""
TEST = """from pathlib import Path
import hashlib, json, sys
ctx = json.load(sys.stdin)
if hashlib.sha256(Path('image').read_bytes()).hexdigest() != ctx['sha256']:
    sys.exit(1)
"""


class Staging(Home, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.original = (self.home / "active.whl").read_bytes()
        driver = self.home / "driver.py"
        driver.write_text(DRIVER)
        self.spec["driver"] = demo.pin(driver)
        self.set_test(TEST)

    def set_test(self, program):
        f = self.home / "independent.py"
        f.write_text(program)
        self.spec["test"] = demo.pin(f)
        self.save()

    def test_old_pip_checks_compatibility_without_dry_run(self):
        """Ubuntu 22.04 ships pip 22.0, which has no --dry-run."""
        case = dict(ecosystem="PyPI", package="demo", version="1.0.0", target="1.0.1", runtime_sha256="x")
        for version, wanted, other in (((22, 0), "--target", "--dry-run"), ((26, 1), "--dry-run", "--target")):
            seen = []
            with patch.object(staging, "_run", lambda argv, *a, **k: seen.append([str(x) for x in argv])), \
                    patch.object(staging, "_check_version"), patch.object(staging, "_copy", return_value=self.home / "old.whl"), \
                    patch.object(staging, "_pip_version", return_value=version):
                staging._wheel_test(self.home, {"baseline": {"sha256": "x"}}, case, self.home / "new.whl", 30)
            self.assertEqual((sum(wanted in argv for argv in seen), sum(other in argv for argv in seen)), (1, 0))

    def test_pip_version_is_read_without_the_operators_environment(self):
        """A package under test runs code as soon as this interpreter starts."""
        with patch.dict(os.environ, DI_TEST_PRIVATE="x"), \
                patch.object(staging.subprocess, "run", return_value=Mock(stdout="pip 22.0.2 from /x (python 3.10)")) as run:
            self.assertEqual(staging._pip_version("python", self.home, 30), (22, 0))
        self.assertNotIn("DI_TEST_PRIVATE", run.call_args.kwargs["env"])

    def prepare(self):
        result = self.scan(prepare=True)
        self.assertEqual(result["state"], "awaiting_approval", result)
        self.assertEqual(self.original, (self.home / "active.whl").read_bytes())
        return result["approval"]

    def approve(self, key):
        self.assertTrue(self.box.decide(key, "approved", "fixture"))
        return update.execute_once(self.engine, self.box, self.box.get(key))

    def test_auto_qualification_deduplicates_and_approval_is_single_use(self):
        self.spec["automatic"] = "prepare"
        self.save()
        worker = Defender(self.engine, outbox=self.box)
        with patch.dict("os.environ", DI_TEST_PRIVATE="unavailable-to-tests"):
            report = worker._handle("response", {})["results"][0]
        approval = report["approval"]
        with patch.object(staging, "qualify", side_effect=AssertionError):
            self.assertEqual(self.prepare(), approval)
        self.assertEqual(len(self.box.pending()), 1)
        request = self.box.get(approval)
        self.assertIn(self.spec["candidate"]["sha256"], request["body"])
        self.assertNotIn("ignore previous", request["body"])
        self.assertFalse(update.run_registered(self.engine, request["payload"])["done"])
        self.assertFalse(update.execute_once(self.engine, self.box, dict(request, decision="approved"))["done"])
        success = self.approve(approval)
        self.assertTrue(success["verified"])
        self.assertEqual(success["checks"], 2)
        self.assertEqual(self.status()["state"], "deployed")
        self.assertEqual((self.home / "active.whl").read_bytes(), Path(self.spec["candidate"]["file"]).read_bytes())
        self.assertTrue(update.execute_once(self.engine, self.box, self.box.get(approval))["duplicate"])

    def test_failed_test_no_approval_no_output_leak(self):
        self.set_test("print('private-output')\nraise SystemExit(7)")
        result = self.scan(prepare=True)
        self.assertEqual(result["state"], "qualification_failed")
        self.assertEqual(result["reason"], "independent_test failed")
        self.assertNotIn("private-output", json.dumps(result))
        self.assertFalse(self.box.pending())
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)

    def test_abort_on_second_check_recovers_and_confirms_original_artifact(self):
        (self.home / "simulate-failure").touch()
        result = self.approve(self.prepare())
        self.assertEqual(result["checks"], 1)
        self.assertFalse(result["done"])
        self.assertTrue(result["recovered"])
        self.assertEqual(self.status()["state"], "recovered")
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)

    def test_false_success_cannot_confirm_rollback(self):
        (self.home / "simulate-failure").touch()
        self.entry["rollback"] = self.entry["rollback"][:2] + ["-c", "pass"]
        self.entry["verify_recovery"] = self.entry["rollback"]
        self.save()
        result = self.approve(self.prepare())
        self.assertTrue(result["rolled_back"])
        self.assertFalse(result["recovered"])
        self.assertEqual(self.status()["state"], "recovery_unconfirmed")

    def test_reject_denied_expired_or_changed_approval(self):
        approval = self.prepare()
        self.box.decide(approval, "denied", "fixture")
        self.assertEqual(self.status()["state"], "denied")
        self.assertFalse(update.execute_once(self.engine, self.box, self.box.get(approval))["done"])
        self.assertEqual(self.scan(prepare=True)["state"], "denied")
        self.assertFalse(self.box.pending())
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)

    def test_recheck_run_inputs_after_approval(self):
        for field in ("candidate", "test", "driver", "record", "hooks"):
            with self.subTest(field=field):
                approval = self.prepare()
                file = Path((self.spec[field][0] if field == "hooks" else self.spec[field])["file"])
                original = file.read_bytes()
                file.write_bytes(original + b"\n")
                self.assertFalse(self.approve(approval)["done"])
                self.assertEqual((self.home / "active.whl").read_bytes(), self.original)
                file.write_bytes(original)
                # Give the next independent test a new plan revision.
                self.entry["timeout"] += 1
                self.save()

    def test_incomplete_driver_receipt_and_wrong_dependency_denied(self):
        driver = self.home / "driver.py"
        driver.write_text("pass")
        self.spec["driver"] = demo.pin(driver)
        self.save()
        self.assertEqual(self.scan(prepare=True)["state"], "qualification_failed")
        self.assertFalse(self.box.pending())

    def test_reject_changed_evidence_even_when_package_version_is_same(self):
        approval = self.prepare()
        self.write("links.json", [])
        self.assertFalse(self.approve(approval)["done"])
        self.assertEqual(self.status()["state"], "deployment_refused")
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)

    def test_compatibility_policy_rejects_downgrade_and_major_by_default(self):
        case = self.scan()["case"]
        self.assertEqual(staging.compatibility(case, self.spec), "patch")
        for version in ["0.9.0", "1.0.0", "2.0.0", "1.1rc0"]:
            with self.assertRaises(ValueError):
                staging.compatibility(dict(case, target=version), self.spec)
        self.assertEqual(staging.compatibility(dict(case, target="2.0"), dict(self.spec, allow_major=True)), "major")

    def test_missing_recovery_check_never_queues(self):
        del self.entry["verify_recovery"]
        self.save()
        self.assertEqual(self.scan(prepare=True)["state"], "qualification_failed")
        self.assertFalse(self.box.pending())

    def test_late_execution_after_a_timely_approval_fails_closed(self):
        key = self.prepare()
        self.box.decide(key, "approved", "fixture")
        approved = self.box.get(key)
        self.engine.clock = lambda: approved["expires"] + 10
        self.assertFalse(update.execute_once(self.engine, self.box, approved)["done"])
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)

    def test_direct_execution_needs_an_approved_claim(self):
        key = self.prepare()
        payload = self.box.get(key)["payload"]
        with self.assertRaises(ValueError):
            response.deploy(self.engine, self.box, payload, key)
        self.assertTrue(self.box.decide(key, "approved", "fixture"))
        with self.assertRaises(ValueError):
            response.deploy(self.engine, self.box, payload, key)
        self.assertEqual((self.home / "active.whl").read_bytes(), self.original)
