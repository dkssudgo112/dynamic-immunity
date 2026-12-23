import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import vaccine
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.feeds import osv
from dynamic_immunity.immune import drill, lifecycle, synthesize
from dynamic_immunity.ops import patch, update

from test_defender import FakeOutbox, Scripted
from test_engine import get, make_engine
from test_immune import campaign, warm


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


class Drill(unittest.TestCase):
    def test_fresh_install_is_drilled_with_canonical_samples(self):
        engine, _ = make_engine()
        result = drill.run(engine)
        self.assertEqual(result["regressions"], [], result["regressions"])
        self.assertGreater(result["variants"], 20)
        self.assertGreaterEqual(result["score"], 90.0, result["escapes"])
        self.assertIn("Score", drill.format_report(result))

    def test_drill_changes_no_client_state_and_sends_nothing(self):
        engine, _ = make_engine()
        get(engine, "/download?file=../../etc/passwd")
        before = engine.store.principals()
        drill.run(engine)
        self.assertEqual([p["key"] for p in engine.store.principals()], [p["key"] for p in before])
        self.assertEqual(engine.store.principal("ip:192.0.2.254")["hits"], 0)

    def test_an_escape_becomes_evidence_for_the_next_rule(self):
        engine, clock = make_engine()
        warm(engine)
        ids = campaign(engine)
        # A deliberately brittle rule: it only knows one exact spelling.
        brittle = {"title": "exact spelling only", "surface": "server",
                   "match": {"all": [{"field": "query", "op": "startswith", "value": "tok=aa0&mode=full"}]}}
        antibody = lifecycle.propose(engine, brittle, origin="defender", evidence=ids[:1])["id"]
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        lifecycle.cycle(engine)
        _, stopped = get(engine, "/api/v4/internal/zxqdump?tok=aa0&mode=full", ip="198.51.100.90")
        self.assertEqual(stopped.reasons[0].rule, antibody)

        result = drill.run(engine)
        escaped = [e for e in result["escapes"] if "zxqdump" in e["variant"]]
        self.assertTrue(escaped, result)
        self.assertTrue(any(e["mutator"] == "reordered parameters" for e in escaped))
        recorded = engine.store.events(flagged=True, drill=True)
        self.assertTrue(recorded)
        self.assertEqual(recorded[0]["principal"], "drill:local")
        proposals = synthesize.synthesize(engine, "server")
        self.assertTrue(any(p["accepted"] for p in proposals), proposals)


class Vaccine(unittest.TestCase):
    def active_antibody(self):
        engine, clock = make_engine()
        warm(engine)
        ids = campaign(engine)
        rule = {"title": "internal dump endpoint", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        lifecycle.propose(engine, rule, origin="defender", evidence=ids)
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        lifecycle.cycle(engine)
        # The campaign comes back from another address and is stopped: the rule has now proved itself here.
        _, decision = get(engine, "/api/v4/internal/zxqdump?tok=zz&mode=full", ip="198.51.100.44")
        assert decision.action == "deny"
        return engine

    def test_pack_carries_rules_only_and_is_reverified_on_import(self):
        source = self.active_antibody()
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "campaign.json"
            info = vaccine.export_pack(source, pack, name="campaign-2026-12")
            self.assertEqual(info["antibodies"], 1)
            text = pack.read_text()
            for private in ("203.0.113.7", "tok=aa", "principal", "evidence"):
                self.assertNotIn(private, text)
            self.assertIn(info["sha256"], Path(str(pack) + ".sha256").read_text())

            receiver, clock = make_engine()
            warm(receiver)
            result = vaccine.import_pack(receiver, pack)
            self.assertEqual((result["ok"], result["observing"]), (True, 1), result)
            _, first = get(receiver, "/api/v4/internal/zxqdump?tok=q", ip="198.51.100.5")
            self.assertEqual(first.action, "allow")
            clock.now += receiver.config["learning"]["observe_seconds"] + 1
            lifecycle.cycle(receiver)
            _, later = get(receiver, "/api/v4/internal/zxqdump?tok=q", ip="198.51.100.6")
            self.assertEqual(later.action, "deny")

    def test_tampered_or_swapped_packs_are_refused(self):
        source = self.active_antibody()
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "p.json"
            info = vaccine.export_pack(source, pack, name="shared")
            receiver, _ = make_engine()
            self.assertTrue(vaccine.import_pack(receiver, pack, expect_sha256=info["sha256"])["ok"])
            document = json.loads(pack.read_text())
            document["antibodies"][0]["rule"]["match"] = {"all": [{"field": "path", "op": "startswith", "value": "/"}]}
            pack.write_text(json.dumps(document))
            self.assertIn("does not match", vaccine.import_pack(receiver, pack, expect_sha256=info["sha256"])["error"])
            self.assertIn("different pack", vaccine.import_pack(receiver, pack)["error"])

    def test_a_shared_rule_that_would_hurt_here_is_dropped_here(self):
        receiver, _ = make_engine()
        warm(receiver)
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "p.json"
            pack.write_text(json.dumps({"format": vaccine.FORMAT, "name": "risky", "created": 1, "antibodies": [
                {"rule": {"title": "blocks projects", "surface": "server",
                          "match": {"all": [{"field": "path", "op": "startswith", "value": "/projects"}]}}},
                {"rule": {"title": "bad regex", "surface": "server",
                          "match": {"all": [{"field": "path", "op": "regex", "value": "(a+)+$"}]}}},
                {"rule": {"title": "tries to allow", "surface": "server", "action": "allow",
                          "match": {"all": [{"field": "path", "op": "eq", "value": "/x"}]}}}]}))
            result = vaccine.import_pack(receiver, pack)
        self.assertEqual((result["observing"], result["dropped"]), (0, 3), result)


class AdvisoryFeed(unittest.TestCase):
    def test_inventory_reads_common_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("flask==3.0.0\nrequests>=2\n# comment\nJinja2[i18n]==3.1.2\n")
            (root / "package-lock.json").write_text(json.dumps({"packages": {
                "": {"name": "app"}, "node_modules/left-pad": {"version": "1.3.0"}}}))
            (root / "node_modules").mkdir()
            (root / "node_modules" / "requirements.txt").write_text("ignored==1.0\n")
            found = {(p["ecosystem"], p["name"], p["version"]) for p in osv.inventory(root)}
        self.assertEqual(found, {("PyPI", "flask", "3.0.0"), ("PyPI", "Jinja2", "3.1.2"), ("npm", "left-pad", "1.3.0")})

    def test_sync_returns_each_advisory_once_and_only_names_and_versions_leave(self):
        engine, _ = make_engine()
        sent = []

        def fetch(url, body=None):
            sent.append((url, body))
            if url.endswith("/v1/querybatch"):
                return {"results": [{"vulns": [{"id": "OSV-TEST-1"}]}, {}]}
            return {"id": "OSV-TEST-1", "summary": "Template flaw", "details": "Details here.",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"name": "examplepkg"}, "ranges": [{"events": [{"introduced": "0"},
                                                                                         {"fixed": "2.4.1"}]}]}]}

        packages = [{"name": "examplepkg", "version": "2.4.0", "ecosystem": "PyPI", "source": "requirements.txt"},
                    {"name": "other", "version": "1.0", "ecosystem": "PyPI", "source": "requirements.txt"}]
        fresh = osv.sync(engine, packages=packages, fetch=fetch)
        self.assertEqual([(a["id"], a["fixed"], a["severity"]) for a in fresh], [("OSV-TEST-1", "2.4.1", "HIGH")])
        self.assertEqual(osv.sync(engine, packages=packages, fetch=fetch), [])
        self.assertEqual(sent[0][1], {"queries": [
            {"package": {"name": "examplepkg", "ecosystem": "PyPI"}, "version": "2.4.0"},
            {"package": {"name": "other", "ecosystem": "PyPI"}, "version": "1.0"}]})

    def test_an_unreachable_feed_is_not_an_error(self):
        engine, _ = make_engine()

        def down(url, body=None):
            raise OSError("network unreachable")

        self.assertEqual(osv.sync(engine, packages=[{"name": "a", "version": "1", "ecosystem": "PyPI"}], fetch=down), [])


class ApprovedUpdate(unittest.TestCase):
    def engine_with_update(self, tmp, command):
        engine, _ = make_engine()
        engine.config["updates"] = {"app": {"description": "Upgrade the app", "command": command,
                                            "rollback": [sys.executable, "-c",
                                                         f"open(r'{tmp}/rolled-back', 'w').write('1')"]}}
        return engine

    def test_registered_command_runs_only_as_approved(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "updated"
            engine = self.engine_with_update(tmp, [sys.executable, "-c", f"open(r'{marker}', 'w').write('1')"])
            outbox = FakeOutbox()
            asked = update.request(engine, outbox, "app", reason="advisory OSV-TEST-1")
            self.assertTrue(asked["ok"])
            # JSON escapes Windows path separators. Check the entire displayed argument vector.
            shown = next(line for line in outbox.requests[0]["body"].splitlines() if line.strip().startswith("["))
            self.assertEqual(json.loads(shown), engine.config["updates"]["app"]["command"])
            self.assertEqual(outbox.requests[0]["untrusted"], "advisory OSV-TEST-1")
            self.assertFalse(marker.exists())
            payload = outbox.requests[0]["payload"]
            result = update.run_registered(engine, payload)
            self.assertTrue(result["done"], result)
            self.assertTrue(marker.exists())

            engine.config["updates"]["app"]["command"] = [sys.executable, "-c", "print('something else')"]
            changed = update.run_registered(engine, payload)
            self.assertFalse(changed["done"])
            self.assertIn("changed after it was approved", changed["error"])

    def test_failed_update_runs_the_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self.engine_with_update(tmp, [sys.executable, "-c", "import sys; sys.exit(3)"])
            outbox = FakeOutbox()
            update.request(engine, outbox, "app")
            result = update.run_registered(engine, outbox.requests[0]["payload"])
            self.assertEqual((result["done"], result["exit_code"], result["rolled_back"]), (False, 3, True))
            self.assertTrue((Path(tmp) / "rolled-back").exists())

    def test_unknown_update_cannot_be_requested(self):
        engine, _ = make_engine()
        self.assertFalse(update.request(engine, FakeOutbox(), "rm-everything")["ok"])


class Editing(Scripted):
    """A stand-in coding agent that makes one edit in the working copy it is given."""

    can_patch = True

    def patch(self, system, prompt, cwd, *, timeout=1800):
        self.calls.append({"cwd": str(cwd), "prompt": prompt})
        target = Path(cwd) / "app.py"
        target.write_text(target.read_text().replace("open(name)", "open(safe(name))"))
        return "Wrapped the file name in safe() before opening it."


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=repo,
                          capture_output=True, text=True, check=True).stdout.strip()


class ApprovedPatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "app"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "app.py").write_text("def read(name):\n    return open(name).read()\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "initial")
        self.engine, _ = make_engine()
        self.engine.store.put("self_profile", {"weaknesses": [
            {"title": "Report name reaches open()", "file": "app.py", "line": 2, "cwe": "CWE-22",
             "why": "name is used as a path", "fix": "check the path"}]})
        self.engine.config["patch"] = {"test_command": [sys.executable, "-c", "import app"]}
        self.agent = Editing("coder", [])
        self.roster = Roster(self.engine.config, providers=[self.agent])
        self.outbox = FakeOutbox()

    def test_draft_happens_on_a_branch_and_merge_waits_for_approval(self):
        result = patch.draft(self.engine, self.roster, self.outbox, self.repo)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["tests"], "passed")
        self.assertIn("app.py", result["stat"])
        self.assertIn("open(name)", (self.repo / "app.py").read_text())
        self.assertNotEqual(Path(self.agent.calls[0]["cwd"]).resolve(), self.repo.resolve())
        self.assertEqual(self.outbox.requests[0]["kind"], "patch")

        payload = self.outbox.requests[0]["payload"]
        merged = patch.apply(self.engine, payload)
        self.assertTrue(merged["done"], merged)
        self.assertIn("open(safe(name))", (self.repo / "app.py").read_text())
        self.assertEqual(patch.listing(self.engine)[0]["state"], "merged")

    def test_branch_changed_after_approval_is_not_merged(self):
        patch.draft(self.engine, self.roster, self.outbox, self.repo)
        payload = dict(self.outbox.requests[0]["payload"], commit="0" * 40)
        result = patch.apply(self.engine, payload)
        self.assertFalse(result["done"])
        self.assertIn("open(name)", (self.repo / "app.py").read_text())

    def test_failed_deploy_reverts_the_merge(self):
        self.engine.config["patch"]["deploy_command"] = [sys.executable, "-c", "import sys; sys.exit(1)"]
        patch.draft(self.engine, self.roster, self.outbox, self.repo)
        result = patch.apply(self.engine, self.outbox.requests[0]["payload"])
        self.assertEqual((result["done"], result["reverted"]), (False, True))
        self.assertIn("open(name)", (self.repo / "app.py").read_text())

    def test_failed_tests_go_back_to_the_author(self):
        class Careless(Editing):
            def patch(self, system, prompt, cwd, *, timeout=1800):
                said = super().patch(system, prompt, cwd, timeout=timeout)
                if len(self.calls) == 1:
                    (Path(cwd) / "app.py").write_text("def read(name:\n")
                else:
                    (Path(cwd) / "app.py").write_text("def read(name):\n    return open(safe(name)).read()\n")
                return said
        agent = Careless("coder", [])
        self.engine.config["patch"]["test_command"] = [sys.executable, "-c", "open('report.db', 'w').close(); import app"]
        result = patch.draft(self.engine, Roster(self.engine.config, providers=[agent]), self.outbox, self.repo)
        self.assertEqual((result["tests"], result["rounds"], len(self.outbox.requests)), ("passed", 2, 1))
        self.assertIn("SyntaxError", agent.calls[1]["prompt"])
        # What the first test run wrote is not part of the change a person decides on.
        self.assertEqual(git(self.repo, "diff", "--name-only", "main", result["commit"]), "app.py")

    def test_second_model_objects_once_and_the_person_reads_what_it_said(self):
        class Two(Editing):
            def patch(self, system, prompt, cwd, *, timeout=1800):
                if self.calls:
                    self.calls.append({"cwd": str(cwd), "prompt": prompt})
                    (Path(cwd) / "app.py").write_text("def read(name):\n    return open(safer(name)).read()\n")
                    return "Used safer()."
                return super().patch(system, prompt, cwd, timeout=timeout)
        agent = Two("coder", [])
        other = Scripted("other", ['{"agree": false, "why": "..%2f still passes"}', '{"agree": true, "why": "closed"}'])
        result = patch.draft(self.engine, Roster(self.engine.config, providers=[agent, other]), self.outbox, self.repo)
        self.assertEqual(result["rounds"], 2)
        self.assertIn("..%2f still passes", agent.calls[1]["prompt"])
        self.assertIn("other agrees: closed", self.outbox.requests[0]["body"])
        self.assertEqual(self.outbox.requests[0]["payload"]["commit"], result["commit"])

    def test_all_weak_spots_can_be_fixed_in_one_change(self):
        profile = self.engine.store.get("self_profile")
        profile["weaknesses"].append(dict(profile["weaknesses"][0], title="Second spot"))
        self.engine.store.put("self_profile", profile)
        result = patch.draft(self.engine, self.roster, self.outbox, self.repo, weakness=None)
        self.assertTrue(result["ok"], result)
        self.assertIn("Second spot", self.agent.calls[0]["prompt"])
        self.assertEqual(len(self.outbox.requests), 1)

    def test_needs_a_coding_agent_and_a_surveyed_weak_spot(self):
        plain = Roster(self.engine.config, providers=[Scripted("chat-only", [])])
        self.assertIn("coding-agent", patch.draft(self.engine, plain, self.outbox, self.repo)["error"])
        self.assertIn("no such weak spot", patch.draft(self.engine, self.roster, self.outbox, self.repo, weakness=5)["error"])


if __name__ == "__main__":
    unittest.main()
