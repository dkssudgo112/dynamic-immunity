"""Generic package incidents, using only fictitious package data and local chat doubles."""
import json
import sys
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import monitor, osv, sbom
from dynamic_immunity.outbox import Outbox
from test_outbox import OutboxCase


class SupplyChain(OutboxCase):
    def setUp(self):
        super().setUp()
        self.root = Path(self.tmp.name)
        self.bom = self.root / "components.json"
        self.bom.write_text(json.dumps({
            "bomFormat": "CycloneDX", "components": [
                {"purl": "pkg:pypi/fake-distribution@1.0?repository_url=private",
                 "components": [{"purl": "pkg:npm/%40demo/module@1.2.3"}]}]}))
        self.report = self.root / "observed.json"
        self.plan = {
            "watch": {"source": "osv", "event": "malicious-package"}, "cwd": str(self.root),
            "command": [sys.executable, "-c", "import sys,pathlib;pathlib.Path('observed.json').write_text(sys.stdin.read())"],
            "verify": [sys.executable, "-c", "import sys,pathlib;assert pathlib.Path('observed.json').read_text()==sys.stdin.read()"],
        }
        overrides = {**self.config(), "feeds": {"sboms": [str(self.bom)]}, "updates": {"contain": self.plan}}
        settings = config.init_home(self.root, overrides)
        self.engine = Engine(self.root, config=settings, store=self.store, clock=self.clock)
        self.box = Outbox(self.root, settings, self.store, clock=self.clock)
        self.worker = Defender(self.engine, Roster(settings, providers=[]), self.box)

    def _batch(self, url, body):
        self.assertEqual(url, osv.API + "/v1/querybatch")
        self.assertNotIn("private", json.dumps(body))
        self.assertNotIn(self.bom.name, json.dumps(body))
        response = []
        for query in body["queries"]:
            self.assertEqual(set(query), {"package", "version"})
            self.assertEqual(set(query["package"]), {"name", "ecosystem"})
            response.append({"vulns": [{"id": "TEST-111"}, {"id": "MAL-2099-10001"}]})
        return {"results": response}

    def test_one_binding_covers_two_ecosystems_even_without_fixes_or_a_model(self):
        with patch.object(osv, "_http", side_effect=self._batch):
            result = self.worker.check_feeds()
            self.assertEqual(self.worker.check_feeds()["new_advisories"], 0)
        self.assertEqual(self.worker.settings["timers"]["feed"], 300)
        self.assertFalse(result["errors"])
        self.assertEqual({n["ecosystem"] for n in result["notices"]}, {"PyPI", "npm"})
        self.assertTrue(all(n["event"] == "malicious-package" and n["severity"] == "critical"
                            and not n["fixed"] for n in result["notices"]))
        self.assertEqual(len(self.box.pending()), 2)
        self.assertEqual(self.worker.inbox.counts(), {})
        self.assertEqual(len(self.slack.messages), 4)
        self.assertEqual(len(self.telegram.sent), 4)
        self.assertEqual(len(self.discord.messages), 4)
        self.assertEqual(len([d for d in self.webhook.documents if d["kind"] == "security.supply-chain"]), 2)
        self.assertFalse(self.report.exists())
        for entry in self.box.pending():
            evidence = entry["payload"]["advisory"]
            self.box.decide(entry["id"], "approved" if evidence["ecosystem"] == "npm" else "denied", "test")
        self.worker.tick()
        self.assertTrue(self.store.get("update_last")["verified"])
        receipt = json.loads(self.report.read_text())
        self.assertEqual(receipt["package"], "@demo/module")
        self.assertEqual(receipt["signals"], ["MAL-2099-10001"])
        self.assertEqual(set(receipt), {"event", "ecosystem", "package", "version", "ids", "signals"})

    def test_ordinary_update_never_handles_a_compromise_even_with_an_unrelated_fix(self):
        self.engine.config["updates"]["contain"]["watch"] = {"source": "osv", "event": "vulnerability"}
        def fake(url, body):
            if body:
                return {"results": [{"vulns": [{"id": "TEST-123"}, {"id": "OTHER-123"}]}]}
            return {"aliases": ["MAL-2099-12345"] if "TEST-" in url else [],
                    "affected": [{"package": {"name": "example"}, "ranges": [{"events": [{"fixed": "2.0"}]}]}]}
        inventory = [{"name": "example", "version": "1.0", "ecosystem": "Go"}]
        report = monitor.scan(self.engine, self.box, packages=inventory, fetch=fake)
        notice, = report["notices"]
        self.assertEqual(notice["severity"], "critical")
        self.assertEqual(notice["fixed"], [])
        self.assertFalse(self.box.pending())

    def test_prose_never_selects_the_handler(self):
        def fake(url, body):
            if body:
                return {"results": [{"vulns": [{"id": "TEST-123"}]}]}
            return {"summary": "MAL-2099-1111", "details": "malicious-package", "aliases": []}
        result = monitor.scan(self.engine, self.box, packages=[
            {"name": "example", "version": "1", "ecosystem": "RubyGems"}], fetch=fake)
        self.assertEqual(result["notices"][0]["event"], "vulnerability")
        self.assertFalse(self.box.pending())

    def test_spdx_carries_only_unambiguous_versioned_coordinates(self):
        def spdx(purl):
            return {"externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]}
        self.bom.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
            spdx("pkg:maven/com.example/library@2.0"), spdx("pkg:cargo/unit-demo@1.0"),
            spdx("pkg:golang/example.org/module@v1.0.1"), spdx("pkg:unknown/x@3.0"),
            spdx("pkg:npm/no-version"), {**spdx("pkg:pypi/demo@2.0"), "versionInfo": "1.9"}]}))
        packages, skipped = sbom.read(self.bom)
        self.assertEqual(skipped, 3)
        self.assertEqual([(r["ecosystem"], r["name"]) for r in packages],
                         [("Maven", "com.example:library"), ("crates.io", "unit-demo"), ("Go", "example.org/module")])
        errors = []
        self.assertEqual(osv.configured(self.engine, errors=errors), packages)
        self.assertTrue(errors)
        self.bom.write_text("not a document")
        self.assertTrue(monitor.scan(self.engine, self.box, fetch=self._batch)["errors"])

    def test_a_later_page_is_checked_even_when_enrichment_is_limited(self):
        def fake(url, body):
            self.assertIsNotNone(body)
            if "page_token" in body["queries"][0]:
                self.assertEqual(len(body["queries"]), 1)
                return {"results": [{"vulns": [{"id": "MAL-2099-20001"}]}]}
            return {"results": [{"vulns": [{"id": f"TEST-{i}"} for i in range(30)], "next_page_token": "next"}, {}]}
        result = monitor.scan(self.engine, self.box, fetch=fake)
        self.assertEqual(result["notices"][0]["signals"], ["MAL-2099-20001"])
        self.assertEqual(len(self.box.pending()), 1)

    def test_precedence_and_ambiguity(self):
        scoped = {**self.plan, "watch": {**self.plan["watch"], "ecosystem": "NuGet"}}
        plans = self.engine.config["updates"]
        plans["scoped"] = scoped
        self.assertEqual(monitor._plan(self.engine, "osv", "NuGet", "demo", "malicious-package"), "scoped")
        plans["second"] = scoped
        self.assertFalse(monitor._plan(self.engine, "osv", "NuGet", "demo", "malicious-package"))
        self.assertFalse(monitor._plan(self.engine, "osv", "NuGet", "demo", "vulnerability"))

    def test_compromise_invalidates_prior_ordinary_approval(self):
        self.engine.config["updates"]["normal"] = {**self.plan, "watch": {"source": "osv", "event": "vulnerability"}}
        pkg = [{"ecosystem": "PyPI", "name": "demo", "version": "1.2"}]

        def ordinary(url, body):
            if body:
                return {"results": [{"vulns": [{"id": "TEST-123"}]}]}
            return {"affected": [{"package": {"name": "demo"}, "ranges": [{"events": [{"fixed": "1.3"}]}]}]}

        before = monitor.scan(self.engine, self.box, packages=pkg, fetch=ordinary)
        old = before["notices"][0]["approval"]
        monitor.scan(self.engine, self.box, packages=pkg, fetch=self._batch)
        self.box.decide(old, "approved", "test")
        self.worker.tick()
        self.assertFalse(self.report.exists())
        self.assertIn("status changed", self.store.get("update_last")["error"])
        self.assertEqual(monitor.scan(self.engine, self.box, packages=pkg, fetch=ordinary)["notices"], [])
        self.assertEqual(len(self.box.pending()), 1)
