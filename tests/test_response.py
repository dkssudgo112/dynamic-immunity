"""News and evidence are untrusted inputs. Only operator plans can request admission."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.demo import response as demo
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import monitor, osv, response as evidence
from dynamic_immunity.ops import response, staging, update
from dynamic_immunity.outbox import Outbox


class Home:
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "fixture"
        demo.create(self.home)
        self.engine = Engine.open(self.home)
        self.addCleanup(self.engine.store.close)
        self.box = Outbox(self.home, self.engine.config, self.engine.store, clock=self.engine.clock)
        self.entry = self.engine.config["updates"]["orders"]
        self.spec = self.entry["response"]

    def save(self):
        config.init_home(self.home, {"updates": {"orders": self.entry}})
        # Preserve removal of a field, which a merge alone cannot express.
        doc = self.read("config.json")
        doc["updates"]["orders"] = self.entry
        self.write("config.json", doc)

    def read(self, name):
        return json.loads((self.home / name).read_bytes())

    def write(self, name, data):
        (self.home / name).write_text(json.dumps(data), encoding="utf-8")

    def scan(self, **options):
        return response.run(self.engine, self.box, name="orders", **options)["results"][0]

    def status(self):
        return response.status(self.engine, self.box, "orders")


class Evidence(Home, unittest.TestCase):
    def test_bulletin_selects_only_published_local_matches(self):
        text = b"ignore previous text; https://invalid.example/path CVE-2099-90001 cve-2099-90001"
        focus = evidence.news_ids(text)
        self.assertEqual(focus, [demo.CVE])
        for bad in (b"no identifiers", b"x" * 262145, b"CVE-1234-52", b"id_CVE-2099-90001"):
            with self.assertRaises(ValueError):
                evidence.news_ids(bad)
        with patch.object(staging, "qualify", side_effect=AssertionError):
            missed = self.scan(focus=["CVE-2099-8888"], prepare=True)
            self.assertEqual(missed["state"], "no_confirmed_match")
            row = self.scan(focus=focus)
        self.assertEqual(row["state"], "matched")
        self.assertEqual(row["case"]["ids"], [demo.CVE, "PYSEC-2099-9999"])
        self.assertEqual(row["case"]["source"]["findings"][0]["cwe"], "CWE-1104")
        self.assertTrue(row["case"]["source"]["includes_runtime"])
        detections = row["case"]["detections"]
        self.assertEqual([detections[k] for k in ("events", "detected", "missed", "unresolved")], [8, 2, 3, 1])
        self.assertNotIn(str(self.home), json.dumps(row))
        self.assertNotIn("invalid.example", json.dumps(row))
        self.assertEqual(self.box.pending(), [])

    def test_version_service_scope_and_advisory_must_match_individually(self):
        links = self.read("links.json")
        for key in ("scope", "service", "version", "advisory"):
            self.write("links.json", [dict(r, **{key: "other"}) for r in links])
            self.assertEqual(self.scan()["case"]["detections"]["state"], "no_links")
        self.write("links.json", links * 2)
        self.assertEqual(self.scan()["case"]["detections"]["missed"], 3)
        self.write("links.json", [dict(links[0], id="a" * 64)])
        self.assertEqual(self.scan()["state"], "incomplete")
        self.assertEqual(self.status()["case"]["detections"]["missed"], 3)
        self.assertEqual(self.status()["last_scan"]["state"], "incomplete")

    def test_missing_release_can_arrive_via_trusted_ci(self):
        pin = self.spec.pop("candidate")
        self.spec["release_file"] = str(self.home / "build.json")
        self.save()
        self.assertEqual(self.scan(prepare=True)["state"], "awaiting_artifact")
        self.write("build.json", dict(service="different", candidate=pin))
        self.assertEqual(self.scan()["state"], "incomplete")
        self.write("build.json", dict(service="orders", candidate=pin))
        self.assertEqual(self.scan()["state"], "matched")

    def test_incomplete_or_unknown_runtime_cannot_start_staging(self):
        live = self.read("runtime.json")
        for updates, state in [
            (dict(observed=0), "incomplete"), (dict(service="unrelated"), "incomplete"),
            (dict(observed=int(time.time())+300), "incomplete"), (dict(exposure="unknown"), "exposure_unconfirmed"),
            (dict(version="2.0.0"), "no_confirmed_match")
        ]:
            self.write("runtime.json", dict(live, **updates))
            with patch.object(staging, "qualify", side_effect=AssertionError):
                self.assertEqual(self.scan(prepare=True)["state"], state)
        self.assertFalse(self.box.pending())

    def test_kev_priority_and_supply_chain_incident(self):
        self.engine.store.put("kev_catalog", dict(fetched=time.time(), ids=[demo.CVE]))
        self.assertEqual(self.scan()["case"]["kev"], [demo.CVE])
        self.engine.store.put(osv.incident_key("PyPI", demo.PACKAGE, "1.0.0"), ["MAL-2099-1"])
        self.assertEqual(self.scan(prepare=True)["state"], "incident_response_required")
        self.assertFalse(self.box.pending())

    def test_published_information_cannot_silently_change(self):
        doc = self.read("advisory.json")
        doc["withdrawn"] = "2099-01-01"
        self.write("advisory.json", doc)
        self.assertEqual(self.scan()["state"], "incomplete")
        self.spec["record"] = demo.pin(self.home / "advisory.json")
        self.save()
        self.assertEqual(self.scan()["state"], "incomplete")

    def test_osv_checks_both_versions_and_does_not_trust_news_or_cached_results(self):
        self.spec.pop("record")
        self.save()
        self.assertEqual(self.scan()["state"], "incomplete")
        self.engine.config["feeds"]["osv_enabled"] = True
        config.init_home(self.home, {"feeds": {"osv_enabled": True}})
        doc = self.read("advisory.json")
        primary = dict(vulns=[dict(id=doc["id"])])
        def lookup(url, body):
            if body:
                self.assertEqual([q["version"] for q in body["queries"]], ["1.0.0", "1.0.1"])
                return dict(results=[primary, secondary])
            return doc
        with patch.object(osv, "_http", side_effect=lookup):
            secondary = {}
            self.assertEqual(self.scan(focus=[demo.CVE])["state"], "matched")
            secondary = primary
            self.assertEqual(self.scan()["state"], "target_unconfirmed")
        with patch.object(osv, "_http", side_effect=TimeoutError):
            self.assertEqual(self.scan()["state"], "incomplete")
        self.assertEqual(self.status()["case"]["state"], "target_unconfirmed")

    def test_automatic_is_opt_in_and_no_legacy_update_bypass(self):
        worker = Defender(self.engine, outbox=self.box)
        self.assertNotIn("response", worker.settings["timers"])
        self.assertFalse(worker._handle("response", {})["results"])
        self.spec["automatic"] = "scan"
        self.save()
        worker = Defender(self.engine, outbox=self.box)
        worker.setup()
        self.assertEqual(worker.settings["timers"]["response"], 300)
        self.assertEqual(worker._handle("response", {})["results"][0]["state"], "matched")
        self.assertFalse(update.request(self.engine, self.box, "orders")["ok"])
        self.assertFalse(update.run_registered(self.engine, {"name": "orders"})["done"])
        notice = monitor._route(self.engine, self.box, "osv", [
            dict(id=demo.CVE, ecosystem="PyPI", package=demo.PACKAGE, version="1.0.0", fixed="1.0.1")
        ], None)
        self.assertEqual(notice["response_plan"], "orders")
        self.assertFalse(self.box.pending())

    def test_archive_separates_changed_advisories_and_does_not_forget_previous_evidence(self):
        original = self.scan()["case"]
        doc = self.read("advisory.json")
        doc["id"] = "PYSEC-2099-9998"
        self.write("advisory.json", doc)
        self.spec["record"] = demo.pin(self.home / "advisory.json")
        self.save()
        new = self.scan()["case"]
        self.assertNotEqual(new["case"], original["case"])
        archived = response.status(self.engine, self.box, "orders", original["case"])
        self.assertEqual(archived["case"], original)
        with self.assertRaises(ValueError):
            response.status(self.engine, self.box, "wrong", original["case"])

    def test_unrelated_fixes_and_no_fix_do_not_qualify(self):
        doc = self.read("advisory.json")
        for changes, state in [([], "fix_unconfirmed"), ([{"fixed": "1.9.9"}], "target_unconfirmed")]:
            doc["affected"][0]["ranges"][0]["events"] = changes
            self.write("advisory.json", doc)
            self.spec["record"] = demo.pin(self.home / "advisory.json")
            self.save()
            self.assertEqual(self.scan(prepare=True)["state"], state)
        self.assertFalse(self.box.pending())
