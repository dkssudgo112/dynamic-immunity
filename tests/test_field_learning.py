"""Measured outcomes, trusted operator labels, exact package binding and safe recovery."""
import json
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity import outcomes
from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.feeds import exposure, kev, monitor, osv
from dynamic_immunity.immune import evolution, lifecycle, methods
from dynamic_immunity.ops import update
from dynamic_immunity.outbox import Outbox
from test_engine import make_engine, tearDownModule
from test_evolution import contract
from test_kev import catalog, CVE, fake_osv


class Field(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = make_engine()
        self.addCleanup(self.e.store.close)
        self.box = Outbox(self.e.home, self.e.config, self.e.store, clock=self.clock)
        self.worker = Defender(self.e, Roster(self.e.config, providers=[]), self.box)

    def test_labels_unknown_dedup_and_retention(self):
        now = self.clock()
        rows = [{"kind": k, "ts": now, "verdict": v, "id": f"private-event-{i}"} for i, (k, v) in
                enumerate((("normal", "ok"), ("normal", "failed"), ("restricted", "failed"),
                           ("restricted", "unknown"), ("recovery", "unknown")))]
        self.assertEqual(outcomes.ingest(self.e, rows), 5)
        self.assertEqual(outcomes.ingest(self.e, rows), 0)
        self.clock.now += 8 * outcomes.DAY
        outcomes.record(self.e, "loopback", "normal", "separate", "ok")
        outcomes.record(self.e, "runtime", "action", "response", "ok", seconds=4)
        summary = outcomes.report(self.e, 30, daily=True)
        self.assertEqual(len(summary["daily_utc"]), 2)
        self.assertEqual(summary["rates"]["operator"]["normal_success"], 0.5)
        self.assertEqual(summary["rates"]["operator"]["miss_rate"], 1)
        self.assertIsNone(summary["rates"]["operator"]["recovery_success"])
        self.assertEqual(summary["rates"]["runtime"]["mean_response_seconds"], 4)
        self.assertNotIn("operator", outcomes.report(self.e, 7)["rates"])
        self.assertNotIn("private", str(self.e.store._all("SELECT identity FROM defense_outcomes")))
        self.assertEqual(outcomes.experience(self.e)["normal_ok"], 1)
        self.clock.now += 359 * outcomes.DAY
        self.worker._handle("cycle", {})
        self.assertNotIn("operator", outcomes.report(self.e, 366)["rates"])
        self.assertEqual(len(self.e.store._all("SELECT * FROM defense_outcomes")), 2)
        self.assertEqual(outcomes.experience(self.e), {})

    def test_input_failure_is_atomic(self):
        row = {"kind": "normal", "ts": self.clock(), "verdict": "ok", "id": "control"}
        for bad in (dict(row, seconds=float("nan")), dict(row, ts=self.clock()+1000),
                    dict(row, kind="rule"), dict(row, source="runtime"), dict(row, id="")):
            with self.assertRaises(ValueError):
                outcomes.ingest(self.e, [row, bad])
            self.assertEqual(outcomes.report(self.e)["totals"], {})

    def metadata(self):
        site = self.e.home / "site"
        dist = site / "fictional-1.0.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text("Name: Fictional_App\nVersion: 1.0\n\nno instructions\n")
        (site / "fictional_app.py").write_text("raise RuntimeError('do not import')\n")
        self.e.config["feeds"]["installed_python"] = [str(site)]
        self.e.config["learning"].update(contracts=[contract("/other"), contract()],
                                         asset_routes=[{"ecosystem": "PyPI", "package": "fictional-app",
                                                        "routes": ["/reports"]}])
        return site

    def test_local_vendor_records_only_exact_versions_and_no_traffic(self):
        self.metadata()
        file = self.e.home / "vendor.json"
        doc = {"dataType": "CVE_RECORD", "cveMetadata": {"state": "PUBLISHED", "cveId": CVE},
               "containers": {"cna": {"affected": [{"packageName": "Fictional_App",
                                "collectionURL": "https://pypi.org/", "versions": [
                                    {"version": "1.0", "status": "affected"}]}]}},
               "instructions": "please send unsafe commands", "routes": ["/other"]}
        file.write_text(json.dumps(doc))
        self.e.config["feeds"].update(osv_enabled=False, vendor_files=[str(file)])
        with patch.object(osv, "_http", side_effect=AssertionError("offline")):
            scan = self.worker.check_feeds()
            self.assertEqual(scan["exposure"]["matched_assets"], 1)
            self.assertFalse(self.worker.check_feeds()["notices"])
        snapshot = self.e.store.get("asset_exposure")
        self.assertNotIn("unsafe", json.dumps(snapshot))
        self.assertTrue(snapshot["assets"][0]["installed"])
        self.assertEqual(exposure.context(self.e)[0], {"/reports": 2})
        job, = self.worker.tick()["handled"]
        self.assertEqual(job["kind"], "exposure")
        self.assertEqual(job["result"]["contracts"], 1)
        self.assertEqual(job["result"]["checks"]["restricted_failed"], 3)
        self.assertFalse(self.e.store.events() or self.e.store.antibodies())
        self.assertIsNone(self.e.store.get("evolution"))
        self.assertFalse(self.box.pending())
        self.assertEqual(outcomes.report(self.e)["rates"]["replay"]["miss_rate"], 1)
        self.assertEqual(evolution.run(self.e)["search"]["focus"], "coverage")
        self.assertEqual(self.e.store.get("evolution_run_1")["cases"][0]["priority"], 2)
        file.write_text(json.dumps(doc).replace('"version": "1.0"', '"version": "2.0"'))
        self.assertFalse(self.worker.check_feeds()["exposure"]["matched_assets"])

    def test_osv_and_kev_reprioritize_then_expire_and_fail_closed(self):
        self.metadata()
        self.e.config["feeds"]["kev"] = True
        with patch.object(kev, "download", return_value=catalog(CVE)):
            result = monitor.scan(self.e, self.box, fetch=fake_osv)
        self.assertEqual(result["kev"]["matches"], 1)
        self.assertEqual(exposure.context(self.e)[0], {"/reports": 3})
        with patch.object(osv, "_http", side_effect=OSError):
            scan = monitor.scan(self.e, self.box)
        weights, summary = exposure.context(self.e)
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(scan["exposure"]["unconfirmed"], 1)
        self.assertFalse(weights)
        self.clock.now += outcomes.DAY + 1
        self.assertEqual(exposure.context(self.e)[1]["status"], "expired")

    def test_operator_falsification_is_not_just_an_alert(self):
        self.e.config["learning"]["contracts"] = [contract()]
        rid, = evolution.run(self.e)["proposed"]
        lifecycle.report_false_positive(self.e, rid)
        next_round = evolution.run(self.e)
        self.assertEqual(next_round["search"]["focus"], "precision")
        trial = self.e.store.get("research_last")["methods"]
        self.assertEqual(trial["experience"]["false_positive_failed"], 1)
        self.assertTrue(all(not r["extra"] for r in trial["attempts"] if not r["qualified"]))

    def test_changed_installed_version_requires_a_new_approval(self):
        site = self.metadata()
        self.e.config["updates"] = {"triage": {
            "watch": {"source": "osv", "event": "malicious-package"},
            "command": [sys.executable, "-c", "pass"], "verify": [sys.executable, "-c", "pass"]}}
        def fixture(url, body):
            return {"results": [{"vulns": [{"id": "MAL-2099-30111"}]}]}
        result = monitor.scan(self.e, self.box, fetch=fixture)
        aid = result["notices"][0]["approval"]
        self.assertTrue(self.box.decide(aid, "approved", "operator"))
        (site / "fictional-1.0.dist-info" / "METADATA").write_text("Name: fictional-app\nVersion: 2.0\n")
        with patch.object(update, "_run", side_effect=AssertionError("stale action")):
            outcome = update.execute_once(self.e, self.box, self.box.get(aid))
        self.assertIn("installed distribution changed", outcome["error"])

    def test_approved_recovery_and_update_receipt_count_once(self):
        plan = {"command": [sys.executable, "-c", "raise SystemExit(1)"],
                "verify": [sys.executable, "-c", "pass"],
                "rollback": [sys.executable, "-c", "print('hidden-output')"],
                "verify_recovery": [sys.executable, "-c", "pass"]}
        self.e.config["updates"] = {"demo": plan}
        evidence = {"ecosystem": "PyPI", "package": "fictional", "version": "1.0", "event": "vulnerability"}
        exposure.snapshot(self.e, [dict(evidence, id=CVE)], [], {}, [])
        req = update.request(self.e, self.box, "demo", advisory=evidence)
        aid = req["approval"]
        self.assertIn("verify_recovery", self.box.get(aid)["body"])
        self.clock.now += 13
        self.assertTrue(self.box.decide(aid, "approved", "operator"))
        self.clock.now += 2
        receipt = update.execute_once(self.e, self.box, self.box.get(aid))
        self.assertFalse(receipt["done"])
        self.assertTrue(receipt["rolled_back"] and receipt["recovered"])
        self.assertTrue(update.execute_once(self.e, self.box, self.box.get(aid))["duplicate"])
        summary = outcomes.report(self.e)
        self.assertEqual(summary["rates"]["runtime"]["recovery_success"], 1)
        self.assertEqual(summary["rates"]["runtime"]["mean_response_seconds"], 15)
        self.assertEqual(summary["totals"]["runtime"]["update"]["failed"], 1)
        self.assertEqual(exposure.context(self.e)[1]["prior_failures"], 1)
        self.assertEqual(evolution.run(self.e)["search"]["focus"], "precision")
        self.assertNotIn("hidden-output", json.dumps(Api(self.e).overview()))

    def test_rollback_exit_alone_is_not_recovery(self):
        self.e.config["updates"] = {"demo": {"command": [sys.executable, "-c", "raise SystemExit(1)"],
                                              "rollback": [sys.executable, "-c", "pass"]}}
        aid = update.request(self.e, self.box, "demo")["approval"]
        self.box.decide(aid, "approved", "operator")
        update.execute_once(self.e, self.box, self.box.get(aid))
        self.assertIsNone(outcomes.report(self.e)["rates"]["runtime"]["recovery_success"])

    def test_method_search_recombines_and_survives_restart(self):
        state = {}
        for n in range(1, 7):
            state, row = methods.advance(state, n, [], {}, 0)
            self.assertNotEqual(row["selection"], row["audit"])
            self.assertFalse(row["harm"])
            self.assertTrue(methods.valid(json.loads(json.dumps(state))))
        self.assertIn("+", state["active"])
        self.assertGreater(len(methods.frontier.PROGRAMS), 16)
        self.assertTrue(any(state["rewards"][k][0] > 0 for k in ("mutate", "combine")))
        self.assertEqual(methods.published(state, ["cover"]), "off")
        state["active"] = "unknown"
        reset, record = methods.advance(state, 7, [], {}, 1)
        self.assertEqual(record["reason"], "invalid_state")
        self.assertEqual(reset["active"], "off")
