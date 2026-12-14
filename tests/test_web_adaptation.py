"""Isolated site learning, account attribution, regression replay and reversible approvals."""
from __future__ import annotations

import asyncio
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config, edge, notify
from dynamic_immunity.adapters import asgi, wsgi
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install as install, web_users as users, web_watch as watch
from dynamic_immunity.innate import web_profile as web, web_transfer as transfer
from test_engine import Clock


def event(target="/reports?scope=all", ip="192.0.2.1", **kwargs):
    return http_event("GET", target, {}, client_ip=ip, **kwargs)


def file(home, label, records):
    path = home / (label + ".jsonl")
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    return path


def row(value, name="view", positive=False):
    return {"method": "GET", "target": f"/orders?{name}={value}", "positive": positive}


class Home(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        config.init_home(self.home, {"mode": "enforce", "defender": {"providers": []},
                                     "learning": {"corpus_sample": 0}})
        self.clock = Clock(now=20000*users.DAY+7200)
        self.e = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.e.store.close())

    def reopen(self):
        self.e.store.close()
        self.e = Engine(self.home, clock=self.clock)

    def command(self, *args, status=0):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["--home", str(self.home), *map(str, args)]), status)
        return json.loads(out.getvalue())


class Accounts(Home):
    def visit(self, ev=None, who="operator-991", tenant="shop-219", status=200):
        ev = ev or event()
        result = self.e.evaluate_authenticated(ev, tenant=tenant, subject=who)
        if status is not None:
            self.e.feedback(ev.id, status=status)
        return [r.rule for r in result.reasons if r.rule.startswith("web.user.")]

    def enroll(self):
        for day in range(7):
            self.assertFalse(self.visit(event(ip="192.0.2." + str(day+1))))
            self.clock.now += users.DAY

    def test_opaque_tenant_scoped_history_across_processes_and_addresses(self):
        self.enroll()
        ref = users.reference(self.e, "shop-219", "operator-991")
        self.reopen()
        self.assertEqual(users.reference(self.e, "shop-219", "operator-991"), ref)
        self.assertFalse(self.visit(event("/reports?scope=one", "192.0.2.98")))
        self.assertEqual(self.visit(event("/invoices")), ["web.user.operation"])
        self.assertFalse(self.visit(event("/invoices"), who="another-user"))
        self.assertFalse(self.visit(event("/invoices"), tenant="another-tenant"))
        self.assertEqual(len(users.review(self.e)["recent"]), 3)
        raw = json.dumps([tuple(r) for r in self.e.store._all("SELECT * FROM web_users")])
        for secret in ("operator-991", "shop-219", "reports", "scope", "invoices", "192.0.2."):
            self.assertNotIn(secret, raw)
        self.assertNotIn("operator-991", json.dumps(notify.recent(self.home)))

    def test_only_successful_confirmed_days_can_teach_the_baseline(self):
        for _ in range(9):
            self.visit(status=403)
            self.visit(status=None)
            self.clock.now += users.DAY
        self.assertFalse(self.visit(event("/changed")))
        ref = users.reference(self.e, "shop-219", "operator-991")
        self.assertIsNone(users.review(self.e, ref)["baseline"])
        dry = event(dry_run=True)
        self.visit(dry, who="dry-run-user", status=None)
        self.assertEqual(len(users.review(self.e)["recent"]), 1)

    def test_drift_cannot_approve_itself_or_reuse_an_older_proof(self):
        self.enroll()
        ref = users.reference(self.e, "shop-219", "operator-991")
        for i in range(4):
            self.assertIn("web.user.operation", self.visit(event("/new-desk")))
            report = users.review(self.e, ref)
            if i < 2:
                self.assertIsNone(report["candidate"])
            if i == 2:
                stale = report["candidate"]["proof"]
            self.clock.now += users.DAY
        with self.assertRaises(ValueError):
            users.accept(self.e, ref, stale)
        with patch.object(cli, "_engine", return_value=self.e):
            self.command("web-users", "--accept", ref, report["candidate"]["proof"])
        self.reopen()
        self.assertFalse(self.visit(event("/new-desk")))
        self.assertFalse(self.visit())
        with self.assertRaises(ValueError):
            users.accept(self.e, ref, report["candidate"]["proof"])

    def test_timing_and_volume_are_tags_with_daily_alert_deduplication(self):
        self.enroll()
        self.clock.now += 7 * 3600
        for _ in range(25):
            result = self.visit()
        self.assertIn("web.user.schedule", result)
        self.assertIn("web.user.volume", result)
        alerts = [r for r in notify.recent(self.home, 100) if r["kind"] == "web-user-change"]
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(r["signal"] in ("schedule", "volume") for r in alerts))

    def test_forget_and_expiry_make_late_feedback_inert(self):
        self.enroll()
        latest = event()
        self.visit(latest, status=None)
        ref = users.reference(self.e, "shop-219", "operator-991")
        users.forget(self.e, ref)
        self.visit()
        self.e.feedback(latest.id, status=200)
        self.assertEqual(sum(r["success"] for r in users.review(self.e, ref)["days"].values()), 1)
        self.clock.now += users.RETENTION * users.DAY
        users.prune(self.e)
        self.assertFalse(users.review(self.e)["recent"])
        self.assertFalse(self.e.store._all("SELECT 1 FROM web_users"))

    def test_wsgi_identity_comes_only_from_the_application(self):
        def app(env, start):
            start("200 OK", [])
            return [b"ok"]
        env = {"PATH_INFO": "/orders", "REQUEST_METHOD": "GET", "wsgi.input": io.BytesIO(),
               "REMOTE_ADDR": "192.0.2.43", "HTTP_X_USER": "unverified"}
        middleware = wsgi.ImmunityMiddleware(app, self.e, authenticated_user=lambda e: e.get("verified"))
        self.assertEqual(list(middleware(env, lambda *a: None)), [b"ok"])
        self.assertEqual(users.review(self.e)["recent"], [])
        env["verified"] = ("tenant", "member")
        list(middleware(env, lambda *a: None))
        self.assertEqual(users.review(self.e)["recent"][0]["ref"], users.reference(self.e, "tenant", "member"))

    def test_asgi_account_feedback_crosses_the_worker_boundary(self):
        async def app(scope, receive, send):
            await send({"type":"http.response.start", "status":200, "headers":[]})
            await send({"type":"http.response.body", "body":b"ok"})
        async def receive():
            return {"type":"http.request", "body":b""}
        async def send(message):
            pass
        guard = asgi.ImmunityMiddleware(app, self.e, authenticated_user=lambda s: s["verified"])
        asyncio.run(guard({"type":"http", "path":"/reports", "verified":("one", "member")}, receive, send))
        ref = users.reference(self.e, "one", "member")
        self.assertEqual(next(iter(users.review(self.e, ref)["days"].values()))["success"], 1)

    def test_bad_identity_resolver_does_not_override_ordinary_denial(self):
        from dynamic_immunity.engine import Decision
        def broken(env):
            raise RuntimeError("confidential")
        guard = wsgi.ImmunityMiddleware(lambda *a: self.fail("should remain blocked"), self.e,
                                       authenticated_user=broken)
        result = []
        with patch.object(self.e, "evaluate", return_value=Decision("deny", "normal", "p", "e")):
            list(guard({"wsgi.input":io.BytesIO()}, lambda code, headers: result.append(code)))
        self.assertTrue(result[0].startswith("403"))
        self.assertNotIn("confidential", str(notify.recent(self.home)))


class Profiles(Home):
    def fixtures(self, prefix, fields, usual, held, base=0):
        return (file(self.home, prefix+"-train", [row(i+base,fields[i%len(fields)]) for i in range(1100)]),
                file(self.home, prefix+"-cal", [row(i+base,fields[i%len(fields)]) for i in range(1100,1400)]),
                file(self.home, prefix+"-val", [row(i+base,usual) for i in range(1500,2530)]
                     + [row(i+base,held,True) for i in range(6)]))

    def first(self):
        a,b,val = self.fixtures("a", ["view"], "view", "preview")
        receipt = install.prepare(self.e, "contract", val, a, b)
        proof = receipt["proof"]
        install.change(self.e, proof)
        return proof, val

    def update(self, regression):
        a,b,val = self.fixtures("b", ["view", "format"], "format", "future")
        return install.prepare(self.e, "contract", val, a, b, regression=[regression]), val

    def denied(self, field):
        return self.e.evaluate(event("/orders?"+field+"=500", dry_run=True)).blocked

    def test_without_verified_regression_neither_prepare_nor_approval_can_replace_the_live_model(self):
        original, archive = self.first()
        a,b,val = self.fixtures("b", ["view", "format"], "format", "future")
        with self.assertRaises(ValueError):
            install.prepare(self.e, "contract", val, a, b)
        changed = file(self.home, "edited", [row(i) for i in range(1200)])
        with self.assertRaises(ValueError):
            install.prepare(self.e, "contract", val, a, b, regression=[changed])
        self.assertTrue(self.denied("format"))
        self.assertEqual(install.status(self.e)["approved"]["proof"], original)
        self.assertTrue(archive.is_file())

    def test_previously_blocked_positive_cannot_be_reclassified_during_training(self):
        _, archive = self.first()
        a,b,val = self.fixtures("b", ["view", "format", "preview"], "format", "future")
        result = install.prepare(self.e, "contract", val, a, b, regression=[archive])
        self.assertEqual(result["regression"][0]["lost"], 6)
        self.assertIsNone(result["proof"])
        self.assertTrue(self.denied("preview"))
        self.assertTrue(self.denied("format"))

    def test_paired_swap_refreshes_other_workers_and_rollback_is_one_step(self):
        initial, old = self.first()
        result, newer = self.update(old)
        other = Engine(self.home, clock=self.clock)
        self.addCleanup(other.store.close)
        self.assertTrue(self.denied("format"))
        self.assertEqual(result["changes"]["restored"], 1030)
        self.assertEqual(result["regression"][0]["lost"], 0)
        self.reopen()
        install.change(self.e, result["proof"])
        self.assertFalse(self.denied("format"))
        self.assertTrue(self.denied("preview"))
        self.clock.now += 10
        self.assertFalse(other.evaluate(event("/orders?format=1", dry_run=True)).blocked)
        self.assertEqual(len(install.status(self.e)["approved"]["cohorts"]), 2)
        self.assertEqual(edge.snapshot(self.e)["format"],2)
        self.assertTrue(newer.is_file())
        self.reopen()
        with self.assertRaises(ValueError):
            install.change(self.e, initial, rollback=True)
        install.change(self.e, result["proof"], rollback=True)
        self.assertTrue(self.denied("format"))
        self.assertEqual(install.status(self.e)["approved"]["proof"], initial)

    def test_stale_approval_and_missing_archive_are_rejected(self):
        _, first = self.first()
        result, second = self.update(first)
        self.e.bump_rules()
        with self.assertRaises(ValueError):
            install.change(self.e, result["proof"])
        result, second = self.update(first)
        install.change(self.e, result["proof"])
        a,b,val = self.fixtures("c", ["view", "format", "q"], "q", "unknown")
        with self.assertRaises(ValueError):
            install.prepare(self.e, "contract", val,a,b,regression=[second])
        fresh = install.prepare(self.e, "contract", val,a,b,regression=[first,second])
        self.assertTrue(fresh["proof"])

    def test_crossfit_and_context_share_the_approved_runtime(self):
        train, cal, _ = self.fixtures("b", ["view"], "view", "unknown")
        model, seen, stats = install.build(self.e, "crossfit", train, cal, b"6"*32)
        self.assertEqual(len(model["fold_peaks"]), 4)
        self.assertEqual(model["threshold"], 1+max(model["fold_peaks"]))
        self.assertFalse(web.Runtime(model).use_history)
        self.assertEqual(stats["training"], 1100)
        self.assertEqual(len(seen), 1400)

    def test_guarded_channels_require_local_review_and_survive_restart(self):
        fit, cal, labelled = self.fixtures("guarded", ["view"], "view", "extra")
        before = install.baseline("crossfit")
        candidate = self.command("web-profile", "--prepare", "guarded", "--train", fit,
                                 "--calibrate", cal, "--validate", labelled)
        self.assertEqual(candidate["evidence"]["additional_clean"], 0)
        self.assertEqual(candidate["evidence"]["additional"], 6)
        self.assertFalse(install.installed(self.e))
        proof = candidate["proof"]
        self.assertTrue(proof)
        with self.assertRaises(ValueError):
            install.change(self.e, "0"*64)
        install.change(self.e, proof)
        self.reopen()
        runtime = install.installed(self.e)
        self.assertEqual([len(row) for row in runtime.model["fold_peaks"]], [4, 4])
        self.assertEqual(runtime.model["threshold"], 1)
        self.assertTrue(self.denied("extra"))
        self.assertFalse(self.denied("view"))
        self.assertEqual(install.baseline("crossfit"), before)
        with patch.dict(install.GUARDED, margin_percent=100):
            self.assertEqual(install.baseline("crossfit"), before)
            self.assertIsNone(install.installed(self.e))
        install.change(self.e, proof, withdraw=True)
        self.assertFalse(self.denied("extra"))

    def test_guarded_rejects_new_clean_hits_and_mismatched_representations(self):
        fit, cal, labelled = self.fixtures("deny", ["view"], "extra", "extra")
        result = install.prepare(self.e, "guarded", labelled, fit, cal)
        self.assertGreater(result["evidence"]["additional_clean"], 0)
        self.assertIsNone(result["proof"])
        spec = json.loads(install.ADAPTIVE.read_bytes())["cross_fit"]
        with self.assertRaises(ValueError):
            transfer.cross_fit_scores([web.Program(spec), web.Program(dict(spec, bands=[1]))], [])
        self.assertEqual(install.guarded_cut([7, 11, 10, 10]), 18)
        self.assertRaises(ValueError, install.guarded_cut, [True]*4)
        self.assertRaises(ValueError, install.guarded_cut, [1, 2, 3])

    def test_extension_requires_its_own_evidence_and_approval(self):
        fit, cal, plain = self.fixtures("extension", ["view"], "view", "extra")
        # The other optional channel detects these. Its evidence cannot qualify this one.
        self.assertIsNone(install.prepare(self.e, "extension", plain, fit, cal)["proof"])
        clean = [row(i) for i in range(1500, 2530)]
        held = [row(f"north-shipments-{i}", "extra", True) for i in range(6)]
        bad = file(self.home, "bad", clean + held + [row("north-shipments-21", "extra")])
        self.assertIsNone(install.prepare(self.e, "extension", bad, fit, cal)["proof"])
        labels = file(self.home, "independent", clean + held)
        pending = self.command("web-profile", "--prepare", "extension", "--train", fit,
                               "--calibrate", cal, "--validate", labels)
        self.assertEqual(pending["evidence"]["additional"], 6)
        self.assertFalse(install.installed(self.e))
        proof = pending["proof"]
        self.assertTrue(proof)
        install.change(self.e, proof)
        self.reopen()
        model = install.installed(self.e).model
        self.assertEqual(model["variant"], "extension")
        self.assertEqual(model["program"]["score"], install.GUARDED["extension"])
        self.assertEqual(model["threshold"], install.guarded_cut(model["fold_peaks"]))
        self.assertNotEqual(install.baseline("guarded"), install.baseline("extension"))
        self.assertFalse(self.denied("extra"))
        self.assertTrue(self.e.evaluate(event("/orders?extra=north-shipments-99", dry_run=True)).blocked)
        with patch.dict(install.GUARDED, margin_percent=100):
            self.assertIsNone(install.installed(self.e))
        install.change(self.e, proof, withdraw=True)
        self.assertIsNone(install.installed(self.e))

    def stage(self):
        self.first()
        inbox = self.home / "incoming"
        inbox.mkdir()
        self.command("web-profile", "--watch", inbox)
        a, b, val = self.fixtures("new", ["view", "format"], "format", "future")
        self.command("web-profile", "--stage", "contract", "--train", a, "--calibrate", b,
                     "--validate", val, "--regression", self.home/"a-val.jsonl")
        return inbox

    def test_scheduled_retraining_survives_restart_and_waits_for_approval(self):
        from dynamic_immunity.defender.loop import Defender
        self.stage()
        self.reopen()
        Defender(self.e)._handle("cycle", {})
        proposal = install.status(self.e)["pending"]
        self.assertTrue(self.denied("format"))
        self.assertEqual(watch.refresh(self.e)["skipped"], "already evaluated")
        self.assertEqual(watch.status(self.e)["outcome"], "review")
        install.change(self.e, proposal["proof"])
        self.assertFalse(self.denied("format"))
        self.assertEqual(watch.refresh(self.e)["skipped"], "different incumbent")

    def test_watch_does_not_accept_changed_files_or_arbitrary_paths(self):
        inbox = self.stage()
        manifest = json.loads((inbox/"ready.json").read_bytes())
        path = inbox/(manifest["validate"]+".jsonl")
        path.write_text("{}\n")
        self.assertIn("invalid", watch.refresh(self.e)["skipped"])
        manifest["validate"] = "../unexpected"
        (inbox/"ready.json").write_text(json.dumps(manifest))
        self.assertEqual(watch.refresh(self.e), {"skipped":"invalid manifest"})
        self.assertNotIn("pending", install.status(self.e))
        self.assertTrue(self.denied("format"))

    def test_concurrent_cancellation_cannot_commit(self):
        self.stage()
        original = install._candidate
        def cancel(*args):
            result = original(*args)
            watch.configure(self.e, None)
            return result
        with patch.object(install, "_candidate", side_effect=cancel):
            self.assertIn("superseded", watch.refresh(self.e)["skipped"])
        self.assertNotIn("pending", install.status(self.e))
        self.assertFalse(watch.status(self.e)["enabled"])

    def test_local_history_learns_only_from_labeled_misses(self):
        rows = [row(i) for i in range(1100)]
        rows.extend(row("amber:violet-" + str(i), "view", True) for i in range(20))
        train = file(self.home, "site", rows)
        cal = file(self.home, "more", [row(i) for i in range(1200, 1500)])
        model, _, _ = install.build(self.e, "history", train, cal, b"0"*32)
        matcher = web.Runtime(model)
        self.assertNotIn("violet", json.dumps(model))
        self.assertFalse(matcher.matches(event("/orders?view=507").view, "ip:192.0.2.1", 10))
        self.assertTrue(matcher.matches(event("/orders?view=amber:violet-998").view, "ip:192.0.2.1", 10))

    def test_discard_never_changes_the_active_site(self):
        initial, previous = self.first()
        candidate, _ = self.update(previous)
        with self.assertRaises(ValueError):
            install.discard(self.e, initial)
        install.discard(self.e, candidate["proof"])
        self.assertTrue(self.denied("format"))
        self.assertNotIn("pending", install.status(self.e))


class Transfer(unittest.TestCase):
    def test_token_privacy_limits_and_distinct_evidence(self):
        words = list(transfer.tokens("orange:blue"))
        self.assertFalse("orange" in str(words))
        self.assertEqual(len(list(transfer.tokens("a "*5000))), 96)
        patterns = [["v",*words], ["v",*transfer.tokens("plum:")], ["v",*transfer.tokens("red.")]]
        guard = transfer.Matcher(patterns)
        self.assertTrue(guard.hit(["", "orange:blue", "", []]))
        self.assertFalse(guard.hit(["", "plum:", "red.", []]))
        self.assertFalse(guard.hit(["", "", "", ["plum:plum:"]]))
        self.assertTrue(guard.hit(["", "", "", ["plum:red."]]))
        self.assertTrue(guard.hit(["", "", "", ["plum:"]], corroborate=False))

    def test_no_raw_literals_or_unknown_fields_or_duplicate_records(self):
        for bad in ([], [["v","leak","D"]], [["S","D","D"]], [["p","S","D"]]*2):
            with self.assertRaises(ValueError):
                transfer.Matcher(bad)

    def test_clean_veto_and_distinct_support(self):
        sample = ["/", "orange:blue", "", []]
        a = lambda: ((i,sample) for i in range(12))
        empty = lambda: iter(())
        self.assertTrue(transfer.fit(a, empty)["patterns"])
        self.assertFalse(transfer.fit(lambda: iter([(1,sample)] * 100), empty)["patterns"])
        self.assertFalse(transfer.fit(a, a)["patterns"])
