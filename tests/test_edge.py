"""The engine's side of an edge: what it publishes, and what it does with the requests the edge passed."""

import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from dynamic_immunity import config as cfg
from dynamic_immunity import edge, notify
from dynamic_immunity.adapters import authz
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event

from test_engine import BROWSER, Clock, get, make_engine

ATTACK = "/search?q=1%27+union+select+password+from+users--"


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def passed(directory, *records):
    directory.mkdir(parents=True, exist_ok=True)
    with open(directory / edge.PASSED_NAME, "a", encoding="utf-8") as out:
        for record in records:
            out.write(json.dumps(record) + "\n")


class Policy(unittest.TestCase):
    def test_it_names_who_is_blocked_who_is_suspect_and_every_rule(self):
        engine, clock = make_engine()
        get(engine, "/projects/1", ip="198.51.100.1")                    # nothing against this one
        get(engine, ATTACK, ip="198.51.100.2")                           # one refusal: under watch
        engine.escalate("ip:198.51.100.3", stage="blocked", seconds=600)
        policy = edge.snapshot(engine)
        self.assertEqual(policy["format"], 1)
        self.assertEqual(policy["blocked"], {"198.51.100.3": clock.now + 600})
        # A blocked client is under suspicion as well: it still is when the block runs out.
        self.assertEqual(policy["suspect"], ["198.51.100.2", "198.51.100.3"])
        self.assertEqual(policy["refer_all"], [])
        self.assertIn("/.env", policy["decoys"])
        self.assertEqual(policy["tokens"], engine._token_forms())
        self.assertEqual([rule["id"] for rule in policy["rules"]],
                         [rule.id for rule in engine.rules if rule.applies_to("server")])
        self.assertIn("copy", policy["legacy_entities"])
        self.assertIn("cookie", policy["secret_headers"])
        json.dumps(policy)                                                # it is a file format

    def test_a_stage_that_is_only_held_counts_and_one_that_decayed_does_not(self):
        engine, clock = make_engine()
        get(engine, ATTACK, ip="198.51.100.2")
        clock.now += 600                    # the danger has decayed below the threshold; the stage is held
        self.assertEqual(edge.snapshot(engine)["suspect"], ["198.51.100.2"])
        clock.now += 3 * 3600
        self.assertEqual(edge.snapshot(engine)["suspect"], [])

    def test_the_edge_is_told_when_it_may_pass_nothing(self):
        observing, _ = make_engine(mode="observe")
        self.assertTrue(edge.snapshot(observing)["refer_all"])
        engine, _ = make_engine()
        event = get(engine, "/")[0]
        engine.escalate(event.principals[1], stage="quarantine")          # a fingerprint, not an address
        policy = edge.snapshot(engine)
        self.assertEqual(len(policy["refer_all"]), 1)
        self.assertEqual(policy["blocked"], {})

    def test_the_file_is_replaced_in_one_step_and_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "edge" / "policy.json"
            edge.write({"format": 1, "rules": []}, path)
            edge.write({"format": 1, "rules": [{"id": "r"}]}, path)
            self.assertEqual(json.loads(path.read_text())["rules"], [{"id": "r"}])
            self.assertEqual(os.listdir(path.parent), ["policy.json"])
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o077, 0)


class Passed(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.directory = self.engine.home / "edge"

    def take(self):
        return edge.ingest(self.engine, self.directory / edge.PASSED_NAME)

    def test_counts_become_the_clients_history(self):
        start = self.clock.now - 900
        passed(self.directory, {"t": start, "ip": "198.51.100.9", "n": 4}, {"t": start + 5, "ip": "198.51.100.9", "n": 3})
        self.assertEqual(self.take(), {"lines": 2, "requests": 7, "samples": 0, "missed": 0})
        state = self.engine.store.principal("ip:198.51.100.9")
        self.assertEqual((state["hits"], state["first_seen"]), (7, start))
        self.assertEqual(self.engine.standing(state, self.clock.now, "server"), "clean")
        self.assertEqual(self.take()["lines"], 0)                         # read once
        passed(self.directory, {"t": self.clock.now, "ip": "198.51.100.9", "n": 2})
        self.assertEqual(self.take()["requests"], 2)
        self.assertEqual(self.engine.store.principal("ip:198.51.100.9")["hits"], 9)

    def test_a_sample_is_a_candidate_for_normal_traffic(self):
        passed(self.directory, {"t": self.clock.now, "ip": "198.51.100.9", "method": "GET",
                                "target": "/projects/42?tab=activity", "headers": {"host": "app.test", "cookie": ""}})
        self.assertEqual(self.take(), {"lines": 1, "requests": 0, "samples": 1, "missed": 0})
        rows = self.engine.store.corpus_rows("server")
        self.assertEqual([row[1] for row in rows], ["ip:198.51.100.9"])
        self.assertIn("/projects/42", rows[0][0])
        self.assertEqual(self.engine.store.count_events(), 0)

    def test_a_sample_that_should_not_have_passed_is_acted_on_and_reported(self):
        passed(self.directory, {"t": self.clock.now, "ip": "198.51.100.9", "method": "GET", "target": ATTACK,
                                "headers": {"host": "app.test"}})
        self.assertEqual(self.take()["missed"], 1)
        self.assertGreater(self.engine.store.principal("ip:198.51.100.9")["danger"], 0)
        self.assertEqual(self.engine.store.count_events(flagged=1), 1)
        self.assertEqual(self.engine.store.corpus_rows("server"), [])
        self.assertEqual([a["missed"] for a in notify.recent(self.engine.home) if a["kind"] == "edge-missed"], [1])

    def test_what_a_client_under_suspicion_sent_is_recorded_and_is_not_normal_traffic(self):
        get(self.engine, "/.env", ip="198.51.100.9")                      # a decoy: quarantined from here on
        self.assertEqual(self.engine.store.count_events(), 1)
        for index in range(3):                                            # passed before the edge was told
            passed(self.directory, {"t": self.clock.now, "ip": "198.51.100.9", "method": "GET",
                                    "target": f"/projects/{index}", "headers": {"host": "app.test"}})
        self.assertEqual(self.take()["missed"], 0)
        self.assertEqual(self.engine.store.corpus_rows("server"), [])
        self.assertEqual(self.engine.store.count_events(), 4)

    def test_a_line_that_cannot_be_used_stops_nothing(self):
        for bad in ({"ip": "198.51.100.9", "n": None}, {"ip": "198.51.100.9", "n": "many"}, {"ip": 7, "t": "x", "n": 1},
                    {"t": 1, "ip": "198.51.100.9", "target": 5, "headers": [1, 2]},
                    {"t": 1, "ip": "198.51.100.9", "target": "/a", "headers": "no"}):
            passed(self.directory, bad)
        passed(self.directory, {"t": 2, "ip": "198.51.100.9", "n": 4})
        self.assertEqual(self.take()["requests"], 4)
        self.assertEqual(self.take()["lines"], 0)                         # and none of it is read again
        self.assertEqual(self.engine.store.principal("ip:198.51.100.9")["hits"], 4)

    def test_a_new_file_longer_than_the_old_one_is_read_from_its_start(self):
        passed(self.directory, *({"t": 1, "ip": "198.51.100.9", "n": 1} for _ in range(10)))
        self.assertEqual(self.take()["requests"], 10)
        (self.directory / edge.PASSED_NAME).write_text(
            "".join(json.dumps({"t": 2, "ip": "198.51.100.10", "n": 1}) + "\n" for _ in range(30)))
        self.assertEqual(self.take()["requests"], 30)

    def test_lines_that_are_not_records_and_a_file_started_again(self):
        passed(self.directory, {"t": 1, "ip": "198.51.100.9", "n": 1})
        with open(self.directory / edge.PASSED_NAME, "a", encoding="utf-8") as out:
            out.write("not json\n[1, 2]\n{\"n\": 5}\n{\"t\": 2, \"ip\": \"198.51.100.9\", \"n\": 2")   # the last one unfinished
        self.assertEqual(self.take()["requests"], 1)
        with open(self.directory / edge.PASSED_NAME, "a", encoding="utf-8") as out:
            out.write("}\n")
        self.assertEqual(self.take()["requests"], 2)
        (self.directory / edge.PASSED_NAME).write_text(json.dumps({"t": 3, "ip": "198.51.100.9", "n": 6}) + "\n")
        self.assertEqual(self.take()["requests"], 6)                      # shorter than where reading stopped
        self.assertEqual(self.engine.store.principal("ip:198.51.100.9")["hits"], 9)

    def test_no_file_is_nothing_to_read(self):
        self.assertEqual(self.take()["lines"], 0)


class RateTheEdgeCounted(unittest.TestCase):
    def test_the_engine_goes_by_the_higher_count(self):
        engine, _ = make_engine()
        event = http_event("GET", "/projects/1", BROWSER, b"", "198.51.100.9")
        event.view["_rate"] = 61
        self.assertEqual([r.rule for r in engine.evaluate(event).reasons], ["reflex.burst"])
        event = http_event("GET", "/projects/1", BROWSER, b"", "198.51.100.10")
        event.view["_rate"] = 60
        self.assertEqual(engine.evaluate(event).reasons, [])

    def test_the_header_is_read_and_is_not_part_of_the_request(self):
        engine, _ = make_engine()
        server = authz.make_server(engine, ("127.0.0.1", 0))
        import http.client
        import threading
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            for rate in ("3", "9999", "many"):
                conn.request("GET", "/check", headers={**BROWSER, "X-Original-URI": "/projects/1",
                                                       "X-Original-Method": "GET", "X-Real-IP": "198.51.100.9",
                                                       "X-Immunity-Rate": rate})
                response = conn.getresponse()
                response.read()
                self.assertEqual(response.status, 204)      # a rate is a tag, not a refusal
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
        state = engine.store.principal("ip:198.51.100.9")
        self.assertEqual(state["hits"], 3)
        self.assertEqual(state["danger"], 8.0)              # from the one request that said 9999


class KeepingItCurrent(unittest.TestCase):
    def test_the_policy_is_written_when_it_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".immunity"
            clock = Clock()
            engine = Engine(home, config=cfg.init_home(home), clock=clock)
            try:
                companion = edge.Companion(engine)
                self.assertTrue(companion.step()["published"])
                path = home / "edge" / "policy.json"
                self.assertEqual(json.loads(path.read_text())["blocked"], {})
                self.assertFalse(companion.step()["published"])
                engine.escalate("ip:198.51.100.3", stage="blocked", seconds=600)
                self.assertTrue(companion.step()["published"])
                self.assertEqual(list(json.loads(path.read_text())["blocked"]), ["198.51.100.3"])
                clock.now += edge.HEARTBEAT
                self.assertTrue(companion.step()["published"])        # so that its age says the engine is alive
                passed(home / "edge", {"t": clock.now, "ip": "198.51.100.9", "n": 5})
                self.assertEqual(companion.step()["requests"], 5)
                # Whatever goes wrong with what the edge passed, the edge is still told who is blocked.
                engine.escalate("ip:198.51.100.4", stage="blocked", seconds=600)
                with unittest.mock.patch.object(edge, "ingest", side_effect=RuntimeError("cannot read")):
                    self.assertTrue(companion.step()["published"])
                self.assertIn("198.51.100.4", json.loads(path.read_text())["blocked"])
            finally:
                engine.store.close()



class PolicyFollowsTheRules(unittest.TestCase):
    """An edge that judges by itself reads its rules from the policy, so the policy must follow them."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        cfg.init_home(self.home)
        self.engine = Engine(self.home)
        self.addCleanup(self.engine.store.close)
        self.path = self.home / "edge" / "policy.json"

    def written(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def antibody(self, rule_id="ab-1"):
        self.engine.store.save_antibody({
            "id": rule_id, "state": "active", "origin": "defender", "surface": "server", "signature": rule_id,
            "rule": {"title": "Export", "surface": "server", "action": "deny", "danger": 20, "scope": "all",
                     "match": {"field": "path_clean", "op": "contains", "value": "/customers/export"}}})

    def test_nothing_is_written_until_somebody_asks_for_a_policy(self):
        self.antibody()
        self.engine.bump_rules()
        self.assertFalse(self.path.exists())
        self.assertFalse(self.engine.sync_policy())

    def test_the_policy_is_rewritten_when_rules_change_here(self):
        edge.write(edge.snapshot(self.engine), self.path)
        self.assertEqual([r["id"] for r in self.written()["engine"]["rules"] if r["origin"] != "innate"], [])
        self.antibody()
        self.engine.bump_rules()
        policy = self.written()
        rule = [r for r in policy["engine"]["rules"] if r["id"] == "ab-1"][0]
        self.assertEqual((rule["action"], rule["scope"], rule["state"], rule["origin"]), ("deny", "all", "active", "defender"))
        self.assertEqual(policy["rules_version"], self.engine.store.get("rules_version"))
        self.assertEqual(set(policy["config"]), set(edge.ENGINE_CONFIG))
        self.assertNotIn("defender", policy["config"])

    def test_the_policy_is_rewritten_when_rules_changed_in_another_process(self):
        edge.write(edge.snapshot(self.engine), self.path)
        other = Engine(self.home)       # stands for an edge, or any other process, that changed a rule
        self.addCleanup(other.store.close)
        self.antibody()
        other.store.put("rules_version", 1797009031.5)
        self.assertTrue(self.engine.sync_policy())
        self.assertEqual(self.written()["rules_version"], 1797009031.5)
        self.assertIn("ab-1", [r["id"] for r in self.written()["engine"]["rules"]])
        self.assertFalse(self.engine.sync_policy())


class EdgeCheckedAgainstTheEngine(unittest.TestCase):
    """What an edge that judges by itself wrote down about a request is what this engine reads in it."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        cfg.init_home(self.home)
        self.engine = Engine(self.home)
        self.addCleanup(self.engine.store.close)
        self.path = self.home / "edge" / "shadow.jsonl"
        self.path.parent.mkdir()

    def line(self, target, headers, **changes):
        """The line a faithful edge writes for this request."""
        view = edge.http_event("GET", target, dict(headers), b"", "203.0.113.7").view
        digests = {name: view["headers"][name] for name in view["headers"] if name in edge.SECRET_HEADERS}
        sent = [[name, "" if name.lower() in edge.SECRET_HEADERS else value] for name, value in headers]
        matched = [rule.id for rule in self.engine.rules if rule.applies_to("server") and rule.matches(view)]
        record = {"t": 1797009031.2, "method": "GET", "target": target, "headers": sent, "digests": digests,
                  "ip": "203.0.113.7", "rules_version": self.engine._version, "view": edge.view_digest(view),
                  "matched": matched, **changes}
        with open(self.path, "a", encoding="utf-8") as out:
            out.write(json.dumps(record) + "\n")

    HEADERS = [["Host", "shop.test"], ["User-Agent", "Mozilla/5.0"], ["Cookie", "sid=0123456789abcdef"]]

    def test_an_edge_that_reads_as_the_engine_does_raises_nothing(self):
        self.line("/projects/42?tab=activity", self.HEADERS)
        self.line("/search?q=1%27%20union%20select%20password%20from%20users--", self.HEADERS)
        self.assertEqual(edge.verify(self.engine, self.path), {"lines": 2, "checked": 2, "view": 0, "rules": 0})
        self.assertEqual(notify.recent(self.home), [])
        self.assertEqual(edge.verify(self.engine, self.path)["lines"], 0)       # each line is checked once

    def test_the_credential_itself_is_not_in_the_file(self):
        self.line("/projects/42", self.HEADERS)
        self.assertNotIn("0123456789abcdef", self.path.read_text(encoding="utf-8"))
        self.assertEqual(edge.verify(self.engine, self.path)["view"], 0)

    def test_a_view_read_differently_is_reported_with_the_request(self):
        self.line("/a/%2e%2e/admin", self.HEADERS, view="0" * 64)
        self.assertEqual(edge.verify(self.engine, self.path), {"lines": 1, "checked": 1, "view": 1, "rules": 0})
        alert = notify.recent(self.home)[-1]
        self.assertEqual((alert["kind"], alert["view"]), ("edge-diverged", 1))
        self.assertEqual(alert["examples"], [{"method": "GET", "target": "/a/%2e%2e/admin", "differs": "view"}])

    def test_a_rule_the_edge_did_not_match_is_reported(self):
        self.line("/search?q=1%27%20union%20select%20password%20from%20users--", self.HEADERS, matched=[])
        self.assertEqual(edge.verify(self.engine, self.path)["rules"], 1)
        self.assertEqual(notify.recent(self.home)[-1]["examples"][0]["differs"], "rules")

    def test_rules_are_not_compared_once_they_have_changed(self):
        self.line("/search?q=1%27%20union%20select%20password%20from%20users--", self.HEADERS, matched=[],
                  rules_version=12345.0)
        self.assertEqual(edge.verify(self.engine, self.path), {"lines": 1, "checked": 1, "view": 0, "rules": 0})

    def test_a_line_that_cannot_be_used_is_passed_over(self):
        with open(self.path, "a", encoding="utf-8") as out:
            out.write("not json\n{\"method\": \"GET\"}\n")
        self.line("/projects/42", self.HEADERS)
        self.assertEqual(edge.verify(self.engine, self.path), {"lines": 3, "checked": 1, "view": 0, "rules": 0})


if __name__ == "__main__":
    unittest.main()
