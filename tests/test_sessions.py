"""Explicit product grants, approval binding and isolation for live sessions."""
import base64
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import adapters, model, node, policy, release, sessions, stream
from dynamic_immunity.control.session_api import SessionAPI
from dynamic_immunity.control.session_products import VERSION, Directory, Session, arm_pages
from dynamic_immunity.onboarding import catalogs, setup
from dynamic_immunity.outbox import Outbox


def sso():
    return {"kind": "keycloak", "id": "sso", "realm": "office", "client_prefix": "company-",
            "source": {"origin": "https://id.example.invalid", "key_env": "DI_PRODUCT_READ"}}


def avd():
    return {"kind": "azure-sessions", "id": "desktops", "pool": "remote", "resource_group": "office",
            "subscription": "11111111-1111-1111-1111-111111111111",
            "source": {"origin": "https://management.azure.com", "key_env": "DI_PRODUCT_READ"}}


class Grants(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in
                         ("DI_PRODUCT_READ", "DI_PRODUCT_WRITE", "DI_ACTIVE", "DI_SUBJECT", "DI_RISK")})
        env.start()
        self.addCleanup(env.stop)


class Products(Grants):
    def test_setup_copies_only_session_grants_and_is_observation_only(self):
        engine, _ = make_engine()
        self.addCleanup(engine.store.close)
        def public():
            data = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + secrets.token_bytes(32)
            return "ssh-ed25519 " + base64.b64encode(data).decode()
        root = engine.home
        site, inventory, output = [root / filename for filename in ("site.json", "inventory.json", "draft.json")]
        original = {"tenant": "example", "canary": "pilot", "node": "site", "audience": "site",
                    "keys": {role: public() for role in release.ROLES}, "identity_env": "DI_SUBJECT",
                    "targets": ["iam.session", "vdi.session"]}
        site.write_bytes(model.canonical(original))
        inventory.write_bytes(model.canonical({"tenant": "example", "catalogs": [
            dict(sso(), bindings={"ignore": {"design": "ignore"}}), avd(), {"id": "jobs", "kind": "jenkins"}]}))
        with patch.object(Directory, "list", return_value=({}, [])) as opened, redirect_stdout(io.StringIO()) as log:
            self.assertEqual(cli.main(["onboard", "session-config", str(inventory), str(site), str(output),
                                        "--zone", "login"]), 0)
            opened.assert_not_called()
            draft = json.loads(output.read_bytes())
            self.assertEqual(json.loads(site.read_bytes()), original)
            self.assertEqual(draft["session_response"]["directories"],
                             [{"mode": "observe", "catalog": cfg} for cfg in [sso(), avd()]])
            self.assertEqual(set(draft["sources"]), {"sso", "desktops"})
            self.assertNotIn(os.environ["DI_PRODUCT_READ"], output.read_text())
            self.assertNotIn("example.invalid", log.getvalue())
            with self.assertRaises(FileExistsError):
                setup.session_config(inventory, site, output)
            opts = ["--home", str(root / "observer"), "control", "--config", str(output)]
            self.assertEqual(cli.main(opts + ["sessions"]), 0)
            self.assertEqual(opened.call_count, 2)
            self.assertEqual(cli.main(opts + ["session-status"]), 0)
            self.assertIn('"stage":"observing"', log.getvalue())
            original["tenant"] = "other"
            site.write_bytes(model.canonical(original))
            with self.assertRaises(ValueError):
                setup.session_config(inventory, site, root / "cross.json")
            self.assertFalse((root / "cross.json").exists())

    def test_directory_requires_fixed_authorized_scope_and_distinct_secrets(self):
        folder = Path.cwd()
        for cfg in [dict(sso(), redirect="https://elsewhere.invalid"), dict(sso(), client_prefix=""),
                    dict(sso(), realm="a/b"), dict(avd(), pool="../other"),
                    dict(avd(), source=sso()["source"]), dict(sso(), domain="pam"),
                    dict(sso(), source={**sso()["source"], "key_env": "DI_SUBJECT"}),
                    dict(sso(), source={**sso()["source"], "origin": "http://service.invalid"})]:
            with self.assertRaises(ValueError):
                Directory(folder, cfg)
        directory = Directory(folder, sso())
        directory.token = os.environ["DI_PRODUCT_READ"]
        with self.assertRaises(ValueError):
            directory.writer_token(directory.reader)
        with patch.dict(os.environ, DI_PRODUCT_WRITE=directory.token), self.assertRaises(ValueError):
            directory.writer_token({"key_env": "DI_PRODUCT_WRITE"})

    def test_keycloak_multiple_clients_do_not_duplicate_sessions(self):
        directory = Directory(Path.cwd(), sso())
        apps = {"a": "company-app", "b": "company-second"}
        user = {"id": "unique-ref", "userId": "native-user", "start": 1700000000000, "clients": apps}
        directory.get = Mock(side_effect=[
            [{"id": k, "clientId": v} for k, v in dict(apps, c="outside").items()],
            [user], [user], [user], []])
        listed, entries = directory.list()
        self.assertEqual(listed, apps)
        item, = entries
        self.assertEqual(directory.resolve(item), item)
        directory._request = Mock()
        directory.execute(item, "independent")
        directory._request.assert_called_once_with("DELETE", "/admin/realms/office/sessions/unique-ref", "independent")
        self.assertTrue(directory.verified(item))

    def test_azure_binding_slot_reuse_and_endpoint(self):
        directory = Directory(Path.cwd(), avd())
        endpoint = directory.path + "/sessionHosts/work.example.invalid/userSessions/4"
        row = {"id": endpoint, "properties": {"objectId": "aaaa1111-aaaa-2222-3333-1234567890ab",
               "applicationType": "Desktop", "createTime": "2026-06-07T10:20:30.1234567Z", "sessionState": "Active"}}
        directory.get = Mock(return_value={"value": [row]})
        _, items = directory.list()
        item, = items
        self.assertEqual(item.state, "active")
        directory._request = Mock()
        directory.execute(item, "independent")
        directory._request.assert_called_once_with("POST", endpoint + "/disconnect?api-version=" + VERSION, "independent")
        directory.get.return_value = row
        self.assertFalse(directory.verified(item))
        row["properties"]["sessionState"] = "Disconnected"
        self.assertTrue(directory.verified(item))
        row["properties"]["createTime"] = "2026-06-07T10:20:30.1234568Z"
        self.assertFalse(directory.verified(item))
        for value in ("", "yesterday", "1700000000", "2026-01-01T12:00:00"):
            row["properties"]["createTime"] = value
            with self.assertRaises(ValueError):
                directory.resolve(item)
        with self.assertRaises(ValueError):
            directory._desktop(dict(row, id=endpoint.replace("/remote/", "/outside/")))

    def test_azure_continuations_cannot_select_another_origin_or_pool(self):
        directory = Directory(Path.cwd(), avd())
        path = directory.path + "/userSessions"
        next_link = directory.source["origin"] + path + "?api-version=" + VERSION + "&initialSkip=50"
        pages = Mock(side_effect=[{"value": [1], "nextLink": next_link}, {"value": [2]}])
        self.assertEqual(list(arm_pages(pages, path)), [1, 2])
        pages.assert_called_with(path, {"api-version": VERSION, "initialSkip": "50"})
        for link in (next_link.replace("management.azure.com", "other.invalid"),
                     next_link.replace("/remote/", "/foreign/"), next_link + "&api-version=x", next_link + "&url=y"):
            pages = Mock(return_value={"value": [], "nextLink": link})
            with self.assertRaises(ValueError):
                list(arm_pages(pages, path))
            self.assertEqual(pages.call_count, 1)

    def test_application_scoped_compare_and_disconnect(self):
        current = {"ref": secrets.token_hex(16), "actor": "private", "started": "2026-01-01T01:00:00Z",
                   "state": "active"}
        apply = Mock(return_value=False)
        endpoint = SessionAPI("app-pam", "office", "DI_PRODUCT_READ", lambda: [current],
                              writer_env="DI_PRODUCT_WRITE", disconnect_if_current=apply)
        catalog = {"kind": "app-pam", "id": "operator", "application": "office", "source": sso()["source"]}
        directory = Directory(Path.cwd(), catalog)

        def request(method, path, token, *, condition=""):
            environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "HTTP_AUTHORIZATION": "Bearer " + token,
                       "HTTP_IF_MATCH": condition}
            respond = Mock()
            data = b"".join(endpoint(environ, respond))
            status = respond.call_args.args[0]
            if method == "GET" and status == "200 OK":
                return json.loads(data)
            return int(status[:3])
        directory._request = request
        _, entries = directory.list()
        item, = entries
        token = directory.writer_token({"key_env": "DI_PRODUCT_WRITE"})
        change = directory.path + "/disconnect"
        condition = item.condition(directory.path)
        self.assertEqual(request("POST", change, directory.token, condition=condition), 403)
        self.assertEqual(request("GET", directory.path + "/sessions", token), 403)
        self.assertEqual(request("POST", change, token), 412)
        self.assertEqual(request("POST", change, token, condition="*"), 412)
        self.assertEqual(request("POST", change, token, condition=item.condition("/unrelated")), 412)
        prior = dict(current)
        current["actor"] = "new-holder"
        self.assertEqual(request("POST", change, token, condition=condition), 412)
        apply.assert_not_called()
        current.update(prior)
        self.assertEqual(request("POST", change, token, condition=condition), 412)
        apply.assert_called_once_with(prior)
        apply.return_value = True
        self.assertEqual(request("POST", change, token, condition=condition), 204)
        current["token"] = "unexpected"
        self.assertEqual(request("GET", directory.path + "/sessions", directory.token), 503)

    def test_inventory_contains_only_an_aggregate(self):
        config = {"kind": "app-iam", "id": "desk", "application": "console", "source": sso()["source"]}
        row = Session("private-reference", "native-person", "2026-01-01T00:00:00Z",
                      (("console", "console"),), "active")
        with patch.object(Directory, "list", return_value=({"console": "console"}, [row])):
            batch = catalogs.expand(Path.cwd(), "example", config, {}, 1700000000)
        self.assertEqual(batch.sessions, 1)
        member, = batch.members.values()
        self.assertEqual(member.rows[0]["count"], 1)
        for value in (row.actor, row.sid):
            self.assertNotIn(value, json.dumps([member.rows, batch.state()]))


class Responses(Grants):
    def setUp(self):
        super().setUp()
        engine, self.clock = make_engine()
        self.clock.now = 1700000000.125
        self.home, self.store = engine.home, engine.store
        self.addCleanup(self.store.close)
        self.outbox = Outbox(self.home, engine.config, self.store, self.clock)
        self.group = {"mode": "approval", "catalog": sso(), "writer": {"key_env": "DI_PRODUCT_WRITE"}}
        self.settings = {"directories": [self.group]}
        self.config = {
            "node": "office", "audience": "office", "canary": "pilot", "tenant": "example",
            "targets": ["iam.session"], "identity_env": "DI_SUBJECT", "session_response": self.settings,
            "sources": {"sso": {"domain": "iam", "format": "json", "zone": "private", "key_env": "DI_ACTIVE",
                                "map": {"active": "iam.active"}},
                        "gateway": {"domain": "web", "format": "json", "zone": "edge", "key_env": "DI_RISK",
                                    "map": {"flagged": "web.anomaly"}}}}
        self.rule = model.check_policy({"format": "di.control.v1", "tenant": "example", "revision": 1,
            "ttl": 120, "parent": "", "clauses": [["iam.active", "web.anomaly"]], "targets": ["iam.session"]})
        self.store.put("control_slot", {"current": {"revision": 1}, "high": 1,
                                        "healthy": True, "end": int(self.clock())})
        # The integration lab independently exercises the real signed pilot and fleet rollout.
        self.mock(release, "pins")
        self.mock(node.Node, "_check", return_value=self.rule)
        self.site = node.Node(self.store, self.config, self.clock)
        self.item = Session("internal-session", "native-user", "1699999000000", (("app", "company-app"),), "active")
        self.apps = dict(self.item.applications)
        self.online = [self.item]
        self.reader = self.mock(Directory, "list", return_value=(self.apps, self.online))
        self.writer = self.mock(Directory, "writer_token", return_value="separate")
        self.resolve = self.mock(Directory, "resolve", side_effect=lambda item: item)
        self.execute = self.mock(Directory, "execute")
        self.verify = self.mock(Directory, "verified", return_value=True)

    def mock(self, obj, method, **kwargs):
        replacement = patch.object(obj, method, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def risk(self, actor="native-user"):
        raw = {"time": int(self.clock()), "actor": actor, "event": "flagged"}
        frame = adapters.seal(self.config, adapters.normalize(self.config, "gateway", raw))
        stream.accept(self.store, self.config, [frame], self.clock())

    def tick(self, **kw):
        return sessions.tick(self.site, self.outbox, self.home, **kw)

    def request(self, approved=False):
        self.risk()
        action, = self.tick()["directories"][0]["results"]
        self.assertEqual(action["state"], "waiting")
        self.writer.assert_not_called()
        if approved:
            self.assertTrue(self.outbox.decide(action["ticket"], "approved", "operator"))
        return action["ticket"]

    def single(self):
        row, = sessions.status(self.store)
        return row["state"]

    def test_observe_is_default_and_evidence_never_uses_writer(self):
        self.group.pop("mode")
        self.group.pop("writer")
        self.risk()
        self.assertEqual(self.tick()["directories"][0]["stage"], "observing")
        self.assertEqual(len(self.store._all("SELECT 1 FROM control_events")), 1)
        self.group["mode"] = "evidence"
        self.assertEqual(self.tick()["directories"][0]["stage"], "evidence")
        self.assertEqual(len(self.site.pending()), 1)
        self.assertEqual(self.outbox.pending(), [])
        self.writer.assert_not_called()

    def test_separately_signed_central_evidence_links_to_reviewed_cases(self):
        central = {k: v for k, v in self.config.items() if k not in ("node", "canary")}
        central["audience"] = "central"
        with self.assertRaises(ValueError):
            sessions.collect(central, self.home, "sso", self.clock())
        central["session_response"] = {"directories": [{"catalog": sso(), "mode": "evidence"}]}
        frames = sessions.collect(central, self.home, "sso", self.clock())
        self.assertEqual(len(frames), 1)
        self.assertNotIn(self.item.actor, json.dumps(frames))
        with self.assertRaises(ValueError):
            stream.accept(self.store, self.config, frames, self.clock())
        home, _ = make_engine()
        self.addCleanup(home.store.close)
        raw = {"time": int(self.clock()), "actor": self.item.actor, "event": "flagged"}
        frames.append(adapters.seal(central, adapters.normalize(central, "gateway", raw)))
        stream.accept(home.store, central, frames, self.clock())
        case, = stream.process(home.store, "example", self.clock())["cases"]
        stream.label(home.store, "example", case, "incident")
        self.assertEqual(stream.examples(home.store, "example")[0]["facts"], ["iam.active", "web.anomaly"])
        self.writer.assert_not_called()

    def test_whole_snapshot_across_batches_including_empty_replay_and_invalid_tail(self):
        central = {k: v for k, v in self.config.items() if k not in ("node", "canary")}
        central["audience"] = "central"
        central["session_response"] = {"directories": [{"catalog": sso(), "mode": "evidence"}]}
        self.online.extend(replace(self.item, sid=str(i), actor=str(i)) for i in range(256))
        frames = sessions.collect(central, self.home, "sso", self.clock())
        home, _ = make_engine()
        self.addCleanup(home.store.close)
        def ingest(batch):
            return sessions.ingest(home.store, central, "sso", batch, self.clock())
        self.assertEqual(ingest([]), {"accepted": 0, "duplicates": 0})
        with self.assertRaises(ValueError):
            ingest([*frames, dict(frames[-1], mac="0" * 64)])
        self.assertFalse(home.store._all("SELECT 1 FROM control_events"))
        self.assertEqual(ingest(iter(frames))["accepted"], 257)
        self.assertEqual(ingest(frames)["duplicates"], 257)

    def test_separate_evidence_and_identity_are_required(self):
        self.tick()
        self.risk("different-person")
        self.tick()
        self.assertFalse(self.outbox.pending())
        self.config["sources"]["gateway"]["zone"] = "private"
        self.risk()
        self.tick()
        self.assertFalse(self.site.pending())
        self.writer.assert_not_called()

    def test_cannot_learn_or_install_presence_only(self):
        facts = ["iam.active", "pam.active"]
        with self.assertRaises(ValueError):
            model.check_policy(dict(self.rule, clauses=[facts]))
        panel = [{"id": str(i), "time": i + 1, "owner": str(i),
                  "facts": facts if i < 4 else [facts[i % 2]], "label": "incident" if i < 4 else "normal"}
                 for i in range(8)]
        self.assertEqual(policy.learn("example", panel, self.rule["targets"], 1)["result"], "insufficient_contrast")

    def test_exact_review_redaction_and_dispatch_once(self):
        ticket = self.request()
        correct = {"actor": self.item.actor, "session": self.item.sid, "application": "company-app"}
        decision = sessions.review(self.site, self.outbox, ticket, correct)
        self.assertTrue(decision["matches"])
        for k in correct:
            self.assertFalse(sessions.review(self.site, self.outbox, ticket, {**correct, k: "other"})["matches"])
        self.assertTrue(self.outbox.decide(ticket, "approved", "operator"))
        first = self.tick()
        self.site = node.Node(self.store, self.config, self.clock)
        self.tick()
        self.execute.assert_called_once_with(self.item, "separate")
        self.assertEqual(self.single(), "verified")
        output = json.dumps([decision, first, self.outbox.history(), sessions.status(self.store), self.site.history()])
        for private in (*correct.values(), os.environ["DI_PRODUCT_WRITE"]):
            self.assertNotIn(private, output)

    def test_denied_ticket(self):
        ticket = self.request()
        self.assertTrue(self.outbox.decide(ticket, "denied", "operator"))
        self.tick()
        self.assertEqual(self.single(), "declined")
        self.writer.assert_not_called()

    def test_session_pump_leaves_other_receipts_for_their_owner(self):
        ticket = self.outbox.request_approval("rule", "Review", "Change", {"action": "rule"})
        self.assertTrue(self.outbox.decide(ticket, "approved", "operator"))
        self.assertFalse(self.outbox.pump(deliver_only=True))
        self.assertEqual([r["id"] for r in self.outbox.pump()], [ticket])

    def test_approval_body_change_invalidates(self):
        ticket = self.request(approved=True)
        self.store._run("UPDATE outbox_approvals SET payload='{}' WHERE id=?", (ticket,))
        self.tick()
        self.assertEqual(self.single(), "invalid")
        self.writer.assert_not_called()
        with self.assertRaises(ValueError):
            sessions.review(self.site, self.outbox, ticket)

    def test_repeated_polls_cannot_renew_incident(self):
        ticket = self.request()
        lease, = self.site.pending()
        for _ in range(4):
            self.clock.now += 30
            self.store.put("control_slot", {**self.site.sync(), "end": int(self.clock())})
            self.tick()
            for current in self.site.pending():
                self.assertEqual(lease["until_ts"], current["until_ts"])
        self.assertFalse(self.site.pending())
        self.assertFalse(self.outbox.decide(ticket, "approved", "operator"))
        self.assertEqual(self.single(), "expired")
        self.execute.assert_not_called()

    def test_expanding_sso_scope_then_reverting_withdraws_request(self):
        ticket = self.request()
        self.online[0] = replace(self.item, applications=self.item.applications + (("outside", "finance"),))
        self.assertEqual(self.tick()["errors"], [0])
        self.assertEqual(self.outbox.get(ticket)["decision"], "withdrawn")
        self.online[0] = self.item
        self.assertFalse(self.outbox.decide(ticket, "approved", "operator"))
        self.tick()
        self.assertEqual(self.single(), "cancelled")
        self.writer.assert_not_called()

    def test_reader_loss_cancels_prior_approval(self):
        self.request(approved=True)
        self.reader.side_effect = TimeoutError
        self.assertEqual(self.tick()["errors"], [0])
        self.reader.side_effect = None
        self.tick()
        self.assertEqual(self.single(), "cancelled")
        self.execute.assert_not_called()

    def test_user_changed_at_last_read(self):
        self.request(approved=True)
        self.resolve.side_effect = None
        self.resolve.return_value = replace(self.item, actor="new-owner")
        self.tick()
        self.assertEqual(self.single(), "changed")
        self.execute.assert_not_called()

    def test_removed_policy_during_dispatch(self):
        self.request(approved=True)
        def rollback(item):
            self.store.put("control_slot", {"high": 1})
            return item
        self.resolve.side_effect = rollback
        self.tick()
        self.assertEqual(self.single(), "cancelled")
        self.execute.assert_not_called()

    def test_stale_site_health_prevents_dispatch(self):
        self.request(approved=True)
        self.clock.now += 31
        self.assertEqual(self.tick()["directories"][0]["stage"], "site_unhealthy")
        self.assertEqual(self.single(), "cancelled")
        self.writer.assert_not_called()

    def test_configured_external_health_is_checked_again_before_dispatch(self):
        self.config["health_path"] = str(self.home / "health.json")
        stamp = int(self.clock())
        self.store.put("control_slot", {**self.site.sync(), "start": stamp-60})
        record = {"node": "office", "revision": 1, "at": stamp, "ok": True}
        file = Path(self.config["health_path"])
        file.write_bytes(model.canonical(record))
        self.request(approved=True)
        file.write_bytes(model.canonical(dict(record, ok=False)))
        self.tick()
        self.assertEqual(self.single(), "cancelled")
        self.writer.assert_not_called()

    def test_changed_file_during_action(self):
        self.request(approved=True)
        self.tick(pinned=Mock(side_effect=[True, True, True, False]))
        self.assertEqual(self.single(), "cancelled")
        self.execute.assert_not_called()

    def test_waiting_request_pins_entire_site_settings(self):
        self.request(approved=True)
        self.config["sources"]["sso"]["zone"] = "another"
        self.tick()
        self.assertEqual(self.single(), "changed")
        self.writer.assert_not_called()

    def test_ambiguous_action_cannot_replay_after_restart_or_new_risk(self):
        self.request(approved=True)
        self.execute.side_effect = TimeoutError
        self.assertEqual(self.tick()["errors"], [0])
        self.assertEqual(self.single(), "unconfirmed")
        self.clock.now += 130
        self.store.put("control_slot", {**self.site.sync(), "end": int(self.clock())})
        self.site = node.Node(self.store, self.config, self.clock)
        self.risk()
        self.tick()
        self.execute.assert_called_once()
        self.assertFalse(self.outbox.pending())

    def test_accepted_but_not_proven_is_not_success(self):
        ticket = self.request(approved=True)
        self.verify.return_value = False
        self.assertEqual(self.tick()["errors"], [0])
        self.assertEqual(self.single(), "unconfirmed")
        exact = {"actor": self.item.actor, "session": self.item.sid}
        with self.assertRaises(ValueError):
            sessions.reconcile(self.site, self.outbox, self.home, ticket, dict(exact, session="unrelated"))
        self.assertEqual(sessions.reconcile(self.site, self.outbox, self.home, ticket, exact)["state"], "unconfirmed")
        self.verify.return_value = True
        self.assertEqual(sessions.reconcile(self.site, self.outbox, self.home, ticket, exact)["state"], "reconciled")
        self.assertEqual(self.single(), "reconciled")
        self.execute.assert_called_once()

    def test_crash_after_claim_never_enters_a_second_time(self):
        self.request(approved=True)
        self.execute.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.assertEqual(self.single(), "executing")
        self.clock.now += 61
        self.store.put("control_slot", {**self.site.sync(), "end": int(self.clock())})
        self.tick()
        self.assertEqual(self.single(), "unconfirmed")
        self.execute.assert_called_once()

    def test_pending_and_write_limits(self):
        self.online.extend(replace(self.item, sid="other-" + str(i)) for i in range(4))
        self.settings.update(max_pending=2, max_per_hour=1)
        self.risk()
        self.tick()
        requests = self.outbox.pending()
        self.assertEqual(len(requests), 2)
        for ticket in requests:
            self.assertTrue(self.outbox.decide(ticket["id"], "approved", "operator"))
        outcomes = self.tick()["directories"][0]["results"]
        self.assertIn("rate_limited", {o["state"] for o in outcomes})
        self.tick()
        self.execute.assert_called_once()

    def test_canary_wrong_source_and_directory_failure_are_isolated(self):
        self.settings["directories"].insert(0, {"catalog": dict(sso(), id="other", unknown="ignore")})
        self.assertEqual(self.tick()["errors"], [0])
        self.config["sources"]["sso"]["map"]["active"] = "iam.risk"
        self.assertEqual(self.tick()["errors"], [0, 1])
        self.config["canary"] = self.config["node"]
        self.assertEqual(self.tick()["errors"], [0, 1])
        self.writer.assert_not_called()
