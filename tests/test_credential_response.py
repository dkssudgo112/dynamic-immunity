"""Independent witnesses, validation, countersignatures and single-issuance readback."""
import copy
import io
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from test_object_access import SiteFixture
from dynamic_immunity import cli
from dynamic_immunity.control import credential_response as response
from dynamic_immunity.control import model, node
from dynamic_immunity.store import Store


class Credentials(SiteFixture):
    def evidence(self, ref="ticket-a"):
        record = self.items[ref]
        return {k: record[k] for k in ("tenant", "system", "issuer", "actor", "ref", "issued")} | {
            "observed": int(self.clock()), "event": "issuer-event-43", "verdict": "compromised"}

    def alert(self):
        return response.witness(self.access, self.evidence(), self.keys["witness"])

    def validated(self):
        return response.validate_credential(self.access, self.alert(), "ticket-a", self.keys["validation"])

    def apply(self, signed, ref="ticket-a"):
        return response.apply(self.access, signed, self.box, ref=ref)

    def test_live_source_recheck_rejects_old_issuance_across_all_operations(self):
        self.enable()
        self.check("pass")
        signed = self.sign(self.validated())
        self.check("pass")
        self.assertEqual(self.apply(signed)["state"], "revoked")
        self.assertEqual(self.writes, ["ticket-a"])
        self.assertEqual(self.items["ticket-a"]["state"], "revoked")
        self.connect()
        for target in self.actions:
            self.check("deny", target=target)
            self.check("pass", target=target, ref="ticket-d")
            self.check("pass", target=target, ref="ticket-c")
        self.assertEqual(self.items["ticket-d"]["state"], "active")
        report = json.dumps([response.status(self.access), self.box.history(), signed, self.site.history()])
        for raw in ("ticket-a", "customer-a", "issuer-event-43", "order:628"):
            self.assertNotIn(raw, report)
        self.items["ticket-a"]["state"] = "active"  # stale issuer replica
        self.check("deny")
        reread = response.reconcile(self.access, signed["decision"]["ticket"], "ticket-a")
        self.assertEqual(reread["state"], "unconfirmed")
        with self.assertRaises(model.Refused):
            self.apply(signed)
        self.items["ticket-a"]["issued"] += 1
        self.check("pass")
        self.assertEqual(self.writes, ["ticket-a"])

    def test_witness_and_validation_are_separate_from_admin(self):
        self.enable()
        for params in [dict(tenant="another"), dict(verdict="possible"), dict(actor="someone-else"),
                       dict(issued=1), dict(observed=int(self.clock()-901)), dict(extra="untrusted")]:
            with self.assertRaises(model.Refused):
                response.witness(self.access, self.evidence() | params, self.keys["witness"])
        with self.assertRaises(model.Refused):
            response.witness(self.access, self.evidence(), self.keys["validation"])
        with self.assertRaises(model.Refused):
            response.validate_credential(self.access, self.alert(), "ticket-d", self.keys["validation"])
        with self.assertRaises(model.Refused):
            response.validate_credential(self.access, self.alert(), "ticket-a", self.keys["witness"])
        alert = self.alert()
        alert["body"]["issuance"] = self.access.issuance(self.items["ticket-d"])
        with self.assertRaises(model.Refused):
            response.validate_credential(self.access, alert, "ticket-d", self.keys["validation"])
        packet = self.validated()
        ticket = response.request(self.access, packet, self.box)
        self.box.decide(ticket, "approved", "admin")
        with self.assertRaises(model.Refused):
            response.approve(self.access, packet, self.box, ticket, model.digest(packet), self.keys["validation"])
        with self.assertRaises(model.Refused):
            response.approve(self.access, packet, self.box, ticket, "0"*64, self.keys["approval"])
        signed = self.sign(packet)
        wrong = copy.deepcopy(signed)
        wrong["decision"]["ticket"] = ticket
        with self.assertRaises(model.Refused):
            self.apply(wrong)
        self.store._run("UPDATE outbox_approvals SET body='edited' WHERE id=?", (signed["decision"]["ticket"],))
        with self.assertRaises(model.Refused):
            self.apply(signed)
        self.assertFalse(self.writes)

    def test_stale_or_changed_issuer_record_never_revokes_a_replacement(self):
        self.enable()
        signed = self.sign(self.validated())
        with self.assertRaises(model.Refused):
            self.apply(signed, "ticket-d")
        for change in (dict(issued=999999), dict(expires=1100001), dict(state="suspended"), dict(actor="other")):
            with patch.dict(self.items["ticket-a"], change), self.assertRaises(model.Refused):
                self.apply(signed)
        self.clock.now += response.WINDOW
        with self.assertRaises(model.Refused):
            self.apply(signed)
        self.assertFalse(self.writes)
        self.assertFalse(response.status(self.access)["responses"])
        self.check("pass")

    def test_timeout_never_retries_and_readback_must_confirm_exact_issuance(self):
        def timeout(*args):
            self.writes.append(1)
            # Even inside an external writer the previously stored isolation is visible.
            self.check("deny")
            raise TimeoutError("issuer details")
        self.authority = replace(self.authority, revoke_if_current=timeout)
        self.connect()
        self.enable()
        signed = self.sign(self.validated())
        outcome = self.apply(signed)
        self.assertEqual(outcome["state"], "unconfirmed")
        self.connect()
        self.check("deny")
        self.check("pass", ref="ticket-d")
        with self.assertRaises(model.Refused):
            self.apply(signed)
        with self.assertRaises(model.Refused):
            response.reconcile(self.access, outcome["ticket"], "ticket-d")
        self.items["ticket-a"]["state"] = "revoked"
        self.assertEqual(response.reconcile(self.access, outcome["ticket"], "ticket-a")["state"], "revoked")
        self.assertEqual(len(self.writes), 1)

    def test_issuer_success_without_effect_is_not_confirmation(self):
        self.authority = replace(self.authority, revoke_if_current=lambda *_: True)
        self.connect()
        self.enable()
        outcome = self.apply(self.sign(self.validated()))
        self.assertEqual(outcome["state"], "unconfirmed")
        self.check("deny")
        self.check("pass", ref="ticket-d")

    def test_reissued_during_write_is_never_treated_as_confirmed(self):
        def replace_in_flight(*_):
            self.items["ticket-a"]["issued"] += 1
            return False
        self.authority = replace(self.authority, revoke_if_current=replace_in_flight)
        self.connect()
        self.enable()
        self.assertEqual(self.apply(self.sign(self.validated()))["state"], "unconfirmed")
        self.check("pass")

    def test_two_workers_cannot_write_twice(self):
        self.enable()
        signed = self.sign(self.validated())
        other = Store(self.store.path)
        self.addCleanup(other.close)
        site = node.Node(other, self.cfg, self.clock, authority=self.authority)
        box = type(self.box)(self.root, {}, other, clock=self.clock)
        start = threading.Barrier(2)
        def run(args):
            start.wait(timeout=5)
            try:
                return response.apply(args[0], signed, args[1], ref="ticket-a")["state"]
            except model.Refused:
                return "rejected"
        with ThreadPoolExecutor(2) as workers:
            result = list(workers.map(run, [(site.objects, box), (self.access, self.box)]))
        self.assertCountEqual(result, ["revoked", "rejected"])
        self.assertEqual(self.writes, ["ticket-a"])

    def test_gateway_conditional_update_rollback_on_duplicate(self):
        self.gateway()
        self.enable()
        signed = self.sign(self.validated())
        self.db.execute("INSERT INTO di_credentials SELECT * FROM di_credentials WHERE ref='ticket-a'")
        self.db.commit()
        with self.assertRaises(model.Refused):
            self.apply(signed)
        self.assertEqual(self.db.execute("SELECT count(*) FROM di_credentials WHERE state='revoked'").fetchone()[0], 0)
        self.assertFalse(response.status(self.access)["responses"])

    def test_gateway_cli_separate_roles_and_real_issuer_readback(self):
        import time
        self.gateway()
        self.clock.now = int(time.time())
        self.db.execute("UPDATE di_credentials SET expires=?", (self.clock.now+5000,))
        self.db.execute("UPDATE di_object_grants SET expires=?", (self.clock.now+5000,))
        self.db.commit()
        home = self.root / "cli"
        def write(file, value):
            path = self.root / file
            path.write_text(json.dumps(value))
            return str(path)
        cfg = write("site.json", self.cfg)
        def run(*args, data=None, control=True, code=0):
            argv = ["--home", str(home)]
            if control:
                argv += ["control", "--config", cfg]
            stream = io.TextIOWrapper(io.BytesIO(json.dumps(data).encode()))
            with patch("sys.stdin", stream), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(argv + list(map(str, args))), code)
            stream.close()
            return json.loads(output.getvalue()) if control else None
        def deploy(packet, ref=None):
            path = write("packet.json", packet)
            decision = run("object-request", path)
            ticket = decision["approval"]
            run("approvals", "approve", ticket, "--by", "operator", control=False)
            signed = run("object-approve", path, ticket, self.keys["approval"], "--digest", decision["digest"])
            return run("object-apply", write("signed.json", signed), data=ref)

        validation = run("object-validate", write("cases.json", self.cases()), self.keys["validation"])
        self.assertEqual(deploy(validation)["state"], "active")
        query = self.context(target="database.read")
        self.assertEqual(run("object-check", data=query)["decision"], "pass")
        self.assertEqual(run("object-check", data=self.context("ticket-b"), code=1)["decision"], "deny")
        evidence = run("credential-witness", self.keys["witness"], data=self.evidence())
        reference = {"ref": "ticket-a"}
        validation = run("credential-validate", write("alert.json", evidence), self.keys["validation"], data=reference)
        outcome = deploy(validation, reference)
        self.assertEqual(outcome["state"], "revoked")
        self.assertEqual(run("credential-reconcile", outcome["ticket"], data=reference), outcome)
        self.assertEqual(run("object-status")["responses"][0]["state"], "revoked")
        self.assertEqual(run("object-check", data=query, code=1)["decision"], "deny")
        self.assertEqual(run("object-check", data=self.context("ticket-d", "database.read"))["decision"], "pass")
        rows = self.db.execute("SELECT ref FROM di_credentials WHERE state='revoked'").fetchall()
        self.assertEqual(rows, [("ticket-a",)])
