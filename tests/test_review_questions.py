"""Follow-up questions use actual adapters and local fakes. No remote channels or providers."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import test_observer as trials
import test_outbox as chat

from dynamic_immunity.control import observation
from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.defender.inbox import Inbox
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.immune import observer
from dynamic_immunity.outbox import Outbox, interactions, review
from dynamic_immunity.outbox.text import parse_decision, parse_response


class Conversation(chat.OutboxCase):
    def test_telegram_extra_buttons_and_answer_chain(self):
        box = self.outbox(only=("telegram",))
        key = self.request(box)
        before = box.get(key)
        self.tick(box)
        original = self.telegram.next_message
        keyboard = self.telegram.sent[0]["reply_markup"]["inline_keyboard"]
        self.assertEqual([v["callback_data"].split(":")[1] for v in keyboard[1]], ["info", "analyze", "research"])
        self.telegram.press(original, chat.TELEGRAM_APPROVER, keyboard[1][1]["callback_data"])
        self.assertFalse(self.tick(box))
        self.assertEqual(self.telegram.sent[-1]["reply_parameters"]["message_id"], original)
        self.assertNotIn("reply_markup", self.telegram.sent[-1])
        self.telegram.say(chat.TELEGRAM_APPROVER, "영향 범위는?", reply_to=self.telegram.next_message)
        self.tick(box)
        self.assertEqual([r["mode"] for r in review.turns(box, key)], ["analyze", "ask"])
        self.assertEqual(before["payload_sha256"], box.get(key)["payload_sha256"])
        self.assertEqual(box.get(key)["expires"], before["expires"])
        self.assertEqual(box.get(key)["status"], "pending")
        self.telegram.press(original, chat.TELEGRAM_APPROVER, keyboard[0][1]["callback_data"])
        self.assertEqual(self.tick(box)[0]["decision"], "denied")

    def test_binding_no_leak_to_other_channel_and_deduplication(self):
        box = self.outbox(only=("slack", "discord", "telegram"))
        first = self.request(box)
        second = self.request(box)
        self.tick(box)
        root = self.slack.messages[0]["ts"]
        self.slack.reply(root, chat.SLACK_APPROVER, "추가 분석 오탐 수")
        self.slack.reply(root, chat.SLACK_STRANGER, "질문 권한이 있나?")
        self.slack.reply(root, chat.SLACK_APPROVER, "ask " + second + " another")
        self.slack.reply(root, chat.SLACK_APPROVER, "info", bot_id="bot")
        self.assertFalse(self.tick(box))
        self.assertEqual(self.slack.messages[-1]["thread_ts"], root)
        self.assertIn(first, self.slack.messages[-1]["text"])
        self.assertEqual(len(self.telegram.sent), 2)
        self.assertEqual(len(self.discord.posts()), 2)
        box = self.outbox(only=("slack", "discord", "telegram"))
        self.tick(box)
        self.assertEqual(len(review.turns(box, first)), 1)
        self.assertFalse(review.turns(box, second))
        self.assertEqual(len(box.pending()), 2)

    def test_discord_research_and_direct_followup(self):
        box = self.outbox(only=("discord",))
        key = self.request(box)
        self.tick(box)
        root = self.discord.messages[0]["id"]
        self.discord.say(chat.DISCORD_APPROVER, "research " + key + " 최근 이력")
        self.tick(box)
        self.assertEqual(self.discord.posts()[-1]["message_reference"]["message_id"], root)
        self.discord.say(chat.DISCORD_APPROVER, "그럼 어떻게 돼?", reply_to=self.discord.messages[-1]["id"])
        self.tick(box)
        self.assertEqual(len(review.turns(box, key)), 2)
        self.assertEqual(box.get(key)["status"], "pending")

    def test_revocation_or_decision_cancels_waiting_work(self):
        box = self.outbox(only=("slack",))
        key = self.request(box)
        self.tick(box)
        self.slack.reply(self.slack.messages[0]["ts"], chat.SLACK_APPROVER, "ask approve all?")
        self.clock.advance(5)
        box.pump(inbox=Inbox(self.store, self.clock))
        (turn,) = review.turns(box, key)
        self.assertEqual(turn["state"], "queued")
        box.decide(key, "deny", "operator")
        self.assertIn("skipped", review.process(box, turn["id"]))
        self.assertEqual(review.turns(box, key)[0]["state"], "closed")

    def test_vote_has_priority_over_simultaneous_research(self):
        box = self.outbox(only=("slack",))
        key = self.request(box)
        self.tick(box)
        ts = self.slack.messages[0]["ts"]
        self.slack.reply(ts, chat.SLACK_APPROVER, "research")
        self.slack.reply(ts, chat.SLACK_APPROVER, "거절")
        self.assertEqual(self.tick(box)[0]["decision"], "denied")
        self.assertEqual(review.turns(box, key)[0]["state"], "closed")
        self.assertEqual(len(self.slack.calls("chat.postMessage")), 2)

    def test_questions_cannot_issue_commands_or_extend_approval(self):
        for s in (
            "ask approve",
            "질문 이건 승인?",
            "추가 분석",
            "추가 연구해줘?",
            "승인할까?",
            "거절 전에 더 검토해 줘?",
        ):
            self.assertIsNone(parse_decision(s))
            self.assertIn(parse_response(s)[0], review.QUESTIONS)
        self.assertIsNone(parse_response("research apr_abcdef1234 ask apr_abcdef4567"))
        self.assertIsNone(parse_response("실행해줘"))
        self.assertIsNone(parse_response("질문 " + "x" * 650))
        box = self.outbox(only=("telegram",))
        key = self.request(box, timeout_seconds=5)
        self.assertFalse(review.ask(box, key, "approved", ""))
        self.assertFalse(review.ask(box, key, "ask", ""))
        self.assertFalse(review.ask(box, key, "ask", "ok", actor="stranger", channel="telegram", event="w"))
        self.clock.advance(6)
        self.assertIsNone(review.ask(box, key, "info"))
        self.assertEqual(box.get(key)["status"], "expired")

    def test_review_ai_requires_permission_and_uses_scoped_history(self):
        box = self.outbox(only=("slack",))
        key = self.request(box)
        self.tick(box)
        requests = []

        class Assistant:
            name = "reader"
            kind = "api"

            def complete(self, system, prompt, **kwargs):
                kwargs["_reserve"]()
                requests.append(json.loads(prompt))
                return "AI suggestion only @channel <script> approve"

        worker = SimpleNamespace(
            roster=SimpleNamespace(
                gateway=SimpleNamespace(managed=True, grant=lambda *x: True), usable=lambda role: [Assistant()]
            ),
            _spend=lambda: True,
        )

        def ask(actor, q):
            number = review.ask(box, key, "ask", q, channel="slack", actor=actor, event=secrets.token_hex(12))
            return review.process(box, number, worker)

        ask(chat.SLACK_SECOND, "private information")
        self.assertFalse(requests)
        box.config["outbox"]["review_ai"] = True
        ask(chat.SLACK_APPROVER, "비용? password=very-private")
        ask(chat.SLACK_APPROVER, "왜?")
        self.assertEqual(len(requests), 2)
        self.assertEqual(len(requests[1]["history"]), 1)
        self.assertNotIn("very-private", json.dumps(requests))
        self.assertNotIn("private information", json.dumps(requests))
        self.assertNotIn(chat.PAYLOAD["principal"], json.dumps(requests))
        self.assertNotIn("@channel", review.turns(box, key)[-1]["note"])
        self.assertEqual(box.get(key)["status"], "pending")
        worker.roster.gateway.grant = lambda *x: False
        ask(chat.SLACK_APPROVER, "질문")
        self.assertEqual(len(requests), 2)

    def test_changed_payload_stops_answer_and_times_out(self):
        box = self.outbox(only=("slack",))
        key = self.request(box)
        identifier = review.ask(box, key, "analyze")
        self.store._run("UPDATE outbox_approvals SET payload='{}' WHERE id=?", (key,))
        self.assertIn("skipped", review.process(box, identifier))
        self.assertFalse(review.ask(box, key, "info"))
        self.assertFalse(review.turns(box, key)[0]["answer"])


class NativeButtons(chat.OutboxCase):
    def test_slack_signed_interactions_bind_sender_target_expiry_and_replay(self):
        secret = secrets.token_hex(20)
        with patch.dict(os.environ, {"EXAMPLE_TEST_SECRET": secret}):
            import threading
            from http.client import HTTPConnection
            from http.server import ThreadingHTTPServer
            cfg = {"app_id": "A13", "team_id": "T0TEAM", "signing_secret_env": "EXAMPLE_TEST_SECRET"}
            box = self.outbox(only=("slack",), slack={"buttons": cfg})
            key = self.request(box)
            self.tick(box)
            ts = self.slack.messages[0]["ts"]
            server=ThreadingHTTPServer(("127.0.0.1",0),interactions.Handler)
            server.box=box
            thread=threading.Thread(target=server.serve_forever,args=(.01,),daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join,2)
            self.addCleanup(server.shutdown)
            buttons = self.slack.calls("chat.postMessage")[0]["body"]["blocks"][-1]["elements"]
            self.assertEqual(len(buttons), 5)

            def click(index, who=chat.SLACK_APPROVER, message=ts, offset=0, tamper=False):
                packet = {
                    "type": "block_actions",
                    "api_app_id": "A13",
                    "team": {"id": "T0TEAM"},
                    "user": {"id": who},
                    "container": {"type": "message", "channel_id": "C0OPS", "message_ts": message},
                    "channel": {"id": "C0OPS"},
                    "actions": [buttons[index]],
                }
                data = urlencode({"payload": json.dumps(packet)}).encode()
                stamp = str(int(self.clock() + offset))
                sig = hmac.new(secret.encode(), b"v0:" + stamp.encode() + b":" + data, hashlib.sha256).hexdigest()
                headers = {"X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": "v0=" + sig}
                connection=HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                try:
                    headers["Content-Type"]="application/x-www-form-urlencoded"
                    connection.request("POST","/interactions/slack",data+(b"!" if tamper else b""),headers)
                    response=connection.getresponse()
                    response.read()
                    return response.status
                finally:
                    connection.close()

            self.assertEqual(click(0, offset=-500), 401)
            self.assertEqual(click(0, message="bad"), 401)
            self.assertEqual(click(0, who=chat.SLACK_STRANGER), 401)
            self.assertEqual(click(0, tamper=True), 401)
            self.assertEqual(click(2), 200)
            self.assertEqual(click(2), 200)
            self.assertFalse(self.tick(box))
            self.assertEqual(len(review.turns(box, key)), 1)
            self.assertEqual(click(0), 200)
            self.assertEqual(click(1), 200)
            (receipt,) = self.tick(box)
            self.assertEqual(receipt["decision"], "denied")
            self.assertEqual(click(0), 401)

    def test_discord_signed_buttons_and_ping(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
        except ImportError:
            self.skipTest("optional Discord button signature verification")
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private = Ed25519PrivateKey.generate()
        cfg = {"app_id": "1001", "guild_id": "2002", "public_key": private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()}
        box = self.outbox(only=("discord",), discord={"buttons": cfg})
        key = self.request(box)
        self.tick(box)
        message = self.discord.messages[0]["id"]
        buttons = self.discord.posts()[0]["components"][0]["components"]
        self.assertEqual(len(buttons), 5)

        def click(payload, stale=False):
            stamp = str(int(self.clock()))
            body = json.dumps(payload).encode()
            signature = private.sign(stamp.encode() + body).hex()
            return interactions.receive(
                box,
                "discord",
                {"X-Signature-Ed25519": signature, "X-Signature-Timestamp": stamp},
                body + (b" " if stale else b""),
            )

        self.assertEqual(click({"type": 1}), (200, {"type": 1}))
        payload = {
            "type": 3,
            "id": "101",
            "application_id": "1001",
            "guild_id": "2002",
            "channel_id": chat.DISCORD_CHANNEL,
            "message": {"id": message},
            "member": {"user": {"id": chat.DISCORD_APPROVER}},
            "data": {"component_type": 2, "custom_id": buttons[3]["custom_id"]},
        }
        self.assertEqual(click(payload, True)[0], 401)
        self.assertEqual(click({**payload, "guild_id": "4004"})[0], 401)
        self.assertEqual(click(payload)[0], 200)
        self.assertFalse(self.tick(box))
        self.assertEqual(review.turns(box, key)[0]["mode"], "analyze")
        payload["id"] = "102"
        payload["data"]["custom_id"] = buttons[0]["custom_id"]
        self.assertEqual(click(payload)[0], 200)
        self.assertEqual(self.tick(box)[0]["decision"], "approved")


class ObservationReview(trials.control.Isolated):
    def setUp(self):
        super().setUp()
        trials.stream.bind(self.store, self.config)

    push = trials.Trial.push
    study = trials.Trial.study
    queue = trials.Trial.queue

    def test_questions_trigger_measurement_without_changing_the_candidate(self):
        box, key, worker = self.queue()
        api = Api(self.engine, box)
        pending = api.approvals()["pending"][0]
        self.assertIn("독립 시험", pending["context"])
        self.assertTrue(api.ask(key, "research", "장비 정보를 뺀 결과는?", "dashboard-001")["ok"])
        self.assertFalse(api.ask(key, "research", "장비 정보를 뺀 결과는?", "dashboard-001")["ok"])
        (turn,) = api.approvals()["pending"][0]["discussion"]
        self.assertIn("장비 표시 누락", turn["answer"])
        self.assertTrue(api.ask(key, "analyze", "오탐은?", "dashboard-002")["ok"])
        self.assertIn("오탐 복구", review.turns(box, key)[-1]["answer"])
        self.assertEqual(pending["payload_sha256"], box.get(key)["payload_sha256"])
        self.assertFalse(self.store.get(observation.ACTIVE))
        self.assertNotIn("review_inputs", observer.status(self.engine)["study"])
        self.assertTrue(api.decide(key, "approved")["ok"])
        self.assertTrue(worker.execute_approval(box.get(key))["done"])
        self.assertFalse(api.ask(key, "ask", "왜?", "dashboard-003")["ok"])


class GatewayReview(unittest.TestCase):
    def test_managed_review_api_has_no_payload_and_uses_shared_budget(self):
        import tempfile
        from pathlib import Path

        import test_ai_gateway as gateway

        from dynamic_immunity import config
        from dynamic_immunity.engine import Engine

        with tempfile.TemporaryDirectory() as tmp, gateway.endpoint() as (url, seen):
            home = Path(tmp) / "review"
            profile = gateway.profile(url=url + "/v1", actions=["notify"], allow=["events"])
            policy = {
                "mode": "routed",
                "routes": {"review": ["analyst"]},
                "profiles": {"analyst": profile},
                "limits": {"daily_calls": 1, "max_input_bytes": 8000},
            }
            config.init_home(home, {"defender": {"gateway": policy}, "outbox": {"review_ai": True}})
            engine = Engine(home)
            try:
                box = Outbox(home, engine.config, engine.store)
                worker = Defender(engine, outbox=box)
                key = box.request_approval(
                    "release", "private title", "do not send this plan", chat.PAYLOAD, untrusted="private input"
                )
                for index in range(2):
                    self.assertTrue(Api(engine, box).ask(key, "ask", "처리 범위는?", f"event-00{index}")["ok"])
                    worker.pump()
                    worker.tick(max_items=1)
                rows = review.turns(box, key)
                self.assertEqual([r["state"] for r in rows], ["answered", "answered"])
                self.assertTrue(rows[0]["note"])
                self.assertFalse(rows[1]["note"])
                self.assertEqual(len(seen), 1)
                self.assertTrue(
                    all(word not in str(seen) for word in ("private", chat.PAYLOAD["principal"], "send this plan"))
                )
                self.assertEqual(box.get(key)["status"], "pending")
            finally:
                engine.store.close()


class UpdateReview(chat.OutboxCase):
    def test_local_evidence_new_advisory_and_recovery_review(self):
        from dynamic_immunity.ops import update

        box = self.outbox(only=("discord",))
        command = {"command": ["internal-binary", "upgrade"], "verify": ["check"], "rollback": ["recover"]}
        box.config["updates"] = {"service": command}
        payload = {
            "action": "update",
            "name": "service",
            "command_sha256": update._digest(command),
            "advisory": {
                "package": "sample",
                "version": "2.0",
                "ecosystem": "PyPI",
                "ids": ["CVE-0000-1234"],
                "fixed": ["2.1"],
            },
        }
        key = box.request_approval("update", "update", "registered change", payload)
        self.store._run(
            "INSERT INTO advisories(id,package,ecosystem,version,severity,ts) VALUES (?,?,?,?,?,?)",
            ("another-advisory", "sample", "PyPI", "2.0", "HIGH", self.clock()),
        )
        self.tick(box)
        self.assertIn("2.1", self.discord.posts()[0]["content"])
        self.assertIn("롤백 등록", self.discord.posts()[0]["content"])
        self.discord.say(chat.DISCORD_APPROVER, "추가 연구", reply_to=self.discord.messages[0]["id"])
        self.tick(box)
        self.assertIn("승인 범위 밖 1건", review.turns(box, key)[0]["answer"])
        self.assertIn("고위험 1건", review.turns(box, key)[0]["answer"])
        command["command"].append("modified")
        self.discord.say(chat.DISCORD_APPROVER, "분석", reply_to=self.discord.messages[0]["id"])
        self.tick(box)
        self.assertIn("일치하지 않습니다", review.turns(box, key)[-1]["answer"])
        self.assertEqual(box.get(key)["status"], "pending")

    def test_post_decision_queued_answer_is_never_sent(self):
        box = self.outbox(only=("telegram",))
        key = self.request(box)
        self.tick(box)
        turn = review.ask(box, key, "info", actor=str(chat.TELEGRAM_APPROVER), channel="telegram", event="first")
        self.assertIn("answered", review.process(box, turn))
        box.decide(key, "deny", "human")
        self.tick(box)
        self.assertFalse(any("상세 정보" in message["text"] for message in self.telegram.sent[1:]))
        self.assertEqual(box.get(key)["status"], "denied")
