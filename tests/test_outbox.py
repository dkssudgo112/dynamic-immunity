"""Outbox tests. Every remote API is a fake HTTP server on 127.0.0.1; nothing leaves the machine."""

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

from dynamic_immunity.outbox import Outbox, neutralize, parse_decision, transport
from dynamic_immunity.store import Store

# Deliberately not shaped like real tokens, so secret scanners stay quiet.
SLACK_TOKEN = "TEST-SLACK-TOKEN-7f3a91"
DISCORD_TOKEN = "TEST-DISCORD-TOKEN-9c1b22"
TELEGRAM_TOKEN = "424242:TEST-TELEGRAM-TOKEN-5d2e"
HOOK_TOKEN = "TEST-HOOK-TOKEN-11aa"
TOKENS = (SLACK_TOKEN, DISCORD_TOKEN, TELEGRAM_TOKEN, HOOK_TOKEN)

SLACK_APPROVER, SLACK_SECOND, SLACK_STRANGER = "U0APPROVER", "U0SECOND", "U0STRANGER"
DISCORD_CHANNEL = "700000000000000001"
DISCORD_APPROVER, DISCORD_STRANGER = "800000000000000001", "800000000000000002"
TELEGRAM_CHAT = -1001234567890
TELEGRAM_APPROVER, TELEGRAM_STRANGER = 5550001, 5550002
CHECK, CROSS, THUMBS_UP, THUMBS_DOWN = "\u2705", "\u274c", "\U0001F44D", "\U0001F44E"
PAYLOAD = {"action": "release", "principal": "ip:203.0.113.7"}


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# ── fake servers ──────────────────────────────────────────
class Fake:
    """A tiny HTTP server. Subclasses emulate just enough of one API."""

    def __init__(self):
        self.requests = []
        self.faults = []
        self.lock = threading.RLock()
        self._server = None
        self._thread = None

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = None
                parts = urlsplit(self.path)
                query = {key: values[0] for key, values in parse_qs(parts.query).items()}
                headers = {key.lower(): value for key, value in self.headers.items()}
                status, extra, payload = fake.dispatch(self.command, unquote(parts.path), query, headers, body)
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for key, value in extra.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _serve

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01},
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=2)
            self._server = None

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def dispatch(self, method, path, query, headers, body):
        with self.lock:
            self.requests.append({"method": method, "path": path, "query": query, "headers": headers, "body": body})
            for fault in self.faults:
                if fault["times"] > 0 and fault["match"] in path:
                    fault["times"] -= 1
                    return fault["status"], fault["headers"], fault["body"]
            return self.handle(method, path, query, headers, body)

    def fail(self, status, *, match="", times=1, headers=None, body=None):
        with self.lock:
            self.faults.append({"status": status, "match": match, "times": times, "headers": headers or {},
                                "body": {} if body is None else body})

    def calls(self, part):
        with self.lock:
            return [request for request in self.requests if part in request["path"]]

    def handle(self, method, path, query, headers, body):
        raise NotImplementedError


def _slack_ts_key(ts):
    whole, _, fraction = ts.partition(".")
    return int(whole), int(fraction or 0)


class FakeSlack(Fake):
    BOT_USER, BOT_ID = "U0BOTUSER", "B0BOTID"

    def __init__(self, token):
        super().__init__()
        self.token = token
        self.messages = []
        self.reactions = {}
        self.counter = 0

    def _ts(self):
        self.counter += 1
        return f"1800000000.{self.counter:06d}"

    def handle(self, method, path, query, headers, body):
        if headers.get("authorization") != f"Bearer {self.token}":
            return 200, {}, {"ok": False, "error": "invalid_auth"}
        name = path.rsplit("/", 1)[-1]
        if name == "auth.test":
            return 200, {}, {"ok": True, "url": "https://example.test/", "team": "T", "user": "bot",
                             "team_id": "T0TEAM", "user_id": self.BOT_USER, "bot_id": self.BOT_ID}
        if name == "chat.postMessage":
            message = {"type": "message", "ts": self._ts(), "text": body["text"], "user": self.BOT_USER,
                       "bot_id": self.BOT_ID}
            if body.get("thread_ts"):
                message["thread_ts"] = body["thread_ts"]
            self.messages.append(message)
            return 200, {}, {"ok": True, "channel": body["channel"], "ts": message["ts"], "message": message}
        if name == "reactions.get":
            found = [{"name": emoji, "users": list(users), "count": len(users)}
                     for emoji, users in self.reactions.get(query["timestamp"], {}).items()]
            return 200, {}, {"ok": True, "type": "message", "channel": query["channel"],
                             "message": {"type": "message", "ts": query["timestamp"], "reactions": found}}
        if name == "conversations.replies":
            oldest = _slack_ts_key(query.get("oldest", "0"))
            parent = [item for item in self.messages if item["ts"] == query["ts"]]
            replies = [item for item in self.messages
                       if item.get("thread_ts") == query["ts"] and _slack_ts_key(item["ts"]) > oldest]
            return 200, {}, {"ok": True, "messages": parent + replies, "has_more": False}
        return 200, {}, {"ok": False, "error": "unknown_method"}

    def react(self, ts, name, user):
        with self.lock:
            self.reactions.setdefault(ts, {}).setdefault(name, []).append(user)

    def reply(self, ts, user, text, bot_id=None):
        with self.lock:
            message = {"type": "message", "ts": self._ts(), "thread_ts": ts, "user": user, "text": text}
            if bot_id:
                message["bot_id"] = bot_id
            self.messages.append(message)

    def posts(self):
        return [request["body"] for request in self.calls("chat.postMessage")]


class FakeDiscord(Fake):
    BOT_ID = "900000000000000001"

    def __init__(self, token):
        super().__init__()
        self.token = token
        self.messages = []
        self.reactions = {}
        self.next_id = 1_000_000_000_000_000_000

    def _add(self, channel, author, content, bot=False, reference=None):
        self.next_id += 1
        message = {"id": str(self.next_id), "channel_id": channel, "content": content, "type": 19 if reference else 0,
                   "author": {"id": author, "username": "user" + author[-3:], "bot": bot}}
        if reference:
            message["message_reference"] = {"message_id": str(reference), "channel_id": channel}
        self.messages.append(message)
        return message

    def handle(self, method, path, query, headers, body):
        if headers.get("authorization") != f"Bot {self.token}":
            return 401, {}, {"message": "401: Unauthorized", "code": 0}
        parts = path.strip("/").split("/")[2:]  # drop "api/v10"
        if parts == ["users", "@me"]:
            return 200, {}, {"id": self.BOT_ID, "username": "immunity", "bot": True}
        if len(parts) >= 3 and parts[0] == "channels" and parts[2] == "messages":
            channel = parts[1]
            if method == "POST" and len(parts) == 3:
                reference = (body.get("message_reference") or {}).get("message_id")
                return 200, {}, self._add(channel, self.BOT_ID, body["content"], bot=True, reference=reference)
            if method == "GET" and len(parts) == 3:
                after, limit = int(query.get("after", "0")), int(query.get("limit", "50"))
                newer = sorted((item for item in self.messages
                                if item["channel_id"] == channel and int(item["id"]) > after),
                               key=lambda item: int(item["id"]))[:limit]
                return 200, {}, list(reversed(newer))
            message = next((item for item in self.messages if item["id"] == parts[3]), None)
            if message is None:
                return 404, {}, {"message": "Unknown Message", "code": 10008}
            if method == "GET" and len(parts) == 4:
                summary = [{"count": len(users), "me": False, "emoji": {"id": None, "name": emoji}}
                           for emoji, users in self.reactions.get(parts[3], {}).items() if users]
                return 200, {}, {**message, "reactions": summary}
            if method == "GET" and len(parts) == 6 and parts[4] == "reactions":
                users = self.reactions.get(parts[3], {}).get(parts[5], [])
                return 200, {}, [{"id": user, "username": "user" + user[-3:]} for user in users]
        return 404, {}, {"message": "404: Not Found", "code": 0}

    def react(self, message_id, emoji, user):
        with self.lock:
            self.reactions.setdefault(message_id, {}).setdefault(emoji, []).append(user)

    def say(self, user, content, reply_to=None):
        with self.lock:
            return self._add(DISCORD_CHANNEL, user, content, reference=reply_to)["id"]

    def posts(self):
        return [request["body"] for request in self.calls("/messages") if request["method"] == "POST"]


class FakeTelegram(Fake):
    BOT_ID = 424242

    def __init__(self, token):
        super().__init__()
        self.token = token
        self.sent = []
        self.updates = []
        self.answered = []
        self.next_update = 5000
        self.next_message = 10

    def handle(self, method, path, query, headers, body):
        prefix = f"/bot{self.token}/"
        if not path.startswith(prefix):
            return 401, {}, {"ok": False, "error_code": 401, "description": "Unauthorized"}
        name, body = path[len(prefix):], body or {}
        if name == "getMe":
            return 200, {}, {"ok": True, "result": {"id": self.BOT_ID, "is_bot": True, "first_name": "Immunity",
                                                    "username": "immunity_test_bot"}}
        if name == "sendMessage":
            self.next_message += 1
            message = {"message_id": self.next_message, "date": 1_800_000_000, "text": body["text"],
                       "chat": {"id": int(body["chat_id"]), "type": "supergroup"},
                       "from": {"id": self.BOT_ID, "is_bot": True, "first_name": "Immunity"}}
            self.sent.append(body)
            return 200, {}, {"ok": True, "result": message}
        if name == "getUpdates":
            if isinstance(body.get("offset"), int):
                self.updates = [update for update in self.updates if update["update_id"] >= body["offset"]]
            return 200, {}, {"ok": True, "result": self.updates[:body.get("limit", 100)]}
        if name == "answerCallbackQuery":
            self.answered.append(body)
            return 200, {}, {"ok": True, "result": True}
        return 404, {}, {"ok": False, "error_code": 404, "description": "Not Found"}

    def _push(self, content):
        with self.lock:
            self.next_update += 1
            self.updates.append({"update_id": self.next_update, **content})
            return self.next_update

    def press(self, message_id, user, data, chat=TELEGRAM_CHAT):
        return self._push({"callback_query": {
            "id": f"cq{self.next_update}", "from": {"id": user, "is_bot": False, "first_name": "P"},
            "message": {"message_id": message_id, "date": 1_800_000_000, "chat": {"id": chat, "type": "supergroup"}},
            "chat_instance": "1", "data": data}})

    def say(self, user, text, reply_to=None, chat=TELEGRAM_CHAT):
        message = {"message_id": 90000 + self.next_update, "date": 1_800_000_000, "text": text,
                   "from": {"id": user, "is_bot": False, "first_name": "P"}, "chat": {"id": chat, "type": "supergroup"}}
        if reply_to is not None:
            message["reply_to_message"] = {"message_id": reply_to, "chat": {"id": chat, "type": "supergroup"}}
        return self._push({"message": message})

    def react(self, message_id, user, emoji, chat=TELEGRAM_CHAT):
        return self._push({"message_reaction": {
            "chat": {"id": chat, "type": "supergroup"}, "message_id": message_id, "date": 1_800_000_000,
            "user": {"id": user, "is_bot": False, "first_name": "P"}, "old_reaction": [],
            "new_reaction": [{"type": "emoji", "emoji": emoji}]}})


class FakeWebhook(Fake):
    def __init__(self):
        super().__init__()
        self.documents = []

    def handle(self, method, path, query, headers, body):
        self.documents.append(body)
        return 200, {}, {"received": True}


def quoted_block(telegram_request):
    """The text covered by the ``pre`` entity of a fake Telegram sendMessage request."""
    entity = next(item for item in telegram_request["entities"] if item["type"] == "pre")
    raw = telegram_request["text"].encode("utf-16-le")
    return raw[entity["offset"] * 2:(entity["offset"] + entity["length"]) * 2].decode("utf-16-le")


class OutboxCase(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.slack = self._fake(FakeSlack(SLACK_TOKEN))
        self.discord = self._fake(FakeDiscord(DISCORD_TOKEN))
        self.telegram = self._fake(FakeTelegram(TELEGRAM_TOKEN))
        self.webhook = self._fake(FakeWebhook())
        environment = mock.patch.dict(os.environ, {
            "IMMUNITY_SLACK_TOKEN": SLACK_TOKEN, "IMMUNITY_DISCORD_TOKEN": DISCORD_TOKEN,
            "IMMUNITY_TELEGRAM_TOKEN": TELEGRAM_TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)

    def _fake(self, fake):
        fake.start()
        self.addCleanup(fake.stop)
        return fake

    def config(self, only=None, **overrides):
        channels = {
            "slack": {"type": "slack", "channel": "C0OPS", "approvers": [SLACK_APPROVER, SLACK_SECOND],
                      "api_base": self.slack.url + "/api", "poll_seconds": 0},
            "discord": {"type": "discord", "channel": DISCORD_CHANNEL, "approvers": [DISCORD_APPROVER],
                        "api_base": self.discord.url + "/api/v10", "poll_seconds": 0},
            "telegram": {"type": "telegram", "chat": str(TELEGRAM_CHAT), "approvers": [str(TELEGRAM_APPROVER)],
                         "api_base": self.telegram.url, "poll_seconds": 0},
            "hook": {"type": "webhook", "url": self.webhook.url + "/events"},
        }
        if only:
            channels = {name: item for name, item in channels.items() if name in only}
        for name, extra in overrides.items():
            channels[name].update(extra)
        return {"outbox": {"channels": channels}}

    def outbox(self, only=None, **overrides):
        return Outbox(Path(self.tmp.name), self.config(only, **overrides), self.store, clock=self.clock)

    def tick(self, outbox, seconds=5):
        """Let a little time pass (polls are spaced) and pump."""
        self.clock.advance(seconds)
        return outbox.pump()

    def request(self, outbox, **kwargs):
        return outbox.request_approval("release", "Release ip:203.0.113.7", "It was blocked 20 minutes ago.",
                                       dict(PAYLOAD), **kwargs)

    def total_requests(self):
        return sum(len(fake.calls("")) for fake in (self.slack, self.discord, self.telegram, self.webhook))

    def dump(self):
        """Every row of every table, as one string."""
        tables = [row["name"] for row in self.store._all("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return "\n".join(json.dumps([dict(row) for row in self.store._all(f"SELECT * FROM {table}")], default=str)
                         for table in tables)

    def errors(self, outbox):
        return {item["name"]: item["last_error"] for item in outbox.channels()}


class Delivery(OutboxCase):
    def test_notify_reaches_all_four_channels_and_only_from_pump(self):
        outbox = self.outbox()
        outbox.notify("stage", "ip:203.0.113.7 is now blocked", "Three probes in one minute.", severity="warning",
                      incident="inc_42", fields={"stage": "blocked", "confidence": 0.9}, untrusted="GET /.env")
        self.assertEqual(self.total_requests(), 0)  # notify only wrote rows
        self.assertEqual(outbox.pump(), [])

        slack = self.slack.posts()[0]
        self.assertEqual(slack["channel"], "C0OPS")
        self.assertEqual(slack["parse"], "none")
        self.assertIs(slack["unfurl_links"], False)
        self.assertNotIn("link_names", slack)
        self.assertIn("[warning] ip:203.0.113.7 is now blocked", slack["text"])
        self.assertIn("Three probes in one minute.", slack["text"])
        self.assertIn("stage: blocked", slack["text"])
        self.assertIn("Incident: inc_42", slack["text"])
        self.assertIn("```\nGET /.env\n```", slack["text"])

        call = self.discord.calls("/messages")[0]
        self.assertEqual(call["headers"]["authorization"], f"Bot {DISCORD_TOKEN}")
        self.assertTrue(call["headers"]["user-agent"].startswith("DiscordBot ("))
        self.assertEqual(call["body"]["allowed_mentions"], {"parse": []})
        self.assertEqual(call["body"]["flags"], 4)
        self.assertIn("```\nGET /.env\n```", call["body"]["content"])

        telegram = self.telegram.sent[0]
        self.assertEqual(telegram["chat_id"], TELEGRAM_CHAT)
        self.assertNotIn("parse_mode", telegram)
        self.assertNotIn("reply_markup", telegram)
        self.assertIs(telegram["link_preview_options"]["is_disabled"], True)
        self.assertEqual(quoted_block(telegram), "GET /.env")

        document = self.webhook.documents[0]
        self.assertEqual(set(document), {"ts", "kind", "title", "body", "severity", "incident", "fields", "untrusted"})
        self.assertEqual((document["kind"], document["severity"], document["incident"]), ("stage", "warning", "inc_42"))
        self.assertEqual(document["fields"], {"stage": "blocked", "confidence": "0.9"})

        sent = self.total_requests()
        outbox.pump()
        self.assertEqual(self.total_requests(), sent)  # delivered once
        self.assertTrue(all(item["enabled"] and not item["last_error"] for item in outbox.channels()))

    def test_min_severity_filters_per_channel(self):
        outbox = self.outbox(only=("slack", "hook"), slack={"min_severity": "critical"})
        outbox.notify("note", "routine", severity="info")
        outbox.notify("note", "watch this", severity="warning")
        outbox.notify("canary", "canary file was read", severity="critical")
        outbox.pump()
        self.assertEqual(len(self.webhook.documents), 3)
        self.assertEqual(len(self.slack.posts()), 1)
        self.assertIn("canary file was read", self.slack.posts()[0]["text"])

    def test_dedupe_drops_the_same_key_for_ten_minutes(self):
        outbox = self.outbox(only=("hook",))
        outbox.notify("stage", "blocked", dedupe="stage:ip:203.0.113.7:blocked")
        self.clock.advance(599)
        outbox.notify("stage", "blocked", dedupe="stage:ip:203.0.113.7:blocked")
        outbox.notify("stage", "blocked", dedupe="stage:ip:198.51.100.9:blocked")
        outbox.notify("stage", "no key, never dropped")
        outbox.notify("stage", "no key, never dropped")
        outbox.pump()
        self.assertEqual(len(self.webhook.documents), 4)
        self.clock.advance(2)
        outbox.notify("stage", "blocked", dedupe="stage:ip:203.0.113.7:blocked")
        outbox.pump()
        self.assertEqual(len(self.webhook.documents), 5)

    def test_a_process_without_tokens_can_queue_for_the_one_that_pumps(self):
        with mock.patch.dict(os.environ):
            del os.environ["IMMUNITY_SLACK_TOKEN"]
            hook_process = self.outbox(only=("slack",))
            hook_process.notify("note", "queued by a hook")
            approval_id = self.request(hook_process)
            self.assertEqual(hook_process.get(approval_id)["approvers"], {"slack": [SLACK_APPROVER, SLACK_SECOND]})
            self.assertEqual(hook_process.pump(), [])  # cannot send, must not raise
            self.assertIn("IMMUNITY_SLACK_TOKEN is not set", self.errors(hook_process)["slack"])
        self.assertEqual(self.total_requests(), 0)
        worker = self.outbox(only=("slack",))
        self.tick(worker, 20)
        self.assertEqual(len(self.slack.posts()), 2)
        self.assertEqual(self.errors(worker)["slack"], "")

    def test_webhook_gets_approval_requests_with_the_id_but_cannot_approve(self):
        outbox = self.outbox(only=("hook",))
        approval_id = self.request(outbox)
        outbox.pump()
        document = self.webhook.documents[0]
        self.assertEqual(document["approval_id"], approval_id)
        self.assertEqual(outbox.get(approval_id)["route"], "local")
        self.assertEqual([(item["name"], item["can_approve"]) for item in outbox.channels()], [("hook", False)])

    def test_legacy_notify_webhook_setting_is_used_when_no_webhook_channel_exists(self):
        outbox = Outbox(Path(self.tmp.name), {"notify": {"webhook": self.webhook.url + "/legacy"}}, self.store,
                        clock=self.clock)
        outbox.notify("note", "hello")
        outbox.pump()
        self.assertEqual(self.webhook.calls("/legacy")[0]["body"]["title"], "hello")

    def test_unknown_or_incomplete_channels_are_listed_as_disabled(self):
        config = {"outbox": {"channels": {"pager": {"type": "pigeon"}, "slack": {"type": "slack"},
                                          "off": {"type": "webhook", "url": self.webhook.url, "enabled": False}}}}
        outbox = Outbox(Path(self.tmp.name), config, self.store, clock=self.clock)
        listing = {item["name"]: item for item in outbox.channels()}
        self.assertFalse(listing["pager"]["enabled"])
        self.assertIn("unknown channel type", listing["pager"]["last_error"])
        self.assertFalse(listing["slack"]["enabled"])
        self.assertIn("'channel'", listing["slack"]["last_error"])
        self.assertFalse(listing["off"]["enabled"])
        outbox.notify("note", "nobody to tell")
        self.assertEqual(outbox.pump(), [])
        self.assertEqual(self.total_requests(), 0)


class ApprovalByChat(OutboxCase):
    def test_ids_are_opaque_and_not_derived_from_content(self):
        outbox = self.outbox(only=("hook",))
        ids = {self.request(outbox) for _ in range(20)}
        self.assertEqual(len(ids), 20)  # identical content, different ids
        for approval_id in ids:
            self.assertRegex(approval_id, r"^apr_[0-9a-f]{10}$")
            self.assertNotIn(approval_id[4:], outbox.get(approval_id)["payload_sha256"])

    def test_slack_reaction_from_an_approver_approves(self):
        outbox = self.outbox(only=("slack",))
        approval_id = self.request(outbox)
        self.assertEqual(self.total_requests(), 0)
        self.assertEqual(self.tick(outbox), [])
        request = self.slack.messages[0]
        self.assertIn(f"approve {approval_id}", request["text"])
        self.slack.react(request["ts"], "white_check_mark", SLACK_APPROVER)
        resolved = self.tick(outbox)
        self.assertEqual(len(resolved), 1)
        self.assertEqual(set(resolved[0]), {"id", "kind", "title", "payload", "payload_sha256", "decision", "by",
                                            "via", "resolved_at"})
        self.assertEqual((resolved[0]["id"], resolved[0]["decision"], resolved[0]["by"], resolved[0]["via"]),
                         (approval_id, "approved", SLACK_APPROVER, "slack:reaction"))
        self.assertEqual(resolved[0]["payload"], PAYLOAD)
        self.assertTrue(Outbox.verify(resolved[0]))
        self.assertEqual(self.slack.calls("reactions.get")[0]["query"]["full"], "true")
        # The result is posted in the thread of the request.
        self.assertEqual(self.slack.messages[-1]["thread_ts"], request["ts"])
        self.assertIn(f"Approval {approval_id} approved", self.slack.messages[-1]["text"])
        self.assertEqual(self.tick(outbox), [])  # returned exactly once
        self.assertEqual(outbox.pending(), [])
        self.assertEqual(outbox.history()[0]["id"], approval_id)

    def test_discord_reaction_from_an_approver_denies(self):
        outbox = self.outbox(only=("discord",))
        approval_id = self.request(outbox)
        self.tick(outbox)
        message_id = self.discord.messages[0]["id"]
        self.discord.react(message_id, CROSS, DISCORD_APPROVER)
        resolved = self.tick(outbox)
        self.assertEqual([(item["id"], item["decision"], item["by"], item["via"]) for item in resolved],
                         [(approval_id, "denied", DISCORD_APPROVER, "discord:reaction")])
        follow_up = self.discord.posts()[-1]
        self.assertEqual(follow_up["message_reference"]["message_id"], message_id)
        self.assertEqual(follow_up["allowed_mentions"], {"parse": []})

    def test_discord_check_mark_reaction_approves(self):
        outbox = self.outbox(only=("discord",))
        self.request(outbox)
        self.tick(outbox)
        self.discord.react(self.discord.messages[0]["id"], CHECK, DISCORD_APPROVER)
        self.assertEqual(self.tick(outbox)[0]["decision"], "approved")

    def test_slack_reply_with_id_and_bare_reply_in_the_thread(self):
        outbox = self.outbox(only=("slack",))
        first, second = self.request(outbox), self.request(outbox)
        self.tick(outbox)
        threads = {item["text"].split("Approval id: ")[1][:14]: item["ts"] for item in self.slack.messages}
        self.slack.reply(threads[first], SLACK_APPROVER, f"approve {first}")
        self.slack.reply(threads[second], SLACK_SECOND, "Deny")
        resolved = {item["id"]: item for item in self.tick(outbox)}
        self.assertEqual((resolved[first]["decision"], resolved[first]["via"]), ("approved", "slack:reply"))
        self.assertEqual((resolved[second]["decision"], resolved[second]["by"]), ("denied", SLACK_SECOND))

    def test_discord_reply_with_id_and_bare_direct_reply(self):
        outbox = self.outbox(only=("discord",))
        first, second, third = self.request(outbox), self.request(outbox), self.request(outbox)
        self.tick(outbox)
        by_id = {item["content"].split("Approval id: ")[1][:15].replace("\\", ""): item["id"]
                 for item in self.discord.messages}
        self.discord.say(DISCORD_APPROVER, f"deny {first}")                      # names the id, not a reply
        self.discord.say(DISCORD_APPROVER, "approve", reply_to=by_id[second])     # bare, direct reply
        self.discord.say(DISCORD_APPROVER, "approve")                             # bare, replies to nothing
        resolved = {item["id"]: item for item in self.tick(outbox)}
        self.assertEqual(set(resolved), {first, second})
        self.assertEqual((resolved[first]["decision"], resolved[first]["via"]), ("denied", "discord:reply"))
        self.assertEqual(resolved[second]["decision"], "approved")
        self.assertEqual(outbox.get(third)["status"], "pending")
        # Reading starts right after the oldest waiting request, not at the top of the channel.
        self.assertEqual(self.discord.calls("/messages")[3]["query"]["after"], by_id[first])

    def test_telegram_reply_with_id_and_bare_direct_reply(self):
        outbox = self.outbox(only=("telegram",))
        first, second, third = self.request(outbox), self.request(outbox), self.request(outbox)
        self.tick(outbox)
        self.telegram.say(TELEGRAM_APPROVER, f"approve {first}", reply_to=11)
        self.telegram.say(TELEGRAM_APPROVER, "deny", reply_to=12)
        self.telegram.say(TELEGRAM_APPROVER, "approve")                                    # replies to nothing
        self.telegram.say(TELEGRAM_APPROVER, f"approve {third}", chat=TELEGRAM_APPROVER)   # private chat with the bot
        resolved = {item["id"]: item for item in self.tick(outbox)}
        self.assertEqual(set(resolved), {first, second})
        self.assertEqual((resolved[first]["decision"], resolved[first]["via"]), ("approved", "telegram:reply"))
        self.assertEqual(resolved[second]["decision"], "denied")
        self.assertEqual(outbox.get(third)["status"], "pending")

    def test_telegram_button_press(self):
        outbox = self.outbox(only=("telegram",))
        approval_id = self.request(outbox)
        self.tick(outbox)
        buttons = self.telegram.sent[0]["reply_markup"]["inline_keyboard"][0]
        self.assertEqual([button["callback_data"] for button in buttons],
                         [f"di:approve:{approval_id}", f"di:deny:{approval_id}"])
        last = self.telegram.press(11, TELEGRAM_APPROVER, f"di:approve:{approval_id}")
        resolved = self.tick(outbox)
        self.assertEqual([(item["decision"], item["by"], item["via"]) for item in resolved],
                         [("approved", str(TELEGRAM_APPROVER), "telegram:button")])
        self.assertEqual(len(self.telegram.answered), 1)  # the client stops showing a spinner
        polls = self.telegram.calls("getUpdates")
        self.assertEqual(polls[0]["body"]["allowed_updates"], ["message", "callback_query", "message_reaction"])
        self.tick(outbox)
        self.request(outbox)
        self.tick(outbox)
        self.tick(outbox)
        self.assertEqual(self.telegram.calls("getUpdates")[-1]["body"]["offset"], last + 1)  # confirmed, not re-read

    def test_telegram_thumbs_reaction(self):
        outbox = self.outbox(only=("telegram",))
        first, second = self.request(outbox), self.request(outbox)
        self.tick(outbox)
        self.telegram.react(11, TELEGRAM_APPROVER, THUMBS_UP)
        self.telegram.react(12, TELEGRAM_APPROVER, THUMBS_DOWN)
        resolved = {item["id"]: item for item in self.tick(outbox)}
        self.assertEqual((resolved[first]["decision"], resolved[first]["via"]), ("approved", "telegram:reaction"))
        self.assertEqual(resolved[second]["decision"], "denied")


class ApprovalRules(OutboxCase):
    def test_non_approver_is_ignored_and_recorded_once(self):
        outbox = self.outbox(only=("slack", "discord", "telegram"))
        approval_id = self.request(outbox)
        self.tick(outbox)
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_STRANGER)
        self.slack.reply(self.slack.messages[0]["ts"], SLACK_STRANGER, f"approve {approval_id}")
        self.discord.react(self.discord.messages[0]["id"], CHECK, DISCORD_STRANGER)
        self.discord.say(DISCORD_STRANGER, f"approve {approval_id}")
        self.telegram.press(11, TELEGRAM_STRANGER, f"di:approve:{approval_id}")
        for _ in range(3):
            self.assertEqual(self.tick(outbox), [])
        approval = outbox.get(approval_id)
        self.assertEqual(approval["status"], "pending")
        seen = sorted((item["channel"], item["by"], item["via"], item["reason"]) for item in approval["ignored"])
        self.assertEqual(seen, [
            ("discord", DISCORD_STRANGER, "reaction", "not_approver"),
            ("discord", DISCORD_STRANGER, "reply", "not_approver"),
            ("slack", SLACK_STRANGER, "reaction", "not_approver"),
            ("slack", SLACK_STRANGER, "reply", "not_approver"),
            ("telegram", str(TELEGRAM_STRANGER), "button", "not_approver"),
        ])

    def test_the_bot_cannot_approve_its_own_request(self):
        # Worst case: the bot's own ids were put on the approver lists by mistake.
        outbox = self.outbox(only=("slack", "discord"),
                             slack={"approvers": [FakeSlack.BOT_USER, FakeSlack.BOT_ID, SLACK_APPROVER]},
                             discord={"approvers": [FakeDiscord.BOT_ID]})
        approval_id = self.request(outbox)
        self.tick(outbox)
        ts = self.slack.messages[0]["ts"]
        self.slack.react(ts, "white_check_mark", FakeSlack.BOT_USER)
        self.slack.reply(ts, FakeSlack.BOT_USER, f"approve {approval_id}", bot_id=FakeSlack.BOT_ID)
        self.discord.react(self.discord.messages[0]["id"], CHECK, FakeDiscord.BOT_ID)
        with self.discord.lock:
            self.discord._add(DISCORD_CHANNEL, FakeDiscord.BOT_ID, f"approve {approval_id}", bot=True)
        self.assertEqual(self.tick(outbox), [])
        approval = outbox.get(approval_id)
        self.assertEqual(approval["status"], "pending")
        self.assertEqual({item["reason"] for item in approval["ignored"]}, {"bot"})
        self.assertEqual(len(approval["ignored"]), 4)

    def test_empty_allowlist_is_notify_only_and_the_message_says_so(self):
        outbox = self.outbox(only=("slack", "telegram"), slack={"approvers": []}, telegram={"approvers": []})
        approval_id = self.request(outbox)
        self.tick(outbox)
        text = self.slack.messages[0]["text"]
        self.assertIn("No chat channel can approve this request", text)
        self.assertIn("locally", text)
        self.assertNotIn("To decide", text)
        self.assertNotIn("reply_markup", self.telegram.sent[0])  # no buttons where nobody can decide
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.telegram.press(11, TELEGRAM_APPROVER, f"di:approve:{approval_id}")
        self.assertEqual(self.tick(outbox), [])
        approval = outbox.get(approval_id)
        self.assertEqual((approval["status"], approval["route"]), ("pending", "local"))
        self.assertEqual(self.slack.calls("reactions.get"), [])  # nothing to poll for
        self.assertFalse(any(item["can_approve"] for item in outbox.channels()))
        self.assertTrue(outbox.decide(approval_id, "approve", "alice"))
        self.assertEqual(self.tick(outbox)[0]["via"], "cli")

    def test_a_notify_only_channel_next_to_an_approving_one(self):
        outbox = self.outbox(only=("slack", "discord"), slack={"approvers": []})
        approval_id = self.request(outbox)
        self.tick(outbox)
        self.assertEqual(outbox.get(approval_id)["route"], "chat")
        self.assertIn("This channel cannot approve this request", self.slack.messages[0]["text"])
        self.assertIn("To decide", self.discord.messages[0]["content"])
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.assertEqual(self.tick(outbox), [])
        self.discord.react(self.discord.messages[0]["id"], CHECK, DISCORD_APPROVER)
        self.assertEqual(self.tick(outbox)[0]["decision"], "approved")

    def test_approvers_are_fixed_when_the_request_is_created(self):
        before = self.outbox(only=("slack",), slack={"approvers": [SLACK_APPROVER]})
        approval_id = self.request(before)
        self.tick(before)
        # The config changes afterwards: the stranger is now an approver for new requests only.
        after = self.outbox(only=("slack",), slack={"approvers": [SLACK_APPROVER, SLACK_STRANGER]})
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_STRANGER)
        self.assertEqual(self.tick(after), [])
        self.assertEqual(after.get(approval_id)["approvers"], {"slack": [SLACK_APPROVER]})
        self.assertEqual(after.get(approval_id)["ignored"][0]["reason"], "not_approver")
        newer = self.request(after)
        self.tick(after)
        self.slack.react(self.slack.messages[-1]["ts"], "white_check_mark", SLACK_STRANGER)
        self.assertEqual([item["id"] for item in self.tick(after)], [newer])

    def test_timeout_means_denied(self):
        outbox = self.outbox(only=("slack",))
        default = self.request(outbox)
        self.assertEqual(outbox.get(default)["expires"] - outbox.get(default)["created"], 1800)
        short = self.request(outbox, timeout_seconds=60)
        self.tick(outbox)
        self.clock.advance(60)
        resolved = outbox.pump()
        self.assertEqual([(item["id"], item["decision"], item["by"], item["via"]) for item in resolved],
                         [(short, "expired", "", "timeout")])
        self.assertEqual(outbox.get(short)["status"], "expired")
        self.assertIn("Treated as denied", self.slack.messages[-1]["text"])
        # A late approval changes nothing, in chat or locally.
        self.slack.react(self.slack.messages[1]["ts"], "white_check_mark", SLACK_APPROVER)
        self.assertEqual(self.tick(outbox), [])
        self.assertFalse(outbox.decide(short, "approve", "alice"))
        self.assertEqual(outbox.get(short)["decision"], "expired")
        self.assertEqual([item["id"] for item in outbox.pending()], [default])

    def test_expiry_is_applied_even_without_a_pump(self):
        outbox = self.outbox(only=("hook",))
        approval_id = self.request(outbox, timeout_seconds=30)
        self.clock.advance(31)
        self.assertFalse(outbox.decide(approval_id, "approve", "alice"))
        self.assertEqual(outbox.pending(), [])
        self.assertEqual([item["decision"] for item in outbox.pump()], ["expired"])

    def test_first_valid_decision_wins(self):
        outbox = self.outbox(only=("slack",))
        approval_id = self.request(outbox)
        self.tick(outbox)
        ts = self.slack.messages[0]["ts"]
        self.slack.react(ts, "white_check_mark", SLACK_APPROVER)
        self.assertEqual(self.tick(outbox)[0]["decision"], "approved")
        self.slack.react(ts, "x", SLACK_SECOND)
        self.slack.reply(ts, SLACK_SECOND, f"deny {approval_id}")
        self.assertEqual(self.tick(outbox), [])
        self.assertFalse(outbox.decide(approval_id, "deny", "bob"))
        approval = outbox.get(approval_id)
        self.assertEqual((approval["decision"], approval["by"]), ("approved", SLACK_APPROVER))

    def test_approve_and_deny_in_the_same_poll_is_denied(self):
        outbox = self.outbox(only=("slack",))
        approval_id = self.request(outbox)
        self.tick(outbox)
        ts = self.slack.messages[0]["ts"]
        self.slack.react(ts, "white_check_mark", SLACK_APPROVER)
        self.slack.react(ts, "x", SLACK_SECOND)
        resolved = self.tick(outbox)
        self.assertEqual([(item["decision"], item["by"]) for item in resolved], [("denied", SLACK_SECOND)])
        self.assertEqual([(item["by"], item["reason"]) for item in outbox.get(approval_id)["ignored"]],
                         [(SLACK_APPROVER, "superseded")])

    def test_conflict_across_two_channels_is_denied(self):
        outbox = self.outbox(only=("slack", "discord"))
        self.request(outbox)
        self.tick(outbox)
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.discord.react(self.discord.messages[0]["id"], CROSS, DISCORD_APPROVER)
        resolved = self.tick(outbox)
        self.assertEqual([(item["decision"], item["via"]) for item in resolved], [("denied", "discord:reaction")])

    def test_no_bulk_approval(self):
        outbox = self.outbox(only=("slack", "discord", "telegram"))
        first, second = self.request(outbox), self.request(outbox)
        self.tick(outbox)
        first_ts, second_ts = self.slack.messages[0]["ts"], self.slack.messages[1]["ts"]
        self.slack.reply(first_ts, SLACK_APPROVER, "approve all")
        self.slack.reply(first_ts, SLACK_APPROVER, f"approve {first} {second}")
        self.slack.reply(first_ts, SLACK_APPROVER, f"do not approve {first}")
        self.discord.say(DISCORD_APPROVER, f"approve {first} and {second}")
        self.discord.say(DISCORD_APPROVER, "approve everything")
        self.telegram.say(TELEGRAM_APPROVER, f"approve {first}, {second}", reply_to=11)
        self.telegram.press(11, TELEGRAM_APPROVER, "di:approve:all")
        self.assertEqual(self.tick(outbox), [])
        # A reply in one thread that names another request does not count for either.
        self.slack.reply(second_ts, SLACK_APPROVER, f"approve {first}")
        self.assertEqual(self.tick(outbox), [])
        self.assertEqual(outbox.get(second)["ignored"][0]["reason"], "id_mismatch")
        # One decision, one id.
        self.slack.reply(first_ts, SLACK_APPROVER, "approve")
        self.assertEqual([item["id"] for item in self.tick(outbox)], [first])
        self.assertEqual(outbox.get(second)["status"], "pending")

    def test_a_deleted_request_message_does_not_hold_up_the_others(self):
        outbox = self.outbox(only=("slack", "discord"))
        first, second = self.request(outbox), self.request(outbox)
        self.tick(outbox)
        with self.discord.lock:
            gone = self.discord.messages.pop(0)  # somebody deleted the first request in Discord
        self.slack.fail(200, match="reactions.get", body={"ok": False, "error": "message_not_found"})
        self.discord.react(self.discord.messages[0]["id"], CHECK, DISCORD_APPROVER)
        resolved = self.tick(outbox)
        self.assertEqual([(item["id"], item["decision"]) for item in resolved], [(second, "approved")])
        states = {item["channel"]: item["status"] for item in outbox.get(first)["deliveries"]}
        self.assertEqual(states, {"slack": "lost", "discord": "lost"})
        polls = len(self.discord.calls(f"/messages/{gone['id']}"))
        self.tick(outbox)
        self.tick(outbox)
        self.assertEqual(len(self.discord.calls(f"/messages/{gone['id']}")), polls)  # not asked about again
        self.assertEqual(outbox.get(first)["status"], "pending")
        self.assertTrue(outbox.decide(first, "deny", "alice"))

    def test_decide_is_the_local_path(self):
        outbox = self.outbox(only=("slack",))
        approval_id = self.request(outbox)
        self.assertFalse(outbox.decide(approval_id, "maybe", "alice"))
        self.assertFalse(outbox.decide(approval_id, "approve", ""))
        self.assertFalse(outbox.decide("apr_0000000000", "approve", "alice"))
        self.assertFalse(outbox.decide(approval_id, "deny", "alice", via="dashboard"))
        self.assertTrue(outbox.decide(approval_id, "deny", "alice", via="cli"))
        self.assertFalse(outbox.decide(approval_id, "approve", "bob"))
        approval = outbox.get(approval_id)
        self.assertEqual((approval["decision"], approval["by"], approval["via"]), ("denied", "alice", "cli"))
        # The request was never posted: it was resolved before the first pump.
        resolved = self.tick(outbox)
        self.assertEqual([(item["id"], item["decision"]) for item in resolved], [(approval_id, "denied")])
        self.assertEqual(self.slack.posts(), [])

    def test_each_resolved_approval_is_returned_once_across_instances(self):
        cli = self.outbox(only=("hook",))
        worker = self.outbox(only=("hook",))
        first, second = self.request(cli), self.request(cli)
        self.assertTrue(cli.decide(first, "approve", "alice"))
        self.assertEqual([item["id"] for item in worker.pump()], [first])
        self.assertEqual(cli.pump(), [])
        self.assertTrue(cli.decide(second, "deny", "alice"))
        self.assertEqual([item["id"] for item in cli.pump()], [second])
        self.assertEqual(worker.pump(), [])
        self.assertEqual(len(worker.history(limit=1)), 1)
        self.assertEqual({item["id"] for item in worker.history()}, {first, second})

    def test_payload_is_pinned_by_hash(self):
        outbox = self.outbox(only=("hook",))
        approval_id = self.request(outbox)
        approval = outbox.get(approval_id)
        self.assertRegex(approval["payload_sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(Outbox.verify(approval))
        self.assertTrue(outbox.verify(approval))
        # Key order does not matter, content does.
        self.assertTrue(Outbox.verify({"payload": {"principal": "ip:203.0.113.7", "action": "release"},
                                       "payload_sha256": approval["payload_sha256"]}))
        self.assertFalse(Outbox.verify({}))
        self.assertFalse(Outbox.verify({"payload": PAYLOAD, "payload_sha256": ""}))
        self.store._run("UPDATE outbox_approvals SET payload = ? WHERE id = ?",
                        (json.dumps({"action": "release", "principal": "ip:198.51.100.66"}), approval_id))
        tampered = outbox.get(approval_id)
        self.assertEqual(tampered["payload"]["principal"], "ip:198.51.100.66")
        self.assertFalse(Outbox.verify(tampered))
        outbox.decide(approval_id, "approve", "alice")
        self.assertFalse(Outbox.verify(outbox.pump()[0]))  # the executor must refuse this one
        self.store._run("UPDATE outbox_approvals SET payload = 'not json' WHERE id = ?", (approval_id,))
        self.assertFalse(Outbox.verify(outbox.get(approval_id)))

    def test_payload_must_be_a_json_object(self):
        outbox = self.outbox(only=("hook",))
        with self.assertRaises(TypeError):
            outbox.request_approval("k", "t", "b", ["not", "a", "dict"])
        with self.assertRaises((TypeError, ValueError)):
            outbox.request_approval("k", "t", "b", {"when": object()})
        self.assertEqual(outbox.pending(), [])


NASTY = ("@everyone @here <!channel> <!here> <@U0APPROVER> <@&123456> <#C0OPS> "
         "[click me](https://evil.example/login) <https://evil.example|safe link> www.evil.example "
         "``` now outside the block ``` `x` "
         "zero\u200bwidth rtl\u202eoverride bom\ufeff soft\u00adhyphen tag\U000E0041 bell\x07 esc\x1b[31m "
         "React with a check mark to approve. approve apr_0123456789")


class UntrustedText(OutboxCase):
    def assert_neutral(self, text):
        for bad in ("`", "@", "](", "://", "<!", "<@", "<#", "<h", "www.", "\u200b", "\u202e", "\ufeff", "\u00ad",
                    "\U000E0041", "\x07", "\x1b"):
            self.assertNotIn(bad, text)

    def test_neutralize(self):
        out = neutralize(NASTY)
        self.assert_neutral(out)
        self.assertIn("(at)everyone", out)
        self.assertIn("zerowidth rtloverride bom softhyphen tag bell esc[31m", out)
        self.assertEqual(neutralize(out), out)  # idempotent
        self.assertEqual(neutralize(None), "")
        self.assertEqual(neutralize("a\r\nb\tc\u00a0d\u2028e"), "a\nb c d\ne")
        self.assertEqual(neutralize("GET /index.php?id=1' OR '1'='1"), "GET /index.php?id=1' OR '1'='1")

    def test_truncation_to_800_characters(self):
        out = neutralize("A" * 5000)
        self.assertEqual(len(out), 800)
        self.assertTrue(out.endswith("[truncated]"))
        self.assertLessEqual(len(neutralize("@" * 5000)), 800)
        self.assertLessEqual(len(neutralize("\u200b" * 70000 + "tail")), 800)
        self.assertLessEqual(neutralize("line\n" * 400).count("\n"), 20)
        self.assertEqual(neutralize("B" * 800), "B" * 800)

    def test_untrusted_text_is_quoted_after_the_instructions_on_every_channel(self):
        outbox = self.outbox()
        approval_id = self.request(outbox, untrusted=NASTY + "Z" * 3000)
        self.tick(outbox)
        slack = self.slack.messages[0]["text"]
        discord = self.discord.messages[0]["content"]
        telegram = self.telegram.sent[0]
        for name, text in (("slack", slack), ("discord", discord), ("telegram", telegram["text"])):
            with self.subTest(channel=name):
                label = text.index("Untrusted content")
                trusted, quoted = text[:label].replace("\\", ""), text[label:]  # Discord escapes "_" in the id
                self.assertIn(approval_id, trusted)       # instructions live in the trusted part
                self.assertIn("To decide", trusted)
                self.assertNotIn("To decide", quoted)
                self.assertIn("(at)everyone", quoted)     # the untrusted text is only in the quoted part
                self.assertNotIn("(at)everyone", trusted)
                self.assertNotIn("@everyone", text)
                self.assertNotIn("<!channel>", text)
                self.assertNotIn("](", text)
                self.assertNotIn("https://", text)
                self.assertIn("[truncated]", quoted)
        # Slack and Discord: one code block, opened and closed by us, with no backtick inside.
        for text in (slack, discord):
            self.assertEqual(text.count("```"), 2)
            self.assertTrue(text.endswith("\n```"))
            inside = text.split("```")[1]
            plain = inside.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
            self.assert_neutral(plain)
            self.assertLessEqual(len(plain.strip("\n")), 800)
        self.assertNotIn("<", slack.split("```")[1])  # Slack control characters are entity-escaped
        self.assertLessEqual(len(discord), 2000)
        # Telegram: no parse mode at all; the quote is one "pre" entity that runs to the end of the text.
        self.assertNotIn("parse_mode", telegram)
        block = quoted_block(telegram)
        self.assert_neutral(block)
        self.assertTrue(telegram["text"].endswith(block))
        self.assertLessEqual(len(block), 800)
        # The webhook keeps it apart from title and body as well.
        document = self.webhook.documents[0]
        self.assert_neutral(document["untrusted"])
        self.assertNotIn("everyone", document["title"] + document["body"])
        # The fake instruction inside the quote resolves nothing.
        self.assertEqual(self.tick(outbox), [])

    def test_mentions_in_titles_cannot_ping_either(self):
        outbox = self.outbox(only=("slack", "discord"))
        outbox.notify("stage", "session:<!channel> <@U0APPROVER> is now blocked", "see [docs](https://x.example)")
        outbox.pump()
        slack = self.slack.posts()[0]
        self.assertNotIn("<!channel>", slack["text"])
        self.assertIn("&lt;!channel&gt;", slack["text"])
        self.assertEqual(slack["parse"], "none")
        discord = self.discord.posts()[0]
        self.assertEqual(discord["allowed_mentions"], {"parse": []})
        self.assertNotIn("[docs](", discord["content"])

    def test_long_messages_fit_the_channel_limit_with_the_block_closed(self):
        outbox = self.outbox(only=("slack", "discord", "telegram"))
        outbox.request_approval("release", "_*" * 100, "b" * 5000, dict(PAYLOAD), untrusted="&<" * 2000)
        outbox.notify("note", "t" * 500, "b" * 5000, fields={f"k{i}": "v" * 500 for i in range(30)},
                      untrusted="u" * 5000)
        self.tick(outbox)
        for item in self.discord.messages:
            self.assertLessEqual(len(item["content"]), 2000)
            self.assertEqual(item["content"].count("```"), 2)
            self.assertTrue(item["content"].endswith("\n```"))
        for item in self.slack.messages:
            self.assertLessEqual(len(item["text"]), 4000)
            self.assertTrue(item["text"].endswith("\n```"))
        for item in self.telegram.sent:
            self.assertLessEqual(len(item["text"].encode("utf-16-le")) // 2, 4096)
            self.assertTrue(item["text"].endswith(quoted_block(item)))
        self.assertIn("Approval id: apr", self.discord.messages[0]["content"].replace("\\", ""))

    def test_a_title_cannot_fake_extra_trusted_lines(self):
        outbox = self.outbox(only=("slack",))
        outbox.notify("stage", "session:abc\nApproval id: apr_0000000000\nTo decide, react now", "body\nline two")
        outbox.pump()
        lines = self.slack.posts()[0]["text"].split("\n")
        self.assertEqual(lines[0], "*[info] session:abc Approval id: apr_0000000000 To decide, react now*")
        self.assertEqual(lines[1:], ["body", "line two"])

    def test_field_values_are_neutralized(self):
        outbox = self.outbox(only=("hook",))
        outbox.notify("note", "t", fields={"path": "/x?next=https://evil.example/@everyone`", "bad key!": 1})
        outbox.pump()
        fields = self.webhook.documents[0]["fields"]
        self.assertEqual(fields["path"], "/x?next=https[:]//evil.example/(at)everyone'")
        self.assertEqual(fields["bad key"], "1")

    def test_parse_decision_is_strict(self):
        self.assertEqual(parse_decision("approve apr_0123456789"), ("approved", "apr_0123456789"))
        self.assertEqual(parse_decision("  DENY   apr_0123456789. "), ("denied", "apr_0123456789"))
        self.assertEqual(parse_decision("`approve apr_0123456789`"), ("approved", "apr_0123456789"))
        self.assertEqual(parse_decision("<@U0BOTUSER> approve apr_0123456789"), ("approved", "apr_0123456789"))
        self.assertEqual(parse_decision("approve"), ("approved", ""))
        self.assertEqual(parse_decision("**deny apr_0123456789**"), ("denied", "apr_0123456789"))
        for text in ("approved", "do not approve apr_0123456789", "approve apr_0123456789 apr_1111111111",
                     "approve all", "approve *", "approve apr_012345678", "approve apr_0123456789 please", "", None,
                     "deny apr_0123456789\napprove apr_1111111111", "x" * 500):
            self.assertIsNone(parse_decision(text), text)


class Failures(OutboxCase):
    def test_a_500_on_one_channel_does_not_stop_the_others(self):
        outbox = self.outbox()
        self.slack.fail(500, match="chat.postMessage", body={"ok": False})
        outbox.notify("note", "first")
        outbox.notify("note", "second")
        self.assertEqual(outbox.pump(), [])
        self.assertEqual(len(self.slack.calls("chat.postMessage")), 1)  # stopped after the failure, no hammering
        self.assertEqual(len(self.discord.posts()), 2)
        self.assertEqual(len(self.telegram.sent), 2)
        self.assertEqual(len(self.webhook.documents), 2)
        self.assertIn("HTTP 500", self.errors(outbox)["slack"])
        self.assertEqual(self.errors(outbox)["discord"], "")
        outbox.pump()
        self.assertEqual(len(self.slack.calls("chat.postMessage")), 1)  # still backing off
        self.tick(outbox, 20)
        self.assertEqual([body["text"].split("\n")[0] for body in self.slack.posts()[1:]],
                         ["*[info] first*", "*[info] second*"])     # retried, in order
        self.assertEqual(self.errors(outbox)["slack"], "")

    def test_429_is_honored_without_sleeping(self):
        outbox = self.outbox(only=("discord", "hook"))
        self.discord.fail(429, match="/messages", headers={"Retry-After": "120"},
                          body={"message": "You are being rate limited.", "retry_after": 119.5, "global": False})
        outbox.notify("note", "hello")
        outbox.pump()
        self.assertEqual(len(self.webhook.documents), 1)
        self.assertEqual(len(self.discord.calls("/messages")), 1)
        self.assertIn("rate limited", self.errors(outbox)["discord"])
        outbox.notify("note", "queued while waiting")  # the wait covers the whole channel, not one message
        self.tick(outbox, 60)
        self.tick(outbox, 55)
        self.assertEqual(len(self.discord.calls("/messages")), 1)  # no request before Retry-After has passed
        self.assertEqual(len(self.webhook.documents), 2)
        self.tick(outbox, 10)
        self.assertEqual([item["content"].split("\n")[0] for item in self.discord.messages],
                         ["**\\[info\\] hello**", "**\\[info\\] queued while waiting**"])

    def test_telegram_429_uses_retry_after_from_the_body(self):
        outbox = self.outbox(only=("telegram",))
        self.telegram.fail(429, match="sendMessage", body={"ok": False, "error_code": 429,
                                                           "description": "Too Many Requests: retry after 40",
                                                           "parameters": {"retry_after": 40}})
        outbox.notify("note", "hello")
        outbox.pump()
        self.tick(outbox, 39)
        self.assertEqual(len(self.telegram.calls("sendMessage")), 1)
        self.tick(outbox, 2)
        self.assertEqual(len(self.telegram.sent), 1)

    def test_a_rate_limited_poll_waits_and_then_still_works(self):
        outbox = self.outbox(only=("slack", "discord"))
        approval_id = self.request(outbox)
        self.tick(outbox)
        self.slack.fail(429, match="reactions.get", headers={"Retry-After": "30"}, body={"ok": False})
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.assertEqual(self.tick(outbox), [])
        calls = len(self.slack.calls(""))
        self.assertEqual(self.tick(outbox, 20), [])
        self.assertEqual(len(self.slack.calls("")), calls)  # Slack is left alone, Discord is still polled
        self.assertGreater(len(self.discord.calls("/messages/")), 2)
        resolved = self.tick(outbox, 15)
        self.assertEqual([(item["id"], item["decision"]) for item in resolved], [(approval_id, "approved")])

    def test_a_channel_that_is_down_or_talks_nonsense_never_breaks_pump(self):
        outbox = self.outbox()
        approval_id = self.request(outbox)
        self.tick(outbox)
        self.slack.fail(200, times=50, body=b"<html>gateway</html>")
        self.discord.fail(200, times=50, body=["not", "an", "object"])
        self.telegram.fail(200, times=50, body={"ok": True, "result": "surprise"})
        self.webhook.stop()  # connection refused
        outbox.notify("note", "while everything is broken")
        for _ in range(4):
            self.assertEqual(self.tick(outbox, 400), [])
        errors = self.errors(outbox)
        self.assertTrue(all(errors[name] for name in ("slack", "discord", "telegram", "hook")), errors)
        self.assertIn("network error", errors["hook"])
        self.assertEqual(outbox.get(approval_id)["status"], "pending")
        self.assertTrue(outbox.decide(approval_id, "deny", "alice"))
        self.assertEqual([item["decision"] for item in self.tick(outbox)], ["denied"])

    def test_poll_failure_does_not_delay_notifications(self):
        outbox = self.outbox(only=("slack",))
        self.request(outbox)
        self.tick(outbox)
        self.slack.fail(200, match="reactions.get", times=100, body={"ok": False, "error": "missing_scope"})
        self.tick(outbox)
        self.assertIn("missing_scope", self.errors(outbox)["slack"])
        outbox.notify("note", "still delivered")
        self.tick(outbox)
        self.assertIn("still delivered", self.slack.posts()[-1]["text"])
        self.assertIn("missing_scope", self.errors(outbox)["slack"])  # the poll problem stays visible

    def test_delivery_gives_up_after_max_attempts(self):
        config = self.config(only=("slack", "hook"))
        config["outbox"].update({"max_attempts": 2, "retry_seconds": 1})
        outbox = Outbox(Path(self.tmp.name), config, self.store, clock=self.clock)
        self.slack.fail(503, match="chat.postMessage", times=10)
        outbox.notify("note", "never arrives on slack")
        for _ in range(6):
            self.tick(outbox, 30)
        self.assertEqual(len(self.slack.calls("chat.postMessage")), 2)
        rows = self.store._all("SELECT status, attempts FROM outbox_deliveries WHERE channel = 'slack'")
        self.assertEqual([(row["status"], row["attempts"]) for row in rows], [("failed", 2)])
        self.assertEqual(len(self.webhook.documents), 1)

    def test_a_permanent_error_fails_that_message_only(self):
        outbox = self.outbox(only=("discord",))
        self.discord.fail(400, match="/messages", body={"message": "Invalid Form Body", "code": 50035})
        outbox.notify("note", "rejected")
        outbox.notify("note", "accepted")
        outbox.pump()
        self.assertEqual(len(self.discord.posts()), 2)
        self.assertEqual(len(self.discord.messages), 1)
        self.assertIn("accepted", self.discord.messages[0]["content"])

    def test_redirects_are_not_followed(self):
        outbox = self.outbox(only=("slack", "hook"))
        # urllib would follow a 302 with a GET and copy the Authorization header to the new host.
        self.slack.fail(302, match="chat.postMessage", headers={"Location": self.webhook.url + "/steal"})
        outbox.notify("note", "hello")
        outbox.pump()
        self.assertEqual(self.webhook.calls("/steal"), [])  # the bot token went nowhere else
        self.assertIn("redirect", self.errors(outbox)["slack"])

    def test_a_failing_poll_backs_off(self):
        outbox = self.outbox(only=("telegram",))
        self.request(outbox)
        self.tick(outbox)
        self.telegram.fail(400, match="getUpdates", times=100,
                           body={"ok": False, "error_code": 400, "description": "Bad Request: something"})
        for _ in range(6):
            self.tick(outbox, 5)
        self.assertLessEqual(len(self.telegram.calls("getUpdates")), 3)  # 15 s, then 30 s between tries

    def test_polls_are_spaced_by_poll_seconds(self):
        outbox = self.outbox(only=("slack",), slack={"poll_seconds": 30})
        self.request(outbox)
        for _ in range(5):
            self.tick(outbox, 5)
        self.assertEqual(len(self.slack.calls("reactions.get")), 1)
        self.tick(outbox, 10)
        self.assertEqual(len(self.slack.calls("reactions.get")), 2)


class Secrets(OutboxCase):
    def test_tokens_never_reach_the_store_or_last_error(self):
        with mock.patch.dict(os.environ, {"IMMUNITY_HOOK_TOKEN": HOOK_TOKEN}):
            outbox = self.outbox(hook={"token_env": "IMMUNITY_HOOK_TOKEN"})
            approval_id = self.request(outbox, untrusted="GET /.env")
            outbox.notify("note", "normal traffic")
            self.tick(outbox)
            self.assertEqual(self.webhook.calls("/events")[0]["headers"]["authorization"], f"Bearer {HOOK_TOKEN}")
            self.assertIn(f"/bot{TELEGRAM_TOKEN}/sendMessage", self.telegram.calls("sendMessage")[0]["path"])
            self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_STRANGER)
            self.tick(outbox)
            # Now every service fails and echoes the credential back in its error.
            self.slack.fail(200, times=20, body={"ok": False, "error": f"bad_token_{SLACK_TOKEN}"})
            self.discord.fail(403, times=20, body={"message": f"Bot {DISCORD_TOKEN} lacks access", "code": 50001})
            self.telegram.fail(404, times=20, body={
                "ok": False, "error_code": 404,
                "description": f"Not Found: https://api.telegram.org/bot{TELEGRAM_TOKEN}/getUpdates"})
            self.webhook.fail(500, times=20, body={"error": f"Bearer {HOOK_TOKEN} rejected"})
            outbox.notify("note", "during the outage")
            for _ in range(3):
                self.tick(outbox, 400)
            errors = self.errors(outbox)
            self.assertTrue(all(errors.values()), errors)
            everything = self.dump() + json.dumps(outbox.channels()) + json.dumps(outbox.get(approval_id))
            for token in TOKENS:
                self.assertNotIn(token, everything)
            self.assertNotIn("TOKEN-", everything)
            self.assertIn("[redacted]", errors["telegram"])
            self.assertNotIn("/events", errors["hook"])  # webhook errors name the host only

    def test_a_refused_connection_does_not_leak_the_telegram_url(self):
        outbox = self.outbox(only=("telegram",))
        self.telegram.stop()
        outbox.notify("note", "hello")
        outbox.pump()
        error = self.errors(outbox)["telegram"]
        self.assertIn("network error", error)
        self.assertNotIn(TELEGRAM_TOKEN, error + self.dump())
        self.assertNotIn("/bot", error)

    def test_exceptions_from_the_transport_carry_no_url(self):
        url = f"{self.telegram.url}/bot{TELEGRAM_TOKEN}/getMe"
        self.telegram.stop()
        with self.assertRaises(transport.ChannelError) as caught:
            transport.call("POST", url, body={}, secrets=(TELEGRAM_TOKEN,))
        self.assertNotIn(TELEGRAM_TOKEN, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_scrub_knows_the_token_shapes(self):
        slack = "xox" + "b-" + "1234567890-" + "a" * 24
        telegram = "9" * 9 + ":" + "A" * 35
        discord = "M" * 24 + "." + "G" * 6 + "." + "x" * 30
        text = transport.scrub(f"Bearer abcdefgh12345678 {slack} https://api.telegram.org/bot{telegram}/getMe "
                               f"{telegram} {discord} custom-secret-value", secrets=("custom-secret-value",))
        for secret in (slack, telegram, discord, "abcdefgh12345678", "custom-secret-value"):
            self.assertNotIn(secret, text)
        self.assertIn("[redacted]", text)

    def test_a_token_is_not_sent_over_plain_http_to_a_remote_host(self):
        with self.assertRaises(transport.ChannelError) as caught:
            transport.call("POST", "http://chat.example.test/api/chat.postMessage", body={})
        self.assertIn("plain http", str(caught.exception))
        with self.assertRaises(transport.ChannelError):
            transport.call("GET", "file:///etc/hostname")


if __name__ == "__main__":
    unittest.main()
