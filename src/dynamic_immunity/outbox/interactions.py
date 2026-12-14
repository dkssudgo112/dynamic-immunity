"""Opt-in Slack / Discord interactions. A loopback relay only accepts provider-signed button events."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .review import destination
from .text import ID_PATTERN

LABELS = {
    "approve": "Approve",
    "deny": "Deny",
    "info": "상세 정보",
    "analyze": "추가 분석",
    "research": "추가 연구",
}
COMMAND = re.compile(r"di:(approve|deny|info|analyze|research):(" + ID_PATTERN + r")")
LIMIT = 128 * 1024


def settings(channel):
    cfg = channel.settings.get("buttons")
    if not isinstance(cfg, dict):
        return None
    if channel.kind == "slack":
        if (
            re.fullmatch(r"A[A-Z0-9]+", str(cfg.get("app_id", "")))
            and re.fullmatch(r"T[A-Z0-9]+", str(cfg.get("team_id", "")))
            and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", str(cfg.get("signing_secret_env", "")))
        ):
            return cfg
    if channel.kind == "discord":
        if all(re.fullmatch(r"[0-9]{1,22}", str(cfg.get(k, ""))) for k in ("app_id", "guild_id")) and re.fullmatch(
            r"[0-9a-fA-F]{64}", str(cfg.get("public_key", ""))
        ):
            return cfg
    return None


def slack_blocks(text, ticket):
    actions = []
    for action, label in LABELS.items():
        button = {
            "type": "button",
            "action_id": "di_" + action,
            "text": {"type": "plain_text", "text": label},
            "value": f"di:{action}:{ticket}",
        }
        if action in ("approve", "deny"):
            button["style"] = "primary" if action == "approve" else "danger"
        actions.append(button)
    # Avoid interpreting message-derived Slack markup as links or commands in the visible blocks.
    return [
        {"type": "section", "text": {"type": "plain_text", "text": text[i : i + 2400]}}
        for i in range(0, len(text), 2400)
    ] + [{"type": "actions", "elements": actions}]


def discord_buttons(ticket):
    return [
        {
            "type": 1,
            "components": [
                {
                    "type": 2,
                    "label": label,
                    "style": {"approve": 3, "deny": 4}.get(action, 2),
                    "custom_id": f"di:{action}:{ticket}",
                }
                for action, label in LABELS.items()
            ],
        }
    ]


def _require(value):
    if not value:
        raise ValueError("invalid interaction")


def _fresh(stamp, now):
    _require(isinstance(stamp, str) and re.fullmatch(r"[0-9]{1,12}", stamp) and abs(now - int(stamp)) <= 300)


def _slack(cfg, headers, body, now):
    stamp = headers.get("x-slack-request-timestamp")
    _fresh(stamp, now)
    secret = os.environ.get(cfg["signing_secret_env"], "")
    _require(len(secret) >= 16)
    actual = "v0=" + hmac.new(secret.encode(), b"v0:" + stamp.encode() + b":" + body, hashlib.sha256).hexdigest()
    _require(hmac.compare_digest(actual, headers.get("x-slack-signature", "")))
    payload = parse_qs(body.decode(), strict_parsing=True, max_num_fields=4)["payload"]
    _require(len(payload) == 1)
    event = json.loads(payload[0])
    _require(
        event["type"] == "block_actions"
        and event["api_app_id"] == cfg["app_id"]
        and event["team"]["id"] == cfg["team_id"]
    )
    target = event["container"]
    _require(target["type"] == "message" and target["channel_id"] == event["channel"]["id"])
    user = event["user"]
    _require(not user.get("is_bot") and re.fullmatch(r"[UW][A-Z0-9]+", user["id"]))
    (button,) = event["actions"]
    _require(button["type"] == "button")
    value = button["value"]
    match = COMMAND.fullmatch(value)
    _require(match and button["action_id"] == "di_" + match[1])
    return value, user["id"], target["channel_id"], target["message_ts"], hashlib.sha256(body).hexdigest()


def _discord(cfg, headers, body, now):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    stamp = headers.get("x-signature-timestamp")
    _fresh(stamp, now)
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public_key"]))
    try:
        key.verify(bytes.fromhex(headers["x-signature-ed25519"]), stamp.encode() + body)
    except InvalidSignature as exc:
        raise ValueError("invalid signature") from exc
    event = json.loads(body)
    if event.get("type") == 1:
        return None
    _require(
        event["type"] == 3
        and event["data"]["component_type"] == 2
        and event["application_id"] == str(cfg["app_id"])
        and event["guild_id"] == str(cfg["guild_id"])
    )
    user = event["member"]["user"]
    _require(
        not user.get("bot") and re.fullmatch("[0-9]{1,22}", user["id"]) and re.fullmatch("[0-9]{1,22}", event["id"])
    )
    return event["data"]["custom_id"], user["id"], event["channel_id"], event["message"]["id"], event["id"]


def receive(box, name, headers, body):
    """Validate an immutable inbound envelope. Approval decisions stay in the normal polling loop."""
    try:
        channel = box._channels[name]
        cfg = settings(channel)
        _require(cfg and channel.configured and type(body) is bytes and 0 < len(body) <= LIMIT)
        headers = {k.lower(): v for k, v in headers.items()}
        discord = channel.kind == "discord"
        event = (_discord if discord else _slack)(cfg, headers, body, box.clock())
        if discord and event is None:
            return 200, {"type": 1}
        value, actor, target, message, key = event
        command = COMMAND.fullmatch(value)
        _require(command and target == channel.target and actor not in channel.self_ids())
        intent, ticket = command.groups()
        intent = {"approve": "approved", "deny": "denied"}.get(intent, intent)
        with box.store.atomic():
            ref = box._request_ref(ticket, name)
            approval = box.get(ticket)
            _require(
                approval
                and approval["status"] == "pending"
                and box.verify(approval)
                and actor in approval["approvers"].get(name, ())
                and ref
                and ref.get("destination") == destination(channel)
                and ref.get("buttons") == binding(channel)
                and ref.get("message_id" if discord else "ts") == message
                and ref.get("channel_id" if discord else "channel") == target
            )
            box.store._run(
                "INSERT OR IGNORE INTO review_buttons(channel,event,ticket,actor,intent,received) "
                "VALUES(?,?,?,?,?,?)",
                (name, "button:" + key, ticket, actor, intent, box.clock()),
            )
        return (
            (
                200,
                {
                    "type": 4,
                    "data": {
                        "content": "검토 요청을 접수했습니다. 확정 결과는 원래 메시지에서 확인하세요.",
                        "flags": 64,
                        "allowed_mentions": {"parse": []},
                    },
                },
            )
            if discord
            else (200, None)
        )
    except (
        AttributeError,
        KeyError,
        IndexError,
        ValueError,
        TypeError,
        ImportError,
        OverflowError,
        RecursionError,
    ):
        return 401, None


def binding(channel):
    cfg = settings(channel)
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest() if cfg else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.connection.settimeout(3)
        try:
            match = re.fullmatch(r"/interactions/([A-Za-z0-9_.-]{1,40})", self.path)
            _require(match and "Transfer-Encoding" not in self.headers)
            (length,) = self.headers.get_all("Content-Length", [])
            _require(0 < int(length) <= LIMIT)
            raw = self.rfile.read(int(length))
            _require(len(raw) == int(length))
            status, data = receive(self.server.box, match[1], self.headers, raw)
        except (OSError, ValueError, TypeError):
            status, data = 400, None
        body = json.dumps(data).encode() if data else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(box, port):
    if not 1 <= port <= 65535 or not any(settings(c) for c in box._channels.values()):
        raise ValueError("configure Slack or Discord buttons first")
    for channel in box._channels.values():
        cfg = settings(channel)
        if not cfg:
            continue
        if channel.kind == "slack":
            _require(len(os.environ.get(cfg["signing_secret_env"], "")) >= 16)
        if channel.kind == "discord":
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                    Ed25519PublicKey,
                )

                Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public_key"]))
            except ImportError as exc:
                raise ValueError("Discord buttons require the buttons extra") from exc
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        server.box = box
        server.serve_forever()
