"""The outbox: queued notifications and human approvals over chat.

``notify`` and ``request_approval`` only write rows. All network I/O happens
in ``pump``, which the defender's worker calls every few seconds. State lives
in the store, so a process that only queues (an agent hook, the CLI) and the
process that pumps can be different ones.

Approval rules, all enforced here and not in the channels:

- ids are opaque and random;
- the approver list of every channel is copied into the request when it is
  created, and only those user ids can resolve it;
- a vote from the bot account itself never counts;
- the payload is pinned by a SHA-256 of its canonical JSON;
- no decision before the deadline resolves the request as ``expired``, which
  callers must treat as denied;
- one decision resolves one id, the first valid decision wins, and an approve
  and a deny seen in the same poll resolve as denied.
"""

from __future__ import annotations

import hmac
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from . import interactions, review
from .base import Channel, ChannelState, Message, Vote
from .discord import DiscordChannel
from .slack import SlackChannel
from .telegram import TelegramChannel
from .text import (canonical_json, clean_fields, clean_trusted, neutralize, new_approval_id, normalize_severity,
                   payload_sha256, severity_rank)
from .transport import ChannelError, scrub
from .webhook import WebhookChannel

CHANNEL_TYPES: dict[str, type[Channel]] = {
    "slack": SlackChannel,
    "discord": DiscordChannel,
    "telegram": TelegramChannel,
    "webhook": WebhookChannel,
}

SCHEMA = (
    *review.SCHEMA,
    """CREATE TABLE IF NOT EXISTS outbox_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'info',
        incident TEXT NOT NULL DEFAULT '',
        fields TEXT NOT NULL DEFAULT '{}',
        untrusted TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT 'notice',
        approval_id TEXT NOT NULL DEFAULT '',
        dedupe TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS outbox_messages_dedupe ON outbox_messages (dedupe, ts)",
    """CREATE TABLE IF NOT EXISTS outbox_deliveries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id INTEGER NOT NULL,
        channel TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'notice',
        approval_id TEXT NOT NULL DEFAULT '',
        can_approve INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'queued',
        attempts INTEGER NOT NULL DEFAULT 0,
        next_try REAL NOT NULL DEFAULT 0,
        claimed REAL NOT NULL DEFAULT 0,
        ref TEXT NOT NULL DEFAULT '{}',
        error TEXT NOT NULL DEFAULT '',
        sent_at REAL NOT NULL DEFAULT 0,
        polled_at REAL NOT NULL DEFAULT 0,
        UNIQUE (message_id, channel)
    )""",
    "CREATE INDEX IF NOT EXISTS outbox_deliveries_status ON outbox_deliveries (status, next_try)",
    "CREATE INDEX IF NOT EXISTS outbox_deliveries_approval ON outbox_deliveries (approval_id, role)",
    """CREATE TABLE IF NOT EXISTS outbox_approvals (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        payload TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created REAL NOT NULL,
        expires REAL NOT NULL,
        approvers TEXT NOT NULL DEFAULT '{}',
        route TEXT NOT NULL DEFAULT 'local',
        decided_by TEXT NOT NULL DEFAULT '',
        decided_via TEXT NOT NULL DEFAULT '',
        resolved_at REAL NOT NULL DEFAULT 0,
        reported INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS outbox_approvals_status ON outbox_approvals (status, expires)",
    """CREATE TABLE IF NOT EXISTS outbox_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        approval_id TEXT NOT NULL,
        ts REAL NOT NULL,
        channel TEXT NOT NULL,
        actor TEXT NOT NULL,
        decision TEXT NOT NULL,
        via TEXT NOT NULL,
        reason TEXT NOT NULL,
        event TEXT NOT NULL DEFAULT '',
        UNIQUE (approval_id, channel, actor, decision, via, event)
    )""",
    """CREATE TABLE IF NOT EXISTS outbox_channel_state (
        channel TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (channel, key)
    )""",
)

_NAME = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_DECISIONS = {"approve": "approved", "approved": "approved", "deny": "denied", "denied": "denied"}
_MAX_SENDS_PER_PUMP = 10    # per channel
_STALE_CLAIM_SECONDS = 120
_MAX_BACKOFF_SECONDS = 300
_PRUNE_EVERY_SECONDS = 3600


def _number(value: Any, default: float, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return min(max(number, low), high)


class Outbox:
    def __init__(self, home: Path | str, config: dict[str, Any], store: Any,
                 clock: Callable[[], float] = time.time) -> None:
        self.home = Path(home)
        self.config = config if isinstance(config, dict) else {}
        self.store = store
        self.clock = clock
        settings = self.config.get("outbox")
        settings = settings if isinstance(settings, dict) else {}
        self._approval_timeout = _number(settings.get("approval_timeout_seconds"), 1800.0, 1.0, 7 * 86400.0)
        self._dedupe_seconds = _number(settings.get("dedupe_seconds"), 600.0, 0.0, 86400.0)
        self._http_timeout = _number(settings.get("http_timeout_seconds"), 8.0, 0.5, 60.0)
        self._max_attempts = int(_number(settings.get("max_attempts"), 6, 1, 50))
        self._retry_seconds = _number(settings.get("retry_seconds"), 15.0, 0.0, 3600.0)
        self._retention = _number(settings.get("retention_seconds"), 14 * 86400.0, 3600.0, 365 * 86400.0)
        self._announce = bool(settings.get("announce_results", True))
        self._pump_lock = threading.Lock()
        self._failures: dict[tuple[str, str], int] = {}
        self._next_poll: dict[str, float] = {}
        self._next_prune = 0.0
        for statement in SCHEMA:
            self.store._run(statement)
        self._channels: dict[str, Channel] = {}
        self._invalid: dict[str, str] = {}
        self._build_channels(settings)

    # ── setup ─────────────────────────────────────────────
    def _build_channels(self, settings: dict[str, Any]) -> None:
        configured = settings.get("channels")
        configured = dict(configured) if isinstance(configured, dict) else {}
        legacy = self.config.get("notify")
        legacy_url = legacy.get("webhook") if isinstance(legacy, dict) else ""
        if legacy_url and not any(isinstance(item, dict) and str(item.get("type") or name).lower() == "webhook"
                                  for name, item in configured.items()):
            configured["webhook"] = {"type": "webhook", "url": legacy_url}
        project_url = str(settings.get("project_url") or "")
        for name, item in configured.items():
            name = str(name)
            if not _NAME.fullmatch(name):
                self._invalid[name[:40]] = "channel names may only use letters, digits, '_', '.' and '-'"
                continue
            if not isinstance(item, dict):
                self._invalid[name] = "channel settings must be an object"
                continue
            kind = str(item.get("type") or name).lower()
            factory = CHANNEL_TYPES.get(kind)
            if factory is None:
                self._invalid[name] = f"unknown channel type {kind[:20]!r}"
                continue
            self._channels[name] = factory(name, item, ChannelState(self.store, name), timeout=self._http_timeout,
                                           clock=self.clock, project_url=project_url, version=__version__)

    def _state(self, name: str) -> ChannelState:
        channel = self._channels.get(name)
        return channel.state if channel is not None else ChannelState(self.store, name)

    def _secrets(self) -> list[str]:
        found: list[str] = []
        for channel in self._channels.values():
            try:
                found.extend(channel.secrets())
            except Exception:  # a broken setting must not stop scrubbing
                continue
        return found

    # ── queueing: no network I/O below this line until pump() ──
    def notify(self, kind: str, title: str, body: str = "", *, severity: str = "info", incident: str = "",
               fields: dict[str, Any] | None = None, untrusted: str = "", dedupe: str = "") -> None:
        """Queue a notification for every configured channel whose ``min_severity`` allows it."""
        now = self.clock()
        severity = normalize_severity(severity)
        dedupe = str(dedupe or "")[:200]
        if dedupe and self._dedupe_seconds > 0:
            if self.store._all("SELECT 1 FROM outbox_messages WHERE dedupe = ? AND ts > ? LIMIT 1",
                               (dedupe, now - self._dedupe_seconds)):
                return
        targets = [channel.name for channel in self._channels.values()
                   if channel.configured and severity_rank(severity) >= severity_rank(channel.min_severity)]
        if not targets:
            return
        message_id = self._insert_message(now, kind, title, body, severity=severity, incident=incident,
                                          fields=fields, untrusted=untrusted, dedupe=dedupe)
        for name in targets:
            self._insert_delivery(message_id, name)

    def request_approval(self, kind: str, title: str, body: str, payload: dict[str, Any], *,
                         untrusted: str = "", timeout_seconds: int | None = None) -> str:
        """Create an approval request and queue it. Returns its id.

        The request goes to every configured channel that takes approvals,
        whatever its ``min_severity``. The approver lists are copied now; later
        changes to the config do not affect this request.
        """
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dict")
        now = self.clock()
        canonical = canonical_json(payload)
        digest = payload_sha256(payload)
        timeout = self._approval_timeout if timeout_seconds is None else \
            _number(timeout_seconds, self._approval_timeout, 1.0, 7 * 86400.0)
        channels = [channel for channel in self._channels.values() if channel.takes_approvals]
        approvers = {channel.name: list(channel.approvers) for channel in channels if channel.approval_capable}
        route = "chat" if any(approvers.values()) else "local"
        kind, title = clean_trusted(kind, 60, single_line=True), clean_trusted(title, 200, single_line=True)
        body = clean_trusted(body, 1500)
        for _ in range(8):
            approval_id = new_approval_id()
            try:
                self.store._run(
                    "INSERT INTO outbox_approvals (id, kind, title, body, payload, payload_sha256, created, expires, "
                    "approvers, route) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (approval_id, kind, title, body, canonical, digest, now, now + timeout,
                     json.dumps(approvers, sort_keys=True), route))
                break
            except sqlite3.IntegrityError:
                continue
        else:
            raise RuntimeError("could not allocate an approval id")
        if channels:
            message_id = self._insert_message(now, kind, title, body, severity="warning", untrusted=untrusted,
                                              role="request", approval_id=approval_id)
            for channel in channels:
                self._insert_delivery(message_id, channel.name, role="request", approval_id=approval_id,
                                      can_approve=bool(approvers.get(channel.name)))
        return approval_id

    def decide(self, approval_id: str, decision: str, by: str, via: str = "cli") -> bool:
        """Resolve one pending approval locally (CLI or dashboard). True if this call resolved it."""
        word = _DECISIONS.get(str(decision).strip().lower())
        actor = clean_trusted(by, 80, single_line=True)
        route = re.sub(r"[^A-Za-z0-9_.:-]", "", str(via))[:40] or "local"
        if word is None or not actor:
            return False
        now = self.clock()
        self._expire(now)
        if route == "dashboard":
            record = self.get(str(approval_id))
            if not record or record["route"] != "local" or any(record["approvers"].values()):
                return False
        return self._resolve(str(approval_id), word, actor, route, now)

    def withdraw(self, approval_id: str) -> bool:
        """End a pending request when its issuing worker can no longer honor it. Preserve prior decisions."""
        now = self.clock()
        self._expire(now)
        return self._resolve(approval_id, "withdrawn", "", "worker", now)

    @staticmethod
    def verify(approval: dict[str, Any]) -> bool:
        """Recompute the payload hash. False means the row changed after the request was made: do not execute it."""
        try:
            expected = str(approval["payload_sha256"])
            actual = payload_sha256(approval["payload"])
        except (KeyError, TypeError, ValueError):
            return False
        return len(expected) == 64 and hmac.compare_digest(expected, actual)

    # ── reading ───────────────────────────────────────────
    def pending(self) -> list[dict[str, Any]]:
        self._expire(self.clock())
        rows = self.store._all("SELECT * FROM outbox_approvals WHERE status = 'pending' ORDER BY created, id")
        return [self._public(row) for row in rows]

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        self._expire(self.clock())
        rows = self.store._all("SELECT * FROM outbox_approvals WHERE status != 'pending' "
                               "ORDER BY resolved_at DESC, id LIMIT ?", (max(0, int(limit)),))
        return [self._public(row) for row in rows]

    def get(self, approval_id: str) -> dict[str, Any] | None:
        self._expire(self.clock())
        rows = self.store._all("SELECT * FROM outbox_approvals WHERE id = ?", (str(approval_id),))
        if not rows:
            return None
        approval = self._public(rows[0])
        approval["ignored"] = self.attempts(approval["id"])
        approval["deliveries"] = [
            {"channel": row["channel"], "status": row["status"], "can_approve": bool(row["can_approve"]),
             "error": row["error"]}
            for row in self.store._all("SELECT channel, status, can_approve, error FROM outbox_deliveries "
                                       "WHERE approval_id = ? AND role = 'request' ORDER BY id", (approval["id"],))]
        return approval

    def attempts(self, approval_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Decisions that were seen for this approval but did not count, oldest first."""
        rows = self.store._all("SELECT ts, channel, actor, decision, via, reason FROM outbox_attempts "
                               "WHERE approval_id = ? ORDER BY id LIMIT ?", (str(approval_id), max(0, int(limit))))
        return [{"ts": row["ts"], "channel": row["channel"], "by": row["actor"], "decision": row["decision"],
                 "via": row["via"], "reason": row["reason"]} for row in rows]

    def channels(self) -> list[dict[str, Any]]:
        listing = []
        for name, channel in self._channels.items():
            issue = channel.config_problem()
            listing.append({"name": name, "type": channel.kind, "enabled": channel.configured,
                            "can_approve": channel.can_approve, "last_error": issue or self._last_error(name)})
        for name, issue in self._invalid.items():
            listing.append({"name": name, "type": "", "enabled": False, "can_approve": False, "last_error": issue})
        return listing

    # ── the pump ──────────────────────────────────────────
    def pump(self, *, inbox: Any = None, deliver_only: bool = False) -> list[dict[str, Any]]:
        """Deliver queued messages, poll channels for decisions, expire old requests.

        Returns the approvals resolved since the last call, each exactly once,
        including those resolved through ``decide``. A channel that is down
        never makes this raise: its error is kept as ``last_error`` and the
        other channels carry on. A worker using deliver_only leaves all decision receipts for the inbox owner.
        """
        if not self._pump_lock.acquire(blocking=False):
            return []
        try:
            now = self.clock()
            self._expire(now)
            self._deliver(now)
            resolved=self._poll(now)
            if review.dispatch(self,inbox) or resolved:
                self._deliver(now)  # post the results right away
            self._prune(now)
            if deliver_only:
                return []
            if inbox is None:
                return self._collect()
            with self.store.atomic():
                for resolved in self._collect():
                    inbox.put("approval", resolved, source=f"approval:{resolved['id']}")
            return []
        finally:
            self._pump_lock.release()

    def _expire(self, now: float) -> None:
        for row in self.store._all("SELECT id FROM outbox_approvals WHERE status = 'pending' AND expires <= ?", (now,)):
            self._resolve(row["id"], "expired", "", "timeout", now)

    def _resolve(self, approval_id: str, decision: str, by: str, via: str, now: float) -> bool:
        """Move one pending approval to its final state. The WHERE clause makes the first caller win."""
        if decision == "expired":
            condition = "expires <= ?"
        else:
            condition = "expires > ?"
        cursor = self.store._run(
            "UPDATE outbox_approvals SET status = ?, decided_by = ?, decided_via = ?, resolved_at = ? "
            f"WHERE id = ? AND status = 'pending' AND {condition}", (decision, by, via, now, approval_id, now))
        if cursor.rowcount != 1:
            return False
        review.cancel(self,approval_id)
        if self._announce:
            self._queue_result(approval_id, decision, by, via, now)
        return True

    def _queue_result(self, approval_id: str, decision: str, by: str, via: str, now: float) -> None:
        rows = self.store._all("SELECT channel FROM outbox_deliveries WHERE approval_id = ? AND role = 'request' "
                               "AND status = 'sent' ORDER BY id", (approval_id,))
        targets = [row["channel"] for row in rows if row["channel"] in self._channels]
        if not targets:
            return
        if decision in ("expired", "withdrawn"):
            body = ("No decision before the deadline. Treated as denied." if decision == "expired"
                    else "The worker withdrew this request. It can no longer be approved.")
            fields = {"decision": decision}
        else:
            body = f"{decision.capitalize()} by {neutralize(by, 80)} ({via})."
            fields = {"decision": decision, "by": by, "via": via}
        message_id = self._insert_message(now, f"approval.{decision}", f"Approval {approval_id} {decision}", body,
                                          severity="info", fields=fields, role="result", approval_id=approval_id)
        for name in targets:
            self._insert_delivery(message_id, name, role="result", approval_id=approval_id)

    def _collect(self) -> list[dict[str, Any]]:
        resolved = []
        rows = self.store._all("SELECT * FROM outbox_approvals WHERE status != 'pending' AND reported = 0 "
                               "ORDER BY resolved_at, id")
        for row in rows:
            claimed = self.store._run("UPDATE outbox_approvals SET reported = 1 WHERE id = ? AND reported = 0",
                                      (row["id"],))
            if claimed.rowcount == 1:
                approval = self._public(row)
                resolved.append({key: approval[key] for key in
                                 ("id", "kind", "title", "payload", "payload_sha256", "decision", "by", "via",
                                  "resolved_at")})
        return resolved

    # ── delivery ──────────────────────────────────────────
    def _deliver(self, now: float) -> None:
        self.store._run("UPDATE outbox_deliveries SET status = 'queued' WHERE status = 'sending' AND claimed < ?",
                        (now - _STALE_CLAIM_SECONDS,))
        rows = self.store._all(
            "SELECT d.id AS delivery_id, d.channel, d.attempts, d.can_approve, m.id AS message_id, m.ts, m.kind, "
            "m.title, m.body, m.severity, m.incident, m.fields, m.untrusted, m.role, m.approval_id "
            "FROM outbox_deliveries d JOIN outbox_messages m ON m.id = d.message_id "
            "WHERE d.status = 'queued' AND d.next_try <= ? ORDER BY d.id LIMIT 500", (now,))
        stopped: set[str] = set()
        sent: dict[str, int] = {}
        approvals: dict[str, Any] = {}
        for row in rows:
            name, delivery_id = row["channel"], row["delivery_id"]
            if name in stopped:
                continue
            channel = self._channels.get(name)
            if channel is None or not channel.configured:
                self._close_delivery(delivery_id, "failed", "the channel is not configured")
                continue
            if sent.get(name, 0) >= _MAX_SENDS_PER_PUMP or self._state(name).get("send_retry_at", 0) > now:
                stopped.add(name)
                continue
            approval = None
            if row["approval_id"]:
                if row["approval_id"] not in approvals:
                    found = self.store._all("SELECT * FROM outbox_approvals WHERE id = ?", (row["approval_id"],))
                    approvals[row["approval_id"]] = found[0] if found else None
                approval = approvals[row["approval_id"]]
            if row["role"] in ("request","answer") and (approval is None or approval["status"] != "pending"):
                self._close_delivery(delivery_id, "failed", "the approval was resolved before this message was sent")
                continue
            claim = self.store._run("UPDATE outbox_deliveries SET status = 'sending', claimed = ? "
                                    "WHERE id = ? AND status = 'queued'", (now, delivery_id))
            if claim.rowcount != 1:
                continue  # another pump took it
            reply_to = self._request_ref(row["approval_id"], name) if row["role"] in ("result","answer") else None
            if row["role"]=="answer" and (not reply_to or reply_to.get("destination")!=review.destination(channel)
                    or approval["expires"]<=self.clock() or not self.verify(self._public(approval))):
                self._close_delivery(delivery_id,"failed","original review is no longer available")
                continue
            error = None
            ref: Any = None
            try:
                issue = channel.problem()
                if issue:
                    raise ChannelError(issue)
                ref = channel.send(self._message(row, approval, reply_to))
                if row["role"]=="request" and isinstance(ref,dict):
                    ref["destination"]=review.destination(channel)
                    if row["can_approve"] and interactions.binding(channel):
                        ref["buttons"]=interactions.binding(channel)
            except ChannelError as exc:
                error = exc
            except Exception as exc:  # a channel bug or a malformed reply must not stop the pump
                error = ChannelError(f"{channel.kind}: unexpected {type(exc).__name__} while sending")
            if error is None:
                self.store._run("UPDATE outbox_deliveries SET status = 'sent', ref = ?, sent_at = ?, error = '' "
                                "WHERE id = ?", (json.dumps(ref if isinstance(ref, dict) else {}), now, delivery_id))
                self._channel_ok(channel, "send")
                sent[name] = sent.get(name, 0) + 1
                continue
            text = self._channel_failed(channel, error, now, "send", backoff=not error.permanent)
            if error.permanent:
                self._close_delivery(delivery_id, "failed", text)
                continue
            stopped.add(name)  # keep order and do not hammer a channel that is down
            if error.retry_after:
                self.store._run("UPDATE outbox_deliveries SET status = 'queued', next_try = ?, error = ? WHERE id = ?",
                                (now + error.retry_after, text, delivery_id))
                continue
            attempts = int(row["attempts"]) + 1
            if attempts >= self._max_attempts:
                self.store._run("UPDATE outbox_deliveries SET status = 'failed', attempts = ?, error = ? WHERE id = ?",
                                (attempts, text, delivery_id))
            else:
                wait = min(_MAX_BACKOFF_SECONDS, self._retry_seconds * 2 ** (attempts - 1))
                self.store._run("UPDATE outbox_deliveries SET status = 'queued', attempts = ?, next_try = ?, error = ? "
                                "WHERE id = ?", (attempts, now + wait, text, delivery_id))

    def _close_delivery(self, delivery_id: int, status: str, error: str) -> None:
        self.store._run("UPDATE outbox_deliveries SET status = ?, error = ? WHERE id = ?", (status, error, delivery_id))

    def _request_ref(self, approval_id: str, channel: str) -> dict[str, Any] | None:
        rows = self.store._all("SELECT ref FROM outbox_deliveries WHERE approval_id = ? AND channel = ? "
                               "AND role = 'request' AND status = 'sent' LIMIT 1", (approval_id, channel))
        return _load(rows[0]["ref"], {}) or None if rows else None

    def _message(self, row: Any, approval: Any, reply_to: dict[str, Any] | None) -> Message:
        request = row["role"] == "request"
        body=row["body"]
        if request and approval is not None and row["can_approve"]:
            body=review.card(self,self._public(approval),body)
        return Message(
            ts=row["ts"], kind=row["kind"], title=row["title"], body=body, severity=row["severity"],
            incident=row["incident"], fields=_load(row["fields"], {}), untrusted=row["untrusted"], role=row["role"],
            approval_id=row["approval_id"],
            payload_sha256=approval["payload_sha256"] if request and approval is not None else "",
            expires=approval["expires"] if request and approval is not None else 0.0,
            can_approve=bool(row["can_approve"]) and request,
            route=approval["route"] if request and approval is not None else "",
            reply_to=reply_to)

    # ── polling for decisions ─────────────────────────────
    def _poll(self, now: float) -> bool:
        pending = self.store._all("SELECT * FROM outbox_approvals WHERE status = 'pending' ORDER BY created, id")
        if not pending:
            return False
        approvals = {row["id"]: self._public(row) for row in pending}
        deliveries = self.store._all(
            "SELECT id, channel, approval_id, ref FROM outbox_deliveries WHERE role = 'request' AND status = 'sent' "
            "AND approval_id IN (SELECT id FROM outbox_approvals WHERE status = 'pending') ORDER BY polled_at, id")
        waiting: dict[str, list[tuple[dict[str, Any], int, dict[str, Any]]]] = {}
        for row in deliveries:
            approval = approvals.get(row["approval_id"])
            if approval is None or not approval["approvers"].get(row["channel"]):
                continue  # resolved, or this channel is notify-only for this request
            ref=_load(row["ref"],{})
            current=self._channels.get(row["channel"])
            if current and ref.get("destination") and ref["destination"]!=review.destination(current):
                continue
            ref["answers"]=review.answer_refs(self,approval["id"],row["channel"])
            waiting.setdefault(row["channel"], []).append((approval, row["id"],ref))

        valid: dict[str, list[tuple[Vote, str]]] = {}
        for name, items in waiting.items():
            channel = self._channels.get(name)
            if channel is None or not channel.approval_capable or not channel.ready:
                continue
            if self._state(name).get("poll_retry_at", 0) > now or self._next_poll.get(name, 0.0) > now:
                continue
            self._next_poll[name] = now + channel.poll_interval(len(items))
            failed = noted = False
            _, error = self._attempt(channel, "polling", channel.begin_poll, [ref for _, _, ref in items])
            if error is not None:
                self._channel_failed(channel, error, now, "poll")
                continue
            for approval, delivery_id, ref in items:
                votes, error = self._attempt(channel, "polling", channel.poll, approval, ref)
                if error is not None and error.permanent:
                    # The request message itself is gone (deleted, for example). Stop asking about it, so
                    # that it cannot hold up the other requests. The approval stays pending: it can still
                    # be decided locally or through another channel, and it still expires.
                    votes = error.votes
                    text = self._channel_failed(channel, error, now, "poll", backoff=False)
                    self._close_delivery(delivery_id, "lost", text)
                    noted = True
                elif error is not None:
                    votes = error.votes
                    channel.halt()  # later calls in this pump only hand out what was already read
                    if not failed:
                        self._channel_failed(channel, error, now, "poll")
                        failed = True
                elif not failed:
                    self.store._run("UPDATE outbox_deliveries SET polled_at = ? WHERE id = ?", (now, delivery_id))
                for vote in votes or []:
                    if not isinstance(vote, Vote):
                        continue
                    self._receive(vote,approval,channel,valid,now)
            _, error = self._attempt(channel, "polling", channel.end_poll)
            if error is not None and not failed:
                self._channel_failed(channel, error, now, "poll")
                failed = True
            if not failed and not noted:
                self._channel_ok(channel, "poll")

        # Never split two opposing signed clicks on one approval across polling batches.
        for click in self.store._all("SELECT * FROM review_buttons WHERE handled=0 AND ticket IN "
                                     "(SELECT ticket FROM review_buttons WHERE handled=0 GROUP BY ticket "
                                     "ORDER BY min(received) LIMIT 100) ORDER BY received"):
            channel = self._channels.get(click["channel"])
            approval = approvals.get(click["ticket"])
            if channel and approval and channel.configured:
                ref=self._request_ref(approval["id"],channel.name)
                if (not ref or ref.get("destination")!=review.destination(channel)
                        or not ref.get("buttons") or ref["buttons"]!=interactions.binding(channel)):
                    self.store._run("UPDATE review_buttons SET handled=1 WHERE channel=? AND event=?",
                                    (channel.name,click["event"]))
                    continue
                self._receive(
                    Vote(click["intent"], click["actor"], "button", named_id=click["ticket"], event=click["event"]),
                    approval,
                    channel,
                    valid,
                    now,
                )
                if click["intent"] in review.QUESTIONS:
                    self.store._run(
                        "UPDATE review_buttons SET handled=1 WHERE channel=? AND event=?",
                        (channel.name, click["event"]),
                    )
        resolved = False
        for approval_id, votes in valid.items():
            # An approve and a deny in the same poll: nobody can say which came first, so the safe one wins.
            decision = "denied" if any(vote.decision == "denied" for vote, _ in votes) else "approved"
            winner, name = next((vote, name) for vote, name in votes if vote.decision == decision)
            won = self._resolve(approval_id, decision, winner.user, f"{name}:{winner.via}", self.clock())
            resolved = resolved or won
            for vote, source in votes:
                if vote is not winner:
                    self._record_attempt(approval_id, now, source, vote, "superseded" if won else "late")
            if not won:
                self._record_attempt(approval_id, now, name, winner, "late")
        self.store._run(
            "UPDATE review_buttons SET handled=1 WHERE handled=0 AND received<=? AND ticket IN "
            "(SELECT id FROM outbox_approvals WHERE status!='pending')",
            (now,),
        )
        return resolved

    def _receive(self, vote, approval, channel, valid, now):
        reason = self._judge(vote, approval, channel)
        if reason:
            self._record_attempt(approval["id"], now, channel.name, vote, reason)
        elif vote.decision in review.QUESTIONS:
            review.ask(
                self,
                approval["id"],
                vote.decision,
                vote.question,
                channel=channel.name,
                actor=vote.user,
                event=vote.event,
            )
        else:
            valid.setdefault(approval["id"], []).append((vote, channel.name))

    @staticmethod
    def _judge(vote: Vote, approval: dict[str, Any], channel: Channel) -> str:
        """Why a vote does not count, or ``""`` when it does."""
        if vote.decision not in ("approved", "denied", *review.QUESTIONS) or not vote.user:
            return "malformed"
        if vote.bot or vote.user in channel.self_ids():
            return "bot"
        if vote.named_id and vote.named_id != approval["id"]:
            return "id_mismatch"
        if vote.user not in (approval["approvers"].get(channel.name) or []):
            return "not_approver"
        return ""

    def _record_attempt(self, approval_id: str, now: float, channel: str, vote: Vote, reason: str) -> None:
        self.store._run(
            "INSERT OR IGNORE INTO outbox_attempts (approval_id, ts, channel, actor, decision, via, reason, event) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (approval_id, now, channel, str(vote.user)[:80], str(vote.decision)[:20], str(vote.via)[:20], reason,
             str(vote.event)[:80]))

    @staticmethod
    def _attempt(channel: Channel, doing: str, call: Callable[..., Any], *args: Any) -> tuple[Any, ChannelError | None]:
        try:
            return call(*args), None
        except ChannelError as exc:
            return None, exc
        except Exception as exc:  # a channel bug or a malformed reply must not stop the pump
            return None, ChannelError(f"{channel.kind}: unexpected {type(exc).__name__} while {doing}")

    # ── channel health ────────────────────────────────────
    def _channel_failed(self, channel: Channel, error: ChannelError, now: float, phase: str,
                        backoff: bool = True) -> str:
        """Record an error and, unless it only concerns one message, make the channel wait before the next try."""
        text = scrub(str(error), self._secrets())
        state = channel.state
        state.set(f"{phase}_error", {"text": text, "ts": now})
        if error.retry_after:
            # The service told us to wait: that holds for sending and polling alike.
            until = now + error.retry_after
            state.set("send_retry_at", until)
            state.set("poll_retry_at", until)
        elif backoff:
            key = (channel.name, phase)
            self._failures[key] = self._failures.get(key, 0) + 1
            wait = min(_MAX_BACKOFF_SECONDS, self._retry_seconds * 2 ** (self._failures[key] - 1))
            state.set(f"{phase}_retry_at", now + wait)
        return text

    def _channel_ok(self, channel: Channel, phase: str) -> None:
        self._failures.pop((channel.name, phase), None)
        recorded = channel.state.get(f"{phase}_error")
        if isinstance(recorded, dict) and recorded.get("text"):
            channel.state.set(f"{phase}_error", {"text": "", "ts": 0})

    def _last_error(self, name: str) -> str:
        state = self._state(name)
        newest = {"text": "", "ts": -1.0}
        for phase in ("send", "poll"):
            recorded = state.get(f"{phase}_error")
            if isinstance(recorded, dict) and recorded.get("text") and float(recorded.get("ts") or 0) > newest["ts"]:
                newest = {"text": str(recorded["text"]), "ts": float(recorded.get("ts") or 0)}
        return str(newest["text"])

    # ── rows ──────────────────────────────────────────────
    def _insert_message(self, now: float, kind: str, title: str, body: str, *, severity: str = "info",
                        incident: str = "", fields: dict[str, Any] | None = None, untrusted: str = "",
                        role: str = "notice", approval_id: str = "", dedupe: str = "") -> int:
        cursor = self.store._run(
            "INSERT INTO outbox_messages (ts, kind, title, body, severity, incident, fields, untrusted, role, "
            "approval_id, dedupe) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now, clean_trusted(kind, 60, single_line=True), clean_trusted(title, 200, single_line=True),
             clean_trusted(body, 1500), severity, clean_trusted(incident, 80, single_line=True),
             json.dumps(clean_fields(fields)), neutralize(untrusted), role, approval_id, dedupe))
        return int(cursor.lastrowid)

    def _insert_delivery(self, message_id: int, channel: str, *, role: str = "notice", approval_id: str = "",
                         can_approve: bool = False) -> None:
        self.store._run(
            "INSERT OR IGNORE INTO outbox_deliveries (message_id, channel, role, approval_id, can_approve) "
            "VALUES (?, ?, ?, ?, ?)", (message_id, channel, role, approval_id, int(can_approve)))

    @staticmethod
    def _public(row: Any) -> dict[str, Any]:
        status = row["status"]
        approvers = _load(row["approvers"], {})
        return {
            "id": row["id"],
            "kind": row["kind"],
            "title": row["title"],
            "body": row["body"],
            "payload": _load(row["payload"], None),
            "payload_sha256": row["payload_sha256"],
            "status": status,
            "decision": "" if status == "pending" else status,
            "by": row["decided_by"],
            "via": row["decided_via"],
            "created": row["created"],
            "expires": row["expires"],
            "resolved_at": row["resolved_at"],
            "approvers": approvers if isinstance(approvers, dict) else {},
            "route": row["route"],
        }

    def _prune(self, now: float) -> None:
        if now < self._next_prune:
            return
        self._next_prune = now + _PRUNE_EVERY_SECONDS
        cutoff = now - self._retention
        old = ("SELECT id FROM outbox_messages WHERE ts < ? AND (approval_id = '' OR approval_id NOT IN "
               "(SELECT id FROM outbox_approvals WHERE status = 'pending'))")
        self.store._run(f"DELETE FROM outbox_deliveries WHERE message_id IN ({old})", (cutoff,))
        self.store._run("DELETE FROM outbox_messages WHERE ts < ? AND id NOT IN "
                        "(SELECT message_id FROM outbox_deliveries)", (cutoff,))
        self.store._run("DELETE FROM outbox_attempts WHERE ts < ?", (cutoff,))
        self.store._run("DELETE FROM review_turns WHERE created<? AND ticket NOT IN "
                        "(SELECT id FROM outbox_approvals WHERE status='pending')",(cutoff,))
        self.store._run("DELETE FROM review_buttons WHERE received<?",(cutoff,))


def _load(text: Any, default: Any) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default
