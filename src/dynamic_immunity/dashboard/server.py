"""Local dashboard: incidents, clients, antibodies, the AI defender's verdicts and pending approvals.

The loopback operator exchanges a terminal-only code for a short session. A browser
must present both its HttpOnly cookie and a port-specific per-tab token.
"""

from __future__ import annotations

import json
import re
import secrets
import sys
import threading
from http.cookies import CookieError, SimpleCookie
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import __version__, knowledge, knowledge_view, notify
from ..engine import Engine
from ..immune import isi, label_review, lifecycle
from ..onboarding.coverage import public_summary

PAGE = Path(__file__).with_name("index.html")
_WRAPPER = re.compile(r"<<UNTRUSTED [0-9a-f]+>>(.*?)<<END [0-9a-f]+>>", re.S)


def _plain(text: str) -> str:
    return _WRAPPER.sub(lambda m: m.group(1), text)


class Api:
    def __init__(self, engine: Engine, outbox: Any = None) -> None:
        self.engine = engine
        self.outbox = outbox
        self._metrics = {}
        self._refresh_at = 0.0

    def overview(self) -> dict[str, Any]:
        from ..defender.loop import Defender
        from ..immune import observer
        from .. import outcomes
        from ..feeds import exposure
        if time.monotonic() >= self._refresh_at:
            self._metrics = outcomes.report(self.engine)
            self._refresh_at = time.monotonic() + 60
        defender = Defender(self.engine, outbox=None).status()
        connected = [m for m in defender["models"] if m["state"] == "connected"]
        return {"version": __version__, "now": time.time(), "engine": self.engine.status(),
                "defender": {"models": defender["models"], "connected": len(connected),
                             "gateway": defender["gateway"],
                             "runs_today": defender["runs_today"], "inbox": defender["inbox"]},
                "isi": isi.compute(self.engine, models_connected=len(connected)),
                "alerts": notify.recent(self.engine.home, 12)[::-1],
                "evolution": defender["evolution"], "last_update": defender["last_update"],
                "measurements": self._metrics, "exposure": exposure.context(self.engine)[1],
                "coverage": public_summary(self.engine),
                "authorship": defender["authorship"],
                "research":observer.dashboard(self.engine),
                "case_review": label_review.report(self.engine),
                "practice": {k: v for k, v in (defender["practice"] or {}).items() if k != "open_examples"},
                "approvals": len(self.outbox.pending()) if self.outbox is not None else 0}

    def incidents(self) -> list[dict[str, Any]]:
        return self.engine.store.incidents(limit=60)

    def incident(self, incident_id: str) -> dict[str, Any]:
        from ..defender.tools import describe_event
        incident = self.engine.store.incident(incident_id)
        if incident is None:
            return {"error": "not found"}
        rows = self.engine.store.incident_events(incident_id, limit=80)
        base = rows[0]["ts"] if rows else incident["opened"]
        events = []
        for row in rows:
            line = describe_event(row, base)
            line["what"] = _plain(line["what"])
            line.pop("ua", None)
            events.append(line)
        return {**incident, "events_total": incident["events"], "events": events,
                "evidence_id": knowledge.ref(knowledge.LOCAL, "incident", incident_id),
                "case_review": label_review.report(self.engine, incident_id)}

    def clients(self) -> list[dict[str, Any]]:
        now = self.engine.clock()
        rows = []
        for state in self.engine.store.principals(limit=200):
            elapsed = max(0.0, now - state["updated"])
            state["danger"] *= 0.5 ** (elapsed / self.engine.config["stages"]["half_life_seconds"])
            rows.append({"key": state["key"], "stage": self.engine.stage_of(state, now),
                         "danger": round(state["danger"], 1), "requests": state["hits"],
                         "offenses": state["offenses"], "updated": state["updated"],
                         "blocked_until": state["blocked_until"], "incident": state.get("incident", "")})
        order = {"blocked": 0, "quarantine": 1, "watch": 2, "normal": 3}
        rows.sort(key=lambda r: (order[r["stage"]], -r["updated"]))
        return rows[:80]

    def antibodies(self) -> list[dict[str, Any]]:
        return lifecycle.summary(self.engine)

    def metrics(self) -> str:
        """The engine's counters in the text format Prometheus reads.

        The counters are those of the process that serves this page, since it started. Start the
        dashboard with ``--dashboard`` on the proxy or the authz endpoint to see theirs.
        """
        engine = self.engine
        status = engine.status()
        lines = ["# HELP immunity_decisions_total Requests and tool calls by what the engine did with them.",
                 "# TYPE immunity_decisions_total counter"]
        counters = engine.counters
        for outcome, value in (("allowed", counters["judged"] - counters["refused"]), ("refused", counters["refused"]),
                               ("refused_from_memory", counters["refused_from_memory"]),
                               ("not_judged", counters["not_judged"]),
                               # only an edge that judges has these: judged, with no time to record it
                               ("not_recorded", counters.get("not_recorded"))):
            if value is not None:
                lines.append(f'immunity_decisions_total{{outcome="{outcome}"}} {int(value)}')
        lines += ["# HELP immunity_rules Rules in force, learned ones included.", "# TYPE immunity_rules gauge",
                  f"immunity_rules {status['rules']}",
                  "# HELP immunity_antibodies Learned rules by state.", "# TYPE immunity_antibodies gauge"]
        lines += [f'immunity_antibodies{{state="{state}"}} {count}' for state, count in sorted(status["antibodies"].items())]
        lines += ["# HELP immunity_clients The 500 most recently seen clients and sessions by stage.",
                  "# TYPE immunity_clients gauge"]
        lines += [f'immunity_clients{{stage="{stage}"}} {count}' for stage, count in status["principals"].items()]
        lines += ["# HELP immunity_fever 1 while the engine-wide sensitivity is raised.", "# TYPE immunity_fever gauge",
                  f"immunity_fever {int(status['fever'])}",
                  "# HELP immunity_flagged_events Flagged events in the audit trail.", "# TYPE immunity_flagged_events gauge",
                  f"immunity_flagged_events {status['flagged_events']}"]
        if report := public_summary(self.engine):
            lines += ["# HELP immunity_coverage_assets Reference assets by evidence level.",
                      "# TYPE immunity_coverage_assets gauge"]
            for field in ("expected", "checked", "observe_only", "needs_review"):
                lines.append(f'immunity_coverage_assets{{state="{field}"}} {report[field]}')
            lines += ["# HELP immunity_coverage_operations Required and recently verified operations.",
                      "# TYPE immunity_coverage_operations gauge"]
            for field in ("required_operations", "confirmed_operations"):
                lines.append(f'immunity_coverage_operations{{state="{field}"}} {report[field]}')
            lines += ["# HELP immunity_coverage_verified All declared requirements have fresh evidence.",
                      "# TYPE immunity_coverage_verified gauge", f'immunity_coverage_verified {int(report["stage"] == "met")}']
        from ..defender.meter import Meter
        usage = Meter(self.engine.store).usage()
        for key in ("calls", "estimated_calls", "unpriced_calls", "cost_usd", "input", "output"):
            lines.extend([f"# TYPE immunity_ai_daily_{key} gauge", f"immunity_ai_daily_{key} {usage[key]}"])
        lines.extend(["# TYPE immunity_ai_daily_denied gauge",
                      f"immunity_ai_daily_denied {sum(usage['denied'].values())}"])
        return "\n".join(lines) + "\n"

    def approvals(self) -> dict[str, Any]:
        if self.outbox is None:
            return {"pending": [], "history": []}
        from ..outbox import review

        pending = self.outbox.pending()
        for item in pending:
            item["context"] = review.overview(self.outbox, item)
            item["discussion"] = review.turns(self.outbox, item["id"])
        return {"pending": pending, "history": self.outbox.history(20)}

    def ask(self, ticket, mode, question, event):
        from ..outbox import review

        if not self.outbox or not isinstance(event, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", event):
            return {"ok": False}
        number = review.ask(self.outbox, ticket, mode, question, event=event)
        if number and not self.outbox.config.get("outbox", {}).get("review_ai"):
            review.process(self.outbox, number)
        return {"ok": bool(number), "turn": number}

    def decide(self, approval_id: str, decision: str) -> dict[str, Any]:
        if self.outbox is None or decision not in ("approved", "denied"):
            return {"ok": False}
        return {"ok": bool(self.outbox.decide(approval_id, decision, by="dashboard", via="dashboard"))}


class Access:
    """One short-lived operator session per dashboard process."""
    def __init__(self, deliver):
        self.lock = threading.Lock()
        self.expires = time.monotonic() + 300
        self.code = secrets.token_urlsafe(32)
        self.session = self.token = ""
        deliver(self.code)

    def exchange(self, code):
        with self.lock:
            if not (self.code and isinstance(code, str) and code.isascii()
                    and time.monotonic() < self.expires and secrets.compare_digest(self.code, code)):
                return None
            self.code = ""
            self.expires = time.monotonic() + 3600
            self.session = secrets.token_urlsafe(32)
            self.token = secrets.token_urlsafe(32)
            return self.session, self.token

    def allows(self, session, token):
        with self.lock:
            return bool(self.session and time.monotonic() < self.expires
                        and session.isascii() and token.isascii()
                        and secrets.compare_digest(session, self.session)
                        and secrets.compare_digest(token, self.token))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity-dashboard"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _local(self) -> bool:
        """Refuse requests that arrived under another host name (DNS rebinding)."""
        hosts = self.headers.get_all("Host") or []
        port = self.server.server_port
        if len(hosts) != 1 or hosts[0] not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return False
        origins = self.headers.get_all("Origin") or []
        return not origins or origins == ["http://" + hosts[0]]

    def _authorized(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        item = cookie.get(self.server.cookie_name)
        tokens = self.headers.get_all("X-Immunity-Token") or []
        return item is not None and len(tokens) == 1 and self.server.access.allows(item.value, tokens[0])

    def _send(self, status: int, body: bytes, content_type: str, *, cookie=None) -> None:
        self.send_response(status)
        if cookie:
            self.send_header("Set-Cookie", f"{self.server.cookie_name}={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; "
                                                    "script-src 'unsafe-inline'; img-src data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: Any, status: int = 200) -> None:
        self._send(status, json.dumps(data, default=str).encode("utf-8"), "application/json")

    def do_GET(self) -> None:
        if not self._local() or (self.path != "/" and not self._authorized()):
            self._json({"error": "forbidden"}, 403)
            return
        api: Api = self.server.api  # type: ignore[attr-defined]
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        routes = {"/api/overview": api.overview, "/api/incidents": api.incidents, "/api/clients": api.clients,
                  "/api/antibodies": api.antibodies, "/api/approvals": api.approvals}
        try:
            if url.path == "/":
                page = PAGE.read_text(encoding="utf-8")
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
            elif url.path == "/metrics":
                self._send(200, api.metrics().encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
            elif url.path == "/api/knowledge":
                self._json(knowledge_view.overview(api.engine))
            elif url.path == "/api/knowledge/trace" and knowledge.enabled(api.engine):
                try:
                    data = knowledge_view.trace(api.engine.store, api.engine.clock(), (query.get("id") or [""])[0])
                except ValueError:
                    data = {"error": "invalid graph identifier"}
                    self._json(data, 400)
                else:
                    self._json(data)
            elif url.path == "/api/incident":
                self._json(api.incident((query.get("id") or [""])[0]))
            elif url.path in routes:
                self._json(routes[url.path]())
            else:
                self._json({"error": "not found"}, 404)
        except Exception as exc:
            self._json({"error": type(exc).__name__}, 500)

    def do_POST(self) -> None:
        api: Api = self.server.api  # type: ignore[attr-defined]
        path = self.path
        login = path == "/api/session"
        if (not self._local() or (not login and not self._authorized())
                or path not in ("/api/session", "/api/approvals/decide", "/api/approvals/ask", "/api/incidents/label")):
            self.close_connection = True
            self._json({"error": "forbidden"}, 403)
            return
        try:
            from ..control.model import parse
            size = int(self.headers.get("Content-Length", "0"))
            if ("Transfer-Encoding" in self.headers or not 0 < size <= 4096
                    or len(self.headers.get_all("Content-Length")) != 1
                    or self.headers.get_content_type() != "application/json"):
                raise ValueError
            body = parse(self.rfile.read(size), 4096)
            if not isinstance(body, dict):
                raise ValueError
            if login:
                grant = self.server.access.exchange(body.get("code"))
                if not grant:
                    self._json({"error": "forbidden"}, 403)
                    return
                session, token = grant
                self._send(200, json.dumps({"token": token}).encode(), "application/json", cookie=session)
                return
            if path == "/api/incidents/label":
                self._json(label_review.decide(api.engine, body.get("id"), body.get("proof"), body.get("label")))
                return
            if path == "/api/approvals/ask":
                self._json(
                    api.ask(
                        str(body.get("id", "")),
                        str(body.get("mode", "")),
                        body.get("question", ""),
                        body.get("event"),
                    )
                )
                return
            self._json(api.decide(str(body.get("id", "")), str(body.get("decision", ""))))
        except (ValueError, TypeError):
            self.close_connection = True
            self._json({"ok": False}, 400)


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def start(engine: Engine, outbox: Any = None, port: int = 9190, block: bool = False) -> int:
    """Start the dashboard on 127.0.0.1. Returns the port actually bound."""
    server = DashboardServer(("127.0.0.1", port), Handler)
    server.api = Api(engine, outbox)  # type: ignore[attr-defined]
    server.cookie_name = f"di_{server.server_port}"

    def terminal(code):
        if sys.stderr.isatty():
            print(f"Dashboard {server.server_port} | one-time operator code (5 minutes)  {code}",
                  file=sys.stderr, flush=True)
        else:
            print("Dashboard locked. Start immunity dashboard in an operator terminal to sign in.", file=sys.stderr)

    server.access = Access(terminal)
    if block:
        server.serve_forever(poll_interval=0.5)
    else:
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True,
                         name="immunity-dashboard").start()
    return server.server_address[1]
