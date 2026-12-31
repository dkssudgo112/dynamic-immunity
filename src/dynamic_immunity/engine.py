"""The reflex layer: decide allow / ask / deny before an action runs.

The engine is deterministic and fast. It does not call a model. It enforces
what the AI defender has decided, and it holds the line with built-in rules
until the defender has had time to look.

    engine = Engine.open()
    decision = engine.evaluate(event)      # before the request or tool call runs
    engine.feedback(event.id, status=200)  # after, so the engine can learn what normal looks like
"""

from __future__ import annotations

import json
import random
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import config as cfg
from . import contract, decoys, notify
from .events import Event, beside, stored_view
from .innate import load_innate
from .innate.shell import same_file
from .rules import LEARNED_ORIGINS, REGEX_ORIGINS, Rule, RuleIndex, lint
from .store import Store

STAGES = ("normal", "watch", "quarantine", "blocked")
RANK = {"allow": 0, "tag": 0, "ask": 1, "deny": 2, "decoy": 2}
TRIFECTA_IN = ("untrusted_input", "sensitive_access")
TRIFECTA_OUT = ("external_send", "net_fetch")
STICKY_LABELS = ("untrusted_input", "sensitive_access", "external_send")
STRONG_REFLEXES = ("reflex.decoy", "reflex.honeytoken")
READ_ONLY_OK = {"read"}
DOWNLOADS_REMEMBERED = 24    # files a session downloaded that are remembered, newest first
INCIDENT_GAP = 1800.0


@dataclass
class Reason:
    rule: str
    title: str
    action: str
    danger: float = 0.0
    origin: str = "innate"
    taxonomy: list[str] = field(default_factory=list)

    @property
    def against_client(self) -> bool:
        """False for a page's input contract, which refuses a request without judging who sent it."""
        return self.origin != "contract" and (self.danger > 0 or RANK[self.action] > 0)


@dataclass
class Decision:
    action: str
    stage: str
    principal: str
    event_id: str
    reasons: list[Reason] = field(default_factory=list)
    danger: float = 0.0
    total: float = 0.0
    delay_ms: int = 0
    decoy: dict[str, Any] | None = None
    observed: list[str] = field(default_factory=list)
    # Learned rules that matched a client in good standing: ``spared`` let it through, ``disputed``
    # refused it although nothing else objected.
    spared: list[str] = field(default_factory=list)
    disputed: list[str] = field(default_factory=list)
    incident: str = ""
    fever: bool = False
    enforced: bool = True
    # True when the request was not judged because too many decisions were in progress. Nothing was
    # recorded for it, so there is nothing to report back with ``feedback``.
    shed: bool = False
    workflow: dict[str, Any] | None = None

    @property
    def blocked(self) -> bool:
        """True when the adapter must not let the action through."""
        return self.enforced and self.action in ("deny", "decoy")

    def explain(self) -> str:
        """The reasons that decided the outcome, strictest first."""
        if not self.reasons:
            return "No rule matched."
        ordered = sorted(self.reasons, key=lambda r: (-RANK[r.action], -r.danger))
        return "; ".join(f"{r.title} [{r.rule}]" for r in ordered[:3])

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action, "stage": self.stage, "principal": self.principal, "event_id": self.event_id,
            "danger": round(self.danger, 1), "total": round(self.total, 1), "delay_ms": self.delay_ms,
            "incident": self.incident, "fever": self.fever, "enforced": self.enforced, "observed": self.observed,
            "shed": self.shed, "reasons": [vars(r) for r in self.reasons],
            **({"workflow": self.workflow} if self.workflow else {}),
        }


class Behavior:
    """Short-window counters for server clients. Kept in memory on purpose."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._misses: dict[str, deque[float]] = defaultdict(deque)
        self._flagged: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _push(bucket: deque[float], now: float, window: float) -> int:
        bucket.append(now)
        while bucket and bucket[0] < now - window:
            bucket.popleft()
        return len(bucket)

    def hit(self, key: str, now: float, window: float) -> int:
        with self._lock:
            if len(self._hits) > 50000:
                self._hits.clear()
            return self._push(self._hits[key], now, window)

    def miss(self, key: str, now: float, window: float) -> int:
        with self._lock:
            if len(self._misses) > 50000:
                self._misses.clear()
            return self._push(self._misses[key], now, window)

    def misses(self, key: str, now: float, window: float) -> int:
        with self._lock:
            bucket = self._misses.get(key)
            if not bucket:
                return 0
            while bucket and bucket[0] < now - window:
                bucket.popleft()
            return len(bucket)

    def once(self, key: str, now: float, window: float) -> bool:
        """True the first time a key is seen within a window."""
        with self._lock:
            if len(self._flagged) > 50000:
                self._flagged.clear()
            last = self._flagged.get(key, 0.0)
            if now - last < window:
                return False
            self._flagged[key] = now
            return True


class Engine:
    def __init__(self, home: Path | str, *, config: dict[str, Any] | None = None, store: Store | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.home = Path(home)
        self.config = config if config is not None else cfg.load(self.home)
        self.store = store or Store(self.home / "immunity.db")
        self.clock = clock
        self.behavior = Behavior()
        self._pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.RLock()
        # What this process keeps in memory so that the common request does not go to the store. None of
        # it decides anything by itself: it says when the stored record need not be read or rewritten.
        self._memo = threading.Lock()
        # principal -> [blocked until, record read at, incident, start of the minute, judged in it]
        self._blocked: dict[str, list[Any]] = {}
        self._uncounted: dict[str, int] = {}         # requests not yet added to a principal's stored count
        self._reservoirs: dict[str, list[Any]] = {}  # surface -> [window, seen, full, checked at, not yet reported]
        # Since this process started. ``refused`` is the part of ``judged`` that was refused.
        self.counters = {"judged": 0, "refused": 0, "refused_from_memory": 0, "not_judged": 0}
        self._counted = self.clock()                 # when the counts kept in memory were last written
        self._rules: list[Rule] = []
        # The rules together with what was worked out from them, replaced as one when rules change.
        self._ruleset: tuple[list[Rule], dict[str, RuleIndex]] = ([], {})
        self._innate = load_innate()
        self._version = None
        self._checked = 0.0
        self._fever_until = 0.0
        self.reload()

    @classmethod
    def open(cls, home: Path | str | None = None, **kwargs: Any) -> "Engine":
        return cls(Path(home) if home else cfg.find_home(), **kwargs)

    def _token_forms(self) -> list[str]:
        """The decoy credentials in every spelling that is recognised, worked out once per set of tokens."""
        tokens = tuple(self.config.get("honeytokens") or ())
        cached = getattr(self, "_forms", None)
        if cached is None or cached[0] != tokens:
            cached = self._forms = (tokens, decoys.token_forms(list(tokens)))
        return cached[1]

    # ── rules ─────────────────────────────────────────────
    def reload(self) -> None:
        """Load innate rules, operator rules and live antibodies."""
        now = self.clock()
        disabled = set(self.config.get("disabled_rules", []))
        rules = [r for r in self._innate if r.id not in disabled]
        from .immune import discovery, web_install
        additions = discovery.installed(self)
        profile = web_install.installed(self)
        if "web" in additions and additions["web"].trigger.id not in disabled:
            installed = additions["web"].trigger
            installed.origin = "operator"
            rules.append(installed)
        rules_dir = self.home / "rules"
        if rules_dir.is_dir():
            for path in sorted(rules_dir.glob("*.json")):
                try:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                for data in loaded if isinstance(loaded, list) else [loaded]:
                    if not isinstance(data, dict):
                        continue
                    data.setdefault("origin", "operator")
                    if not lint(data) and data["id"] not in disabled:
                        rules.append(Rule.from_dict(data))
        for record in self.store.antibodies(states=("active", "observing")):
            if record["expires"] and record["expires"] < now:
                from .immune.lifecycle import expire
                if not self.store._read_only:
                    expire(self, record)
                continue
            data = dict(record["rule"])
            data.update(id=record["id"], state=record["state"], origin=record["origin"])
            if record["origin"] == "cve":
                # Earlier builds could automatically promote an advisory draft.
                data["state"] = "observing"
            if not lint(data, allow_regex=record["origin"] in REGEX_ORIGINS):
                rule = Rule.from_dict(data)
                rule.proven = bool(record["evidence"]) and record["origin"] in ("learned", "defender")
                if "_arena_response" in data:
                    # Runtime-only marker. Model/operator rule dictionaries cannot confer a grant.
                    rule._arena_managed = True
                rules.append(rule)
        server = self.config["server"]
        decoy_paths = {decoys.normalize_path(p) for p in server.get("decoys", {}).get("paths", [])}
        decoy_paths |= {decoys.normalize_path(p) for p in self.store.get("decoy_extra", [])}
        with self._lock:
            self._approved_signals = (additions["agent"],) if "agent" in additions else ()
            if not (profile and getattr(self, "_web_profile", None) and self._web_profile.model == profile.model):
                self._web_profile = profile
            self._rules = rules
            self._contracts = contract.load(self)
            self._faulted_rules: set[int] = set()
            self._ruleset = (rules, {})
            self._version = self.store.get("rules_version", 0)
            self._fever_until = float(self.store.get("fever_until", 0.0))
            self._checked = now
            # Read once per reload instead of once per request.
            self._decoy_paths = decoy_paths - set(self.store.get("decoy_excluded", []))
            self._sensitive = [p.lower() for p in server.get("sensitive_prefixes", [])] + \
                              [p.lower() for p in self.store.get("sensitive_extra", [])]
            self._canaries = [str(c).replace("\\", "/").lower() for c in self.store.get("canaries", [])]

    def bump_rules(self) -> None:
        """Tell every process sharing this store that rules changed."""
        self.store.put("rules_version", time.time())
        self.reload()
        self._publish()

    def _publish(self) -> None:
        """Rewrite the policy an edge reads, if this installation has one.

        An edge that judges by itself takes its rules from that file, not from the store: what a rule
        is, and whether it may be loaded, is decided here and nowhere else. The file exists once
        somebody wrote it (``immunity edge policy --write``); from then on it follows the rules.
        """
        path = self.home / "edge" / "policy.json"
        if not path.is_file():
            return
        from . import edge
        try:
            edge.write(edge.snapshot(self), path)
        except OSError as exc:
            notify.emit(self.home, "guard-failure", {"where": "edge policy", "error": type(exc).__name__})

    def sync_policy(self) -> bool:
        """Rewrite the policy an edge reads if the rules have changed since it was written.

        An edge that judges by itself narrows a disputed rule in the store as this engine would, and
        then waits for the rules as they now are. Whoever runs beside it (the defender, the companion
        of ``immunity authz --edge``) calls this now and then. True if the file was rewritten.
        """
        path = self.home / "edge" / "policy.json"
        if not path.is_file():
            return False
        version = self.store.get("rules_version", 0)
        try:
            written = json.loads(path.read_text(encoding="utf-8")).get("rules_version")
        except (OSError, ValueError):
            written = None
        if written == version == self._version:
            return False
        if version != self._version:
            self.reload()
        self._publish()
        return True

    def _refresh(self, now: float) -> None:
        if now - self._checked < 2.0:
            return
        self._checked = now
        if self.store.get("rules_version", 0) != self._version:
            self.reload()
        else:
            self._fever_until = float(self.store.get("fever_until", 0.0))
        self._sync_blocked(now)

    def _sync_blocked(self, now: float) -> None:
        """Bring what this process remembers about blocked clients in line with the store.

        Another process may have blocked a client (the defender, an operator, a sensor) or released
        one. Without this the memory would only learn of it from a request that is judged in full,
        and under load those are the requests there is no time for.
        """
        if self.config.get("mode", "enforce") == "observe":
            return
        stored = {row["key"]: row for row in self.store.blocked(now)
                  if not row["key"].startswith("fp:") or "escalated" in row["labels"]}
        with self._memo:
            for key in [key for key in self._blocked if key not in stored]:
                del self._blocked[key]
            for key, row in stored.items():
                known = self._blocked.get(key)
                if known is None:
                    self._blocked[key] = [row["blocked_until"], now, row["incident"], now, 0]
                else:
                    known[0] = row["blocked_until"]

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules)

    def _candidates(self, surface: str, view: dict[str, Any]) -> list[Rule]:
        """The rules that can match this view, in their usual order. See ``rules.RuleIndex``."""
        rules, indexes = self._ruleset
        index = indexes.get(surface)
        if index is None:
            # Built on first use, per surface: an agent hook is a new process for every tool call and
            # never looks at the server's rules.
            index = indexes[surface] = RuleIndex(rule for rule in rules if rule.applies_to(surface))
        return index.candidates(view)

    # ── principal state ───────────────────────────────────
    def _load(self, key: str, now: float) -> dict[str, Any]:
        state = self.store.principal(key)
        if not state["first_seen"]:
            state["first_seen"] = now
        elapsed = max(0.0, now - (state["updated"] or now))
        half_life = self.config["stages"]["half_life_seconds"]
        if elapsed and state["danger"]:
            state["danger"] *= 0.5 ** (elapsed / half_life)
            if state["danger"] < 0.5:
                state["danger"] = 0.0
        return state

    def stage_of(self, state: dict[str, Any], now: float | None = None) -> str:
        now = self.clock() if now is None else now
        if state["blocked_until"] > now:
            return "blocked"
        stages = self.config["stages"]
        scale = self.config["fever"]["multiplier"] if self.fever(now) else 1.0
        held = state["labels"]
        if state["danger"] >= stages["quarantine"] / scale or held.get("_hold_quarantine", 0) > now:
            return "quarantine"
        if state["danger"] >= stages["watch"] / scale or held.get("_hold_watch", 0) > now:
            return "watch"
        return "normal"

    def standing(self, state: dict[str, Any], now: float, surface: str) -> str:
        """``clean`` or ``untrusted``: may this principal be given the benefit of the doubt?

        On a server that takes a history: enough requests over enough time with nothing held against
        the client. For an agent it is provenance: a session that has not read outside content is
        doing what its user asked.
        """
        if self.held_against(state, now):
            return "untrusted"
        if surface == "agent":
            return "untrusted" if "untrusted_input" in state["labels"] else "clean"
        return "clean" if self._has_history(state, now) else "untrusted"

    def known_client(self, principal: str) -> bool:
        """Whether a client has been around, whatever is held against it now."""
        return self._has_history(self.store.principal(principal), self.clock())

    def held_against(self, state: dict[str, Any], now: float) -> bool:
        """Whether something speaks against this client, however long it has been around."""
        if state["blocked_until"] > now or self.stage_of(state, now) != "normal":
            return True
        recent = state.get("incident_ts") and now - state["incident_ts"] < self.config["learning"]["standing_recovery_seconds"]
        # An incident in which nothing but learned rules objected is not held against the client once its
        # stage is back to normal: otherwise one over-broad rule would keep a newcomer out for good.
        return bool(recent) and state["labels"].get("_soft") != state.get("incident")

    def under_investigation(self, state: dict[str, Any], now: float) -> bool:
        """Whether what this client does goes to an incident already."""
        return self.stage_of(state, now) != "normal" or \
            bool(state.get("incident")) and now - state.get("incident_ts", 0.0) <= INCIDENT_GAP

    def _has_history(self, state: dict[str, Any], now: float) -> bool:
        learning = self.config["learning"]
        # Requests that matched a learned rule do not earn standing. A worker that keeps sending the
        # attack would otherwise become a "client in good standing" by doing exactly that, and then
        # collect the passes and the say that such clients have.
        earned = state["hits"] - int(state["labels"].get("_lm", 0))
        return (earned >= learning["established_requests"]
                and now - (state["first_seen"] or now) >= learning["established_seconds"])

    def _take_pass(self, state: dict[str, Any], rule_id: str, now: float) -> bool:
        """Use one of the passes a client in good standing has for a scoped learned rule."""
        learning = self.config["learning"]
        budget = int(learning["clean_pass_budget"])
        if budget <= 0:
            return False
        labels = state["labels"]
        since, used = "_pt:" + rule_id, "_pn:" + rule_id
        if now - labels.get(since, 0.0) >= learning["clean_pass_window_seconds"]:
            labels[since], labels[used] = now, 0
        if labels.get(used, 0) >= budget:
            return False
        labels[used] = labels.get(used, 0) + 1
        return True

    def dispute(self, rule_id: str, principal: str) -> str:
        """A client in good standing matched a learned rule and nothing else objected.

        One such client is an anecdote. From ``clean_quorum`` independent clients on, an active rule
        stops applying to clients in good standing; ``lifecycle.cycle`` decides for rules that are
        still observing. Returns the rule's scope afterwards.
        """
        record = self.store.antibody(rule_id)
        if record is None:
            return "all"
        rule = record["rule"]
        who = rule.setdefault("disputed_by", [])
        fresh = principal not in who
        if fresh:
            who.append(principal)
            del who[:-50]
        record["hits"] += 1
        record["benign_matches"] += 1
        scoped = False
        if record["state"] == "active" and rule.get("scope", "all") == "all" and \
                len(who) >= int(self.config["learning"]["clean_quorum"]):
            rule["scope"] = "untrusted"
            record["note"] = f"{len(who)} clients in good standing matched it; it now applies to other clients only"
            scoped = True
        self.store.save_antibody(record)
        if scoped:
            self.bump_rules()
        if scoped or fresh:
            notify.emit(self.home, "antibody", {
                "id": rule_id, "state": "scoped" if scoped else "disputed", "title": rule.get("title", ""),
                "why": record["note"] if scoped else "a client in good standing matched this rule"})
        return rule.get("scope", "all")

    def _hold(self, state: dict[str, Any], stage: str, now: float) -> None:
        """Keep a stage for a minimum time. Danger decays every second, so without this a client that
        lands exactly on a threshold would drop back below it before its next request."""
        until = now + float(self.config["stages"].get("hold_seconds", 900))
        if stage in ("quarantine", "blocked"):
            state["labels"]["_hold_quarantine"] = max(until, state["labels"].get("_hold_quarantine", 0))
        if stage in ("watch", "quarantine", "blocked"):
            state["labels"]["_hold_watch"] = max(until, state["labels"].get("_hold_watch", 0))

    def fever(self, now: float | None = None) -> bool:
        return (self.clock() if now is None else now) < self._fever_until

    def _note_escalation(self, now: float) -> None:
        fever = self.config["fever"]
        # Another process may have started a fever since this one last looked; starting it again
        # would make it last longer and announce it twice.
        self._fever_until = max(self._fever_until, float(self.store.get("fever_until", 0.0)))
        recent = [t for t in self.store.get("escalations", []) if t > now - fever["window_seconds"]]
        recent.append(now)
        self.store.put("escalations", recent[-200:])
        if len(recent) >= fever["trigger"] and not self.fever(now):
            self._fever_until = now + fever["duration_seconds"]
            self.store.put("fever_until", self._fever_until)
            notify.emit(self.home, "fever", {"until": self._fever_until, "escalations": len(recent)})

    # ── the decision ──────────────────────────────────────
    def evaluate_authenticated(self, event: Event, *, tenant: str, subject: str,
                               workflow: tuple[str, str, str | None] | None = None) -> Decision:
        """Use account identifiers supplied by the application's own authentication layer."""
        decision = self.evaluate(event)
        self.record_identity(event, decision, (tenant, subject))
        if workflow is not None:
            self.record_workflow(event, decision, (tenant, subject), workflow)
        return decision

    def record_workflow(self, event, decision, identity, descriptor):
        from .immune import workflows
        if identity is None or descriptor is None:
            return
        try:
            with self._lock:
                workflows.note(self, event, decision, identity, descriptor)
        except Exception as exc:
            notify.emit(self.home, "guard-failure", {"where": "workflow", "error": type(exc).__name__})

    def record_identity(self, event, decision, identity):
        from .immune import web_users
        try:
            web_users.note(self, event, decision, identity)
        except Exception as exc:
            notify.emit(self.home, "guard-failure", {"where": "web-user", "error": type(exc).__name__})

    def evaluate(self, event: Event) -> Decision:
        now = self.clock()
        self._refresh(now)
        if "_respelled" not in event.view:
            event.view.update(beside(event))
        if event.dry_run:
            return self._decide(event, now, [self._blank(p) for p in event.principals], dry=True)
        if event.surface == "agent" and self.config.get("mode", "enforce") != "observe" and \
                self.config["agent"].get("control_client"):
            from .control.client import permits_tool
            mcp = bool(event.view.get("mcp_server") or event.view.get("source") == "mcp-proxy")
            if not permits_tool(self.config["agent"]["control_client"], mcp):
                # Local constraints cannot relax existing decisions or become evidence against the tool itself.
                reason = Reason("control.site", "The local site did not authorize this tool", "deny", origin="control")
                return Decision("deny", "normal", event.principals[0], event.id, reasons=[reason])
        if self.config.get("virtual_patches") and event.surface in ("server", "agent"):
            from .ops.virtual_patch import veto
            target = "web.request" if event.surface == "server" else (
                "mcp.call" if event.view.get("mcp_server") or event.view.get("source") == "mcp-proxy" else "agent.tool")
            hit = veto(self, target, event.principals[0], event.view)
            if hit:
                # A temporary veto is not evidence for quarantine or permanent rule learning.
                reason = Reason("virtual." + hit, "Temporary protection", "deny", origin="virtual")
                return Decision("deny", "normal", event.principals[0], event.id, reasons=[reason])
        if event.surface != "server":
            return self._judge(event, now)      # type: ignore[return-value]
        refused = self._still_blocked(event, now)
        if refused is not None:
            return refused
        # A guard that makes every request wait is an outage of its own. A request waits for the engine
        # at most ``server.max_wait_ms``; one that would wait longer is not judged at all. The wait is
        # a wait and not a count of requests in progress: threads that are turned away at once keep
        # running, and take the processor from the one thread that is judging.
        wait = float(self.config["server"].get("max_wait_ms", 0) or 0) / 1000.0
        decision = self._judge(event, now, wait)
        if decision is None:
            # Not judging a request must never let a client through that is known to be blocked.
            return self._still_blocked(event, now, whenever=True) or self._not_judged(event, now)
        return decision

    def _judge(self, event: Event, now: float, wait: float = 0.0) -> Decision | None:
        """Decide and record. With ``wait``, give up (None) if the engine is not free within that time."""
        if wait > 0:
            if not self._lock.acquire(timeout=wait):
                return None
        else:
            self._lock.acquire()
        try:
            # One transaction for what the decision writes.
            with self.store.batch():
                states = [self._load(p, now) for p in event.principals]
                decision = self._decide(event, now, states, dry=False)
                if self._uncounted and now - self._counted >= 60.0:
                    self._write_counts(now)
            self.counters["judged"] += 1
            self.counters["refused"] += decision.blocked
        finally:
            self._lock.release()
        return decision

    def _write_counts(self, now: float) -> None:
        """Store the requests that were only counted in memory. A client that sent them and left would
        otherwise keep the count it had when its record was last written."""
        with self._memo:
            counts, self._uncounted = self._uncounted, {}
        self._counted = now
        self.store.add_hits(counts)

    def _still_blocked(self, event: Event, now: float, whenever: bool = False) -> Decision | None:
        """Refuse a client that was blocked a moment ago without reading its record again.

        A blocked client that keeps sending should be the cheapest request there is to answer, however
        fast it sends. What it sends is also what the next rule is written from, and the next address
        of the same campaign will send the same. So its requests are judged and recorded in full up to
        ``server.blocked_recorded_per_minute``, and after that one every
        ``server.blocked_recheck_seconds``, which is also how soon a release by an operator, in this
        process or another, takes effect. The rest are refused from memory and counted.

        ``whenever`` leaves the two allowances out: the client is refused if it is known to be blocked.
        """
        if not self._blocked or self.config.get("mode", "enforce") == "observe":
            return None
        server = self.config["server"]
        recheck = float(server.get("blocked_recheck_seconds", 0) or 0)
        budget = int(server.get("blocked_recorded_per_minute", 0) or 0)
        for key in event.principals:
            entry = self._blocked.get(key)
            if entry is None:
                continue
            if entry[0] <= now:
                return None
            if not whenever and (recheck <= 0 or now - entry[1] >= recheck or now - entry[3] >= 60.0
                                 or entry[4] < budget):
                return None
            with self._memo:
                if len(self._uncounted) > 50000:
                    self._uncounted.clear()
                self._uncounted[key] = self._uncounted.get(key, 0) + 1
                self.counters["refused_from_memory"] += 1
            return Decision(action="deny", stage="blocked", principal=event.principals[0], event_id=event.id,
                            reasons=[Reason("stage.blocked", "This client is blocked", "deny", origin="stage")],
                            incident=entry[2], fever=self.fever(now))
        return None

    def _remember_blocked(self, states: list[dict[str, Any]], now: float) -> None:
        for index, state in enumerate(states):
            key = state["key"]
            # A fingerprint is shared by many people. It only stands for a client once somebody escalated
            # it on purpose, as in ``_combined_stage``.
            counts = not key.startswith("fp:") or "escalated" in state["labels"]
            with self._memo:
                if counts and state["blocked_until"] > now:
                    if len(self._blocked) > 50000:
                        self._blocked = {k: v for k, v in self._blocked.items() if v[0] > now}
                    known = self._blocked.get(key)
                    minute = [known[3], known[4] + 1] if known and now - known[3] < 60.0 else [now, 1]
                    self._blocked[key] = [state["blocked_until"], now, state.get("incident", ""), *minute]
                elif key in self._blocked:
                    del self._blocked[key]

    def _not_judged(self, event: Event, now: float) -> Decision:
        """The answer for a request the engine had no time for.

        It is still counted against its sender's rate, and a client that sends faster than a person
        does is refused while this lasts, whatever ``server.overload`` says. Whoever is flooding the
        guard should be the one who is turned away, and the requests of his that are judged should see
        how many he sent.
        """
        server = self.config["server"]
        key = event.principals[0]
        fast = self.behavior.hit(key, now, server["burst"]["seconds"]) > server["burst"]["requests"]
        deny = fast or server.get("overload", "allow") == "deny"
        with self._memo:
            self.counters["not_judged"] += 1
            count = self.counters["not_judged"]
        if self.behavior.once("guard-overload", now, 60.0):
            notify.emit(self.home, "guard-overload", {
                "waited_ms": server.get("max_wait_ms", 0), "not_judged": count,
                "action": server.get("overload", "allow")})
        title = "The guard is overloaded and this client sends faster than a person does" if fast else \
            "The guard is overloaded; this request was refused without being judged"
        reasons = [Reason("guard.overload", title, "deny", origin="stage")] if deny else []
        return Decision(action="deny" if deny else "allow", stage="normal", principal=key,
                        event_id=event.id, reasons=reasons, fever=self.fever(now),
                        enforced=self.config.get("mode", "enforce") != "observe", shed=True)

    @staticmethod
    def _blank(key: str) -> dict[str, Any]:
        return {"key": key, "danger": 0.0, "updated": 0.0, "blocked_until": 0.0, "offenses": 0, "labels": {},
                "first_seen": 0.0, "hits": 0, "incident": "", "incident_ts": 0.0}

    def _decide(self, event: Event, now: float, states: list[dict[str, Any]], dry: bool) -> Decision:
        view = event.view
        primary = states[0]
        stage_before = self._combined_stage(states, now)
        reasons: list[Reason] = []
        temporary = None
        observed: list[str] = []
        spared: list[str] = []
        doubted: list[str] = []
        decoy: dict[str, Any] | None = None
        delay = 0
        # A drill replays past attacks as nobody in particular: learned rules get no benefit of the doubt.
        standing = "untrusted" if dry else self.standing(primary, now, event.surface)

        if stage_before == "blocked":
            title = "This session is halted until an operator releases it" if event.surface == "agent" else \
                "This client is blocked"
            reasons.append(Reason("stage.blocked", title, "deny", origin="stage"))
        else:
            if event.surface == "server":
                decoy = self._server_reflexes(event, primary, stage_before, now, reasons, dry)
            elif event.surface == "agent":
                self._agent_reflexes(event, primary, stage_before, reasons)
            outside, exempt = self._contracts.judge(event) if event.surface == "server" and self._contracts else ("", ())
            if outside:
                # A link with one parameter too many looks the same as an attack here. The request is refused, and that
                # says nothing about its sender.
                reasons.append(Reason(contract.KIND, "Outside this page's approved input: " + outside, "deny", 0.0, "contract"))
            for rule in self._candidates(event.surface, view):
                if id(rule) in self._faulted_rules or rule.id in exempt:
                    continue
                try:
                    if not rule.matches(view):
                        continue
                    if rule.state == "observing":
                        observed.append(rule.id)
                        # Optional: a rule written from an attack recorded here already refuses clients without
                        # standing while it observes. An agent that keeps trying within the hour does not wait
                        # for the observation period; clients in good standing are not touched until it is over.
                        if not (rule.proven and standing != "clean" and event.surface == "server"
                                and self.config["learning"].get("contain_while_observing")):
                            continue
                    if getattr(rule, "_arena_managed", False):
                        from .immune import arena_response
                        if arena_response.permits(self, rule, primary["key"], now, standing=standing, dry=dry):
                            temporary = rule
                        continue
                    if rule.origin in LEARNED_ORIGINS and standing == "clean":
                        if rule.scope != "untrusted":
                            doubted.append(rule.id)
                        elif self._take_pass(primary, rule.id, now):
                            spared.append(rule.id)
                            continue
                    action = rule.action
                    if action == "deny" and event.surface == "agent" and rule.origin in LEARNED_ORIGINS and \
                            rule.scope == "untrusted":
                        # Its effect on legitimate use is not known, and on this surface a person can be asked.
                        # A headless agent has nobody to ask, and "ask" becomes "deny" further down.
                        action = "ask"
                    reasons.append(Reason(rule.id, rule.title, action, float(rule.danger), rule.origin,
                                          list(rule.taxonomy)))
                except Exception as exc:
                    # A broken predicate cannot cancel the rest of the decision or flood the notifier.
                    self._faulted_rules.add(id(rule))
                    notify.emit(self.home, "guard-failure", {
                        "where": "rule", "rule": rule.id, "error": type(exc).__name__})
            if event.surface == "server" and self._web_profile:
                from .innate.web_profile import RULE_ID, TITLE
                if self._web_profile.matches(view, primary["key"], now, dry=dry) and not any(
                        r.action in ("deny", "decoy") for r in reasons):
                    reasons.append(Reason(RULE_ID, TITLE, "deny", 0.0, "operator"))
            if doubted and any(r.rule not in doubted and r.against_client for r in reasons):
                doubted = []    # something else objects as well, so this says nothing about the learned rule
            for rule_id in list(doubted):
                if self.dispute(rule_id, primary["key"]) == "untrusted" and self._take_pass(primary, rule_id, now):
                    reasons = [r for r in reasons if r.rule != rule_id]
                    doubted.remove(rule_id)
                    spared.append(rule_id)
            if event.surface == "server" and stage_before == "quarantine":
                delay = int(self.config["server"]["tarpit_ms"])
                if any(r.danger > 0 for r in reasons) and not any(RANK[r.action] == 2 for r in reasons):
                    reasons.append(Reason("stage.quarantine", "Quarantined client sent another suspicious request",
                                          "deny", origin="stage"))

        danger = min(100.0, sum(r.danger for r in reasons))
        if doubted:
            danger = 0.0        # refused, but not held against a client in good standing
        if danger and self.fever(now):
            danger = min(100.0, danger * self.config["fever"]["multiplier"])
        action = "allow"
        for reason in reasons:
            if RANK[reason.action] > RANK[action]:
                action = "decoy" if reason.action == "decoy" else reason.action
        if action == "ask" and (event.surface != "agent" or self.config["agent"].get("headless")):
            action = "deny"
        if action != "decoy":
            decoy = None

        enforced = self.config.get("mode", "enforce") != "observe"
        if temporary is not None and enforced and action == "allow":
            # This temporary veto cannot create lasting client penalties or renew its own expiry.
            # Existing denials and decoys always retain their original behaviour.
            if not dry:
                self.store.bump_antibody(temporary.id, hostile=None)
            reasons.append(Reason(temporary.id, temporary.title, "deny", origin="arena"))
            return Decision("deny", stage_before, primary["key"], event.id, reasons=reasons,
                            total=primary["danger"], observed=observed, enforced=True)
        decision = Decision(action=action, stage=stage_before, principal=primary["key"], event_id=event.id,
                            reasons=reasons, danger=danger, total=primary["danger"], delay_ms=delay, decoy=decoy,
                            observed=observed, spared=spared, disputed=doubted, fever=self.fever(now),
                            enforced=enforced)
        if dry:
            return decision

        self._apply(event, now, states, decision, stage_before)
        return decision

    def _combined_stage(self, states: list[dict[str, Any]], now: float) -> str:
        """Stage across the principals of one event.

        Many people share one browser fingerprint, so danger collected on a fingerprint is kept for the
        defender to look at but does not touch anyone until someone escalates that fingerprint on purpose.
        """
        best = 0
        for index, state in enumerate(states):
            if index > 0 and state["key"].startswith("fp:") and "escalated" not in state["labels"]:
                continue
            best = max(best, STAGES.index(self.stage_of(state, now)))
        return STAGES[best]

    # ── built-in reflexes: server ─────────────────────────
    def _server_reflexes(self, event: Event, primary: dict[str, Any], stage: str, now: float,
                         reasons: list[Reason], dry: bool) -> dict[str, Any] | None:
        view = event.view
        server = self.config["server"]
        key = primary["key"]
        decoy = None

        if view.get("unreadable") or view.get("query_over_limit"):
            reasons.append(Reason("reflex.unreadable", "A request the guard could not read", "deny", 30.0,
                                  "reflex", ["CWE-20"]))

        tokens = self.config.get("honeytokens") or []
        haystack = " ".join((view.get("_secrets", ""), view.get("target", ""), view.get("body", ""))).lower()
        if any(form in haystack for form in self._token_forms()):
            reasons.append(Reason("reflex.honeytoken", "A decoy credential was used", "deny", 100.0, "reflex",
                                  ["T1078"]))

        if server.get("decoys", {}).get("enabled"):
            path = decoys.normalize_path(view.get("path_clean", "/"))
            if path in self._decoy_paths:
                reasons.append(Reason("reflex.decoy", "Request for a decoy path", "decoy", 60.0, "reflex",
                                      ["T1595.003"]))
                decoy = decoys.render(path, tokens)

        if not dry:
            burst = server["burst"]
            # An edge in front of the engine passes most requests without asking, so the engine counts
            # too few. The edge counts all of them and says how many when it does ask.
            told = view.get("_rate", 0)
            if max(self.behavior.hit(key, now, burst["seconds"]), told if isinstance(told, int) else 0) > \
                    burst["requests"]:
                reasons.append(Reason("reflex.burst", "Request rate beyond what a person produces", "tag", 8.0,
                                      "reflex", ["T1595"]))
            probe = server["probe"]
            if self.behavior.misses(key, now, probe["seconds"]) >= probe["misses"] and \
                    self.behavior.once("probe:" + key, now, probe["seconds"]):
                reasons.append(Reason("reflex.probing", "Many requests for things that do not exist", "tag", 30.0,
                                      "reflex", ["T1595"]))

        if stage == "quarantine":
            path = view.get("path_clean", "/")
            if any(path.startswith(prefix) for prefix in self._sensitive):
                reasons.append(Reason("stage.quarantine-sensitive", "Quarantined client asked for a sensitive path",
                                      "deny", 10.0, "stage"))
        return decoy

    # ── built-in reflexes: agent ──────────────────────────
    def _agent_reflexes(self, event: Event, primary: dict[str, Any], stage: str, reasons: list[Reason]) -> None:
        view = event.view
        labels = set(view.get("labels", []))
        raw = (view.get("_raw", "") + " " + view.get("input", "")).lower()

        if any(form in raw for form in self._token_forms()):
            labels.add("honeytoken")
        if self._canaries:
            flat = raw.replace("\\", "/")
            if any(name and (name in flat or name.rsplit("/", 1)[-1] in flat) for name in self._canaries):
                labels.add("canary_touch")
        server, tool = view.get("mcp_server"), view.get("mcp_tool")
        if server and tool:
            pin = self.store.pin(server, tool)
            if pin and pin.get("pending_digest"):
                labels.add("tool_drift")
            elif pin and not pin.get("approved"):
                labels.add("tool_held")
        # A file that came from outside earlier in this session is about to run. The download and the
        # run are two harmless-looking calls; together they are the same thing as piping one into the other.
        runs = view.get("runs") or []
        if runs:
            fetched = [key[4:] for key in primary["labels"] if key.startswith("_dl:")]
            if any(same_file(run, path) for run in runs for path in fetched):
                labels.add("staged_exec")
        view["labels"] = sorted(labels)

        seen = primary["labels"]
        review = self.config["agent"].get("confirm_after_untrusted")
        if tool and "untrusted_input" in seen and review == "linked":
            from .innate import effects, extractors
            from .innate.publication import active
            linked = effects.match(primary["key"].removeprefix("session:"), seen, view, self.clock())
            if linked.intersection(active("agent")):
                reasons.append(Reason("reflex.linked-effect",
                                      "This MCP action matches a recent instruction in untrusted tool output",
                                      "ask", 0.0, "reflex", ["ASI01"]))
            elif labels.intersection(("write", "destructive", "external_send")):
                discovered = extractors.confirm(primary["key"].removeprefix("session:"), seen, view, self.clock(),
                                               self._approved_signals, self.config.get("disabled_rules", []))
                if discovered:
                    reasons.append(Reason(discovered, "Review the effect of this call after untrusted output",
                                          "ask", 0.0, "reflex", ["ASI01"]))
        if (tool and "untrusted_input" in seen
                and (review in ("egress", "writes") or (review == "suspicious" and "instruction_like" in seen))
                and ("external_send" in labels or "destructive" in labels
                     or (review != "egress" and "write" in labels))):
            reasons.append(Reason("reflex.untrusted-effect",
                                  "Review this MCP action after reading untrusted content in the same session",
                                  "ask", 0.0, "reflex", ["ASI01"]))
        if all(label in seen for label in TRIFECTA_IN) and labels.intersection(TRIFECTA_OUT):
            reasons.append(Reason(
                "reflex.trifecta",
                "This session read untrusted content and touched sensitive data; an outbound call would complete "
                "the path to exfiltration",
                "ask", 40.0, "reflex", ["LLM01:2026", "ASI01", "MCP06:2025"]))
        elif "untrusted_input" in seen and "sensitive_access" in labels:
            reasons.append(Reason("reflex.taint-then-secret", "Sensitive data read after untrusted content", "tag",
                                  25.0, "reflex", ["ASI01"]))

        if stage == "watch" and "external_send" in labels:
            reasons.append(Reason("stage.watch-egress", "Outbound call from a session under watch", "ask", 0.0,
                                  "stage"))
        if stage == "quarantine" and not labels.issubset(READ_ONLY_OK) and view.get("tool", "").lower() not in (
                "todowrite", "todoread", "exitplanmode", "askuserquestion"):
            reasons.append(Reason("stage.read-only", "Session is quarantined: read-only until an operator releases it",
                                  "deny", 0.0, "stage"))

    # ── bookkeeping after a decision ──────────────────────
    def _apply(self, event: Event, now: float, states: list[dict[str, Any]], decision: Decision,
               stage_before: str) -> None:
        stages = self.config["stages"]
        primary = states[0]
        weighty = [r for r in decision.reasons if r.against_client]
        # A refusal that only a learned rule asked for, of a client in good standing, is a dispute about
        # the rule. It is recorded, and it is not held against the client. Neither is one that only the
        # page's input contract asked for.
        hostile = bool(weighty) and not decision.disputed
        outside = any(r.origin == "contract" for r in decision.reasons)
        # Learned rules are the least proven rules there are. They can refuse a request and put a client
        # under watch; on their own they cannot quarantine or block it.
        learned_only = bool(weighty) and all(r.origin in LEARNED_ORIGINS for r in weighty)
        # Evidence that does not depend on a guess: a decoy, a decoy credential, or a refusal by a rule
        # that shipped with the system or that an operator wrote. A rate or a stage is not that.
        strong = any(r.rule in STRONG_REFLEXES or (r.origin in ("innate", "operator") and RANK[r.action] == 2)
                     for r in decision.reasons)
        # Everything a client does while it is under suspicion is kept, matched or not: that unmatched
        # remainder is exactly what the defender needs to see in order to write the next rule.
        suspect = stage_before != "normal"
        flagged = hostile or suspect
        stage_after = stage_before

        # Requests that matched a learned rule, or that a contract refused, do not earn standing.
        matched_learned = bool(decision.observed or decision.spared or decision.disputed or outside
                               or any(r.origin in LEARNED_ORIGINS for r in decision.reasons))
        # A request nothing is noted about changes two things in a client's record: the count and the
        # time. Once the client has its history, neither decides anything (danger decays from the time
        # it was last written, whenever that was), so the record is rewritten once in a while instead
        # of on every request. ``server.touch_seconds`` says how often; 0 writes every time.
        touch = float(self.config["server"].get("touch_seconds", 0) or 0) if event.surface == "server" else 0.0
        plain = touch > 0 and not flagged and not decision.danger and not matched_learned
        established = int(self.config["learning"]["established_requests"])
        for index, state in enumerate(states):
            written = state["updated"]
            state["hits"] += 1
            state["updated"] = now
            if matched_learned:
                state["labels"]["_lm"] = int(state["labels"].get("_lm", 0)) + 1
            if decision.danger:
                capped = index > 0 and state["key"].startswith("fp:")
                state["danger"] += decision.danger
                if capped:
                    state["danger"] = min(state["danger"], stages["quarantine"] - 1)
                elif learned_only:
                    scale = self.config["fever"]["multiplier"] if self.fever(now) else 1.0
                    state["danger"] = min(state["danger"], stages["quarantine"] / scale - 1)
                elif state["danger"] >= stages["blocked"] and state["blocked_until"] <= now:
                    state["offenses"] += 1
                    ttl = min(stages["block_max_seconds"], stages["block_seconds"] * 2 ** (state["offenses"] - 1))
                    state["blocked_until"] = now + ttl
                    state["danger"] = float(stages["quarantine"])
            if event.surface == "agent" and decision.action != "deny":
                for label in event.view.get("labels", []):
                    if label in STICKY_LABELS or label == "net_fetch":
                        state["labels"][label] = now
                if index == 0 and event.view.get("downloads"):
                    for path in event.view["downloads"]:
                        state["labels"]["_dl:" + path] = now
                    kept = sorted((key for key in state["labels"] if key.startswith("_dl:")),
                                  key=lambda key: state["labels"][key])
                    for key in kept[:-DOWNLOADS_REMEMBERED]:
                        del state["labels"][key]
            if decision.danger and not (index > 0 and state["key"].startswith("fp:")):
                reached = self.stage_of(state, now)
                if reached != "normal":
                    self._hold(state, reached, now)
            if index == 0:
                stage_after = self.stage_of(state, now)
                if flagged:
                    if not state.get("incident") or now - state.get("incident_ts", 0.0) > INCIDENT_GAP:
                        state["incident"] = "inc_" + uuid.uuid4().hex[:10]
                        if learned_only:
                            state["labels"]["_soft"] = state["incident"]
                    if any(r.origin not in LEARNED_ORIGINS for r in weighty):
                        state["labels"].pop("_soft", None)
                    if strong:
                        # Whatever this client sent before no longer counts as a sample of normal traffic.
                        state["labels"]["_strong"] = now
                        self.store.take_corpus(state["key"], state["incident"])
                    state["incident_ts"] = now
                    decision.incident = state["incident"]
            key = state["key"]
            if plain and written and now - written < touch and \
                    state["hits"] - 1 - int(state["labels"].get("_lm", 0)) >= established:
                with self._memo:
                    if len(self._uncounted) > 50000:
                        self._uncounted.clear()
                    self._uncounted[key] = self._uncounted.get(key, 0) + 1
                continue
            if self._uncounted:
                with self._memo:
                    state["hits"] += self._uncounted.pop(key, 0)
            self.store.save_principal(state)
        if event.surface == "server" and (self._blocked or any(s["blocked_until"] > now for s in states)):
            self._remember_blocked(states, now)

        decision.total = primary["danger"]
        decision.stage = stage_after
        if STAGES.index(stage_after) > STAGES.index(stage_before):
            self._note_escalation(now)
            minimum = (self.config.get("notify") or {}).get("min_stage", "quarantine")
            if notify.STAGE_ORDER[stage_after] >= notify.STAGE_ORDER.get(minimum, 2):
                notify.emit(self.home, "stage", {"principal": primary["key"], "stage": stage_after,
                                                 "incident": decision.incident, "why": decision.explain()})

        rule_ids = [r.rule for r in decision.reasons] + [f"observe:{rid}" for rid in decision.observed] + \
            [f"spared:{rid}" for rid in decision.spared] + [f"dispute:{rid}" for rid in decision.disputed]
        benign = not flagged and not outside
        stored = bool(flagged or outside or decision.observed or decision.spared or decision.disputed
                      or event.surface != "server")
        # Most requests are neither recorded nor drawn for the sample of normal traffic, so the text
        # that would be kept is written when one of the two happens. Until then the parts are kept,
        # already without the fields that are never stored.
        parts = (event.surface, event.kind, event.principals, stored_view(event.view))
        payload = self._payload(parts, event.respelled) if stored else None
        if stored:
            self.store.add_event(id=event.id, ts=now, surface=event.surface, kind=event.kind,
                                 principal=primary["key"], action=decision.action, danger=decision.danger,
                                 rules=rule_ids, stage=stage_after, payload=payload, flagged=flagged,
                                 drill=False, incident=decision.incident)
        recent_seconds = float((self.config.get("server") or {}).get("recent_context_seconds", 0) or 0)
        if recent_seconds > 0 and event.surface == "server":
            try:
                self.store.add_recent(
                    ts=now, principal=primary["key"], surface=event.surface, action=decision.action,
                    danger=decision.danger, rules=rule_ids,
                    payload=payload if payload is not None else self._payload(parts, event.respelled),
                    ref=event.id if stored else "",
                    keep=int((self.config.get("server") or {}).get("recent_context_keep", 2000)))
            except Exception as exc:
                notify.emit(self.home, "guard-failure", {"where": "recent-requests", "error": type(exc).__name__})
        if flagged and decision.incident:
            self.store.touch_incident(id=decision.incident, principal=primary["key"], surface=event.surface, ts=now,
                                      danger=primary["danger"], stage=stage_after,
                                      rules=[r.rule for r in decision.reasons])
        self._pending[event.id] = {"payload": payload, "parts": parts, "observed": list(decision.observed),
                                   "benign": benign, "surface": event.surface, "principal": primary["key"],
                                   "path": event.view.get("path_clean", ""), "stored": stored, "respelled": event.respelled}
        if decision.observed and flagged and decision.action not in ("deny", "decoy"):
            for rule_id in decision.observed:
                self.store.bump_antibody(rule_id, hostile=True)
            self._pending[event.id]["observed"] = []
        while len(self._pending) > 10000:
            self._pending.popitem(last=False)

        ttl = self.config["learning"]["antibody_ttl_seconds"]
        for reason in decision.reasons:
            if reason.origin in LEARNED_ORIGINS and reason.rule not in decision.disputed:
                self.store.bump_antibody(reason.rule, hostile=True, expires=now + ttl)
        for rule_id in decision.spared:
            self.store.bump_antibody(rule_id, hostile=False)
        if decision.observed and decision.action in ("deny", "decoy"):
            for rule_id in decision.observed:
                self.store.bump_antibody(rule_id, hostile=True if weighty or suspect else None)

    @staticmethod
    def _payload(parts: tuple[str, str, list[str], dict[str, Any]], respelled: list[str] | tuple[()] = ()) -> str:
        surface, kind, principals, view = parts
        record = {"surface": surface, "kind": kind, "principals": principals, "view": view}
        if respelled:
            record["respelled"] = respelled
        text = json.dumps(record, ensure_ascii=False)
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            # A lone surrogate, from a tool input or a body. The store cannot take it as it is.
            text = json.dumps(record)
        return text

    # ── after the action ran ──────────────────────────────
    def not_forwarded(self, event_id: str) -> None:
        """A downstream veto has no application outcome or normal sample."""
        # Like feedback(), consume the id without waiting for another judgment.
        pending = self._pending.pop(event_id, None)
        if pending and pending["stored"]:       # this engine let it through, so its record alone reads as if it had arrived
            self.store.set_outcome(event_id, "refused")

    def feedback(self, event_id: str, *, status: int | None = None, ok: bool | None = None,
                 size: int | None = None) -> None:
        """Report how an allowed action turned out. ``size`` is the length of the answer in bytes, never the answer."""
        now = self.clock()
        pending = self._pending.pop(event_id, None)
        if pending is None:
            row = self.store.event(event_id)
            if row is None:
                return
            pending = {"payload": row["payload"], "benign": not row["flagged"] and row["stage"] == "normal",
                       "observed": [r[8:] for r in row["rules"] if r.startswith("observe:")],
                       "surface": row["surface"], "principal": row["principal"], "path": ""}
        good = ok if ok is not None else (status is not None and status < 400)
        if pending.get("workflow_receipt"):
            from .immune import workflows
            try:
                workflows.complete(self, pending["workflow_receipt"], status, ok)
            except Exception as exc:
                notify.emit(self.home, "guard-failure", {"where": "workflow-feedback", "error": type(exc).__name__})
        if pending.get("account_receipt"):
            from .immune import web_users
            try:
                web_users.complete(self, pending["account_receipt"], status, ok)
            except Exception as exc:
                notify.emit(self.home, "guard-failure", {"where": "web-user-feedback", "error": type(exc).__name__})
        if pending["surface"] == "server" and status is not None:
            if pending.get("stored", True):     # most requests leave no event behind to write the outcome to
                self.store.set_outcome(event_id, str(status) if size is None else "%d %d" % (status, size))
            if status in (400, 401, 403, 404, 405, 410):
                probe = self.config["server"]["probe"]
                self.behavior.miss(pending["principal"], now, probe["seconds"])
        benign = pending["benign"] and good
        # As it is now: danger decays, and a record read as it was written would put a client under
        # watch that no longer is.
        state = self._load(pending["principal"], now) if pending["observed"] else None
        questioned = False
        if pending["observed"]:
            # An observing rule matched a request nothing else objected to. That only speaks against the rule
            # if the sender is in good standing; a newcomer may be the next address of the same campaign, so
            # its match is counted but proves nothing. For the same reason it is not kept as a sample of
            # normal traffic: the rule is checked against that sample once more before it starts to refuse.
            clean = benign and self.standing(state, now, pending["surface"]) == "clean"
            questioned = not clean
            with self._lock:        # a dispute reads a rule's record and writes it back
                for rule_id in pending["observed"]:
                    if clean:
                        self.dispute(rule_id, pending["principal"])
                    else:
                        self.store.bump_antibody(rule_id, hostile=None)
        # A sample of normal traffic remembers who sent it. One from a client in good standing is strong
        # evidence; one from an unknown address may be the first request of an attack that nothing
        # recognises yet, so it counts for less, and it is removed if that client is later suspected.
        if benign and not questioned:
            self._keep_sample(pending, event_id, state, now, size)

    def _keep_sample(self, pending: dict[str, Any], event_id: str, state: dict[str, Any] | None, now: float,
                     size: int | None = None) -> None:
        """Offer a request nothing was noted about to the sample of normal traffic."""
        learning = self.config["learning"]
        if not learning["enabled"] or random.random() > learning["corpus_sample"]:
            return
        window = float(learning["normal_window_seconds"])
        drawn = self._draw_sample(pending["surface"], now, learning) if window > 0 else (1, False)
        if drawn is None:
            return
        if state is None:
            state = self._load(pending["principal"], now)
        payload = pending["payload"] or self._payload(pending["parts"], pending["respelled"])
        if size is not None:
            payload = '%s, "answer": %d}' % (payload[:-1], size)
        seen, full = self.store.add_corpus(
            pending["surface"], payload, learning["corpus_size"],
            principal=pending["principal"], event=event_id,
            vouched=self.standing(state, now, pending["surface"]) == "clean",
            per_principal=int(learning["corpus_per_client"]), ts=now, window=window,
            windows=int(learning["corpus_windows"]), seen=drawn[0], chosen=drawn[1])
        if window > 0:
            with self._memo:
                slot = self._reservoirs.get(pending["surface"])
                if slot is not None and slot[0] == int(now // window):
                    slot[1], slot[2], slot[3] = seen, full, now

    def _draw_sample(self, surface: str, now: float, learning: dict[str, Any]) -> tuple[int, bool] | None:
        """Decide whether a request goes to the sample of normal traffic, without asking the store.

        The store keeps an even sample per window of time: while a window has room every request is
        kept, and after that a request replaces a kept one with a probability that falls as the window
        sees more (``Store.add_corpus``). The second case is nearly every request on a busy site, and
        nearly every one of them is not drawn. That draw is made here, with the count the store gave
        last, and only a request that is drawn goes to the store. Returns None for a request that is not
        kept, otherwise how many requests the call stands for and whether the draw has been made.
        """
        window = float(learning["normal_window_seconds"])
        cap = max(1, int(learning["corpus_size"]) // max(1, int(learning["corpus_windows"])))
        current = int(now // window)
        with self._memo:
            slot = self._reservoirs.get(surface)
            if slot is None or slot[0] != current:
                slot = self._reservoirs[surface] = [current, 0, False, now, 0]
            slot[4] += 1
            # Samples are also removed (a client that becomes suspect takes its own with it), so a full
            # window is looked at again now and then.
            if not slot[2] or now - slot[3] >= 5.0:
                waiting, slot[4] = slot[4], 0
                return waiting, False
            if random.random() < cap / max(slot[1] + slot[4], cap):
                waiting, slot[4] = slot[4], 0
                return waiting, True
            if slot[4] < 256:
                return None
            waiting, slot[4] = slot[4], 0
        slot[1] = self.store.count_corpus(surface, now, window, waiting, int(learning["corpus_windows"]))
        return None

    # ── requests an edge passed without asking ────────────
    def note_passed(self, principal: str, count: int, first: float | None = None) -> None:
        """``count`` requests of this client were passed by an edge that had no reason to ask about them.

        They are part of the client's history, as they would be had the engine seen them, and of
        nothing else. ``first`` is when the earliest of them arrived.
        """
        if count <= 0:
            return
        now = self.clock()
        with self._lock:
            with self.store.batch():
                known = self.store.principal(principal)["first_seen"]
                state = self._load(principal, now)
                if not known and first and first < now:
                    state["first_seen"] = first
                state["hits"] += count
                state["updated"] = now
                self.store.save_principal(state)

    def sample_passed(self, event: Event) -> bool:
        """Judge again a request an edge passed. True if it should not have been.

        Only the rules are asked, not the client's rate or stage: the sample arrives later and in
        batches, and the edge has done the counting. A request that a rule does match is judged in
        full, as if it had just arrived, so that what follows from it still follows. Any other is a
        candidate for the sample of normal traffic.
        """
        now = self.clock()
        self._refresh(now)
        trial = self._decide(event, now, [self._blank(p) for p in event.principals], dry=True)
        if trial.reasons or trial.observed:
            decision = self._judge(event, now)
            if not decision.reasons and decision.stage == "normal":     # type: ignore[union-attr]
                self.feedback(event.id, ok=True)
            return True
        state = self._load(event.principals[0], now)
        if self.stage_of(state, now) != "normal":
            # It was passed before the edge heard that this client is under suspicion. Everything such
            # a client sends is recorded, and none of it is a sample of normal traffic.
            self._judge(event, now)
            return False
        parts = (event.surface, event.kind, event.principals, stored_view(event.view))
        self._keep_sample({"surface": event.surface, "principal": event.principals[0], "payload": None,
                           "parts": parts, "respelled": event.respelled}, event.id, state, now)
        return False

    # ── decisions made outside the request path ───────────
    def escalate(self, principal: str, *, stage: str, seconds: float | None = None, reason: str = "",
                 source: str = "operator", judged: bool = True) -> dict[str, Any]:
        """Tighten a principal's stage. Used by the AI defender, sensors and operators.

        ``judged`` says that somebody found this client hostile. What learns without a model takes the
        requests of such a client for attacks, and none of them is a sample of normal traffic any more.
        """
        if stage not in ("watch", "quarantine", "blocked"):
            raise ValueError(f"cannot escalate to {stage!r}")
        now = self.clock()
        stages = self.config["stages"]
        with self._lock:
            state = self._load(principal, now)
            before = self.stage_of(state, now)
            if stage == "blocked":
                ttl = min(stages["block_max_seconds"], seconds or stages["block_seconds"])
                state["blocked_until"] = max(state["blocked_until"], now + ttl)
                state["offenses"] += 1
                state["danger"] = max(state["danger"], float(stages["quarantine"]))
            else:
                state["danger"] = max(state["danger"], float(stages[stage]) + 1.0)
            state["labels"]["escalated"] = now
            if judged:
                state["labels"]["_strong"] = now       # a person or the defender judged this client
            state["labels"].pop("_soft", None)
            state["updated"] = now
            state["incident_ts"] = max(state.get("incident_ts", 0.0), now)
            self._hold(state, stage, now)
            self.store.save_principal(state)
            self.store.take_corpus(principal, state.get("incident", ""), drop=judged)
            after = self.stage_of(state, now)
            if after == "blocked":
                self._remember_blocked([state], now)
        if STAGES.index(after) > STAGES.index(before):
            self._note_escalation(now)
        notify.emit(self.home, "escalate", {"principal": principal, "stage": after, "by": source, "why": reason,
                                            **({} if judged else {"judged": False})})
        return {"principal": principal, "before": before, "after": after}

    def open_case(self, principal: str, rows: list[dict[str, Any]], *, reason: str, source: str) -> str:
        """Open an incident from requests that nothing objected to when they were judged. Returns its id.

        Returns "" for a client whose requests go to an incident by now: a rule may have caught it while the
        model was reading. That incident already has what the client got through before (``Store.passed_before``).

        Being unusual is no verdict. The requests are there for the investigation, and until it finds the
        client hostile nothing else may learn from them that they are an attack.
        """
        with self._lock, self.store.atomic():
            now = self.clock()
            state = self._load(principal, now)
            if self.under_investigation(state, now):
                return ""
            incident = state["incident"] = "inc_" + uuid.uuid4().hex[:10]
            state["incident_ts"] = state["updated"] = now
            state["labels"]["_case"] = [incident, state["danger"]]
            self.store.save_principal(state)
            for row in rows:
                self.store.add_event(**{k: row[k] for k in ("id", "ts", "surface", "kind", "principal", "payload")}, action="allow", danger=0.0,
                                     rules=[*row["rules"], "patrol.unusual"], stage="watch", flagged=True, drill=False, incident=incident)
                if row.get("outcome"):      # the record is written anew
                    self.store.set_outcome(row["id"], row["outcome"])
                self.store.touch_incident(id=incident, principal=principal, surface=row["surface"], ts=row["ts"], danger=0.0,
                                          stage="watch", rules=["patrol.unusual"])
        self.escalate(principal, stage="watch", reason=reason, source=source, judged=False)
        return incident

    def close_case(self, principal: str, incident: str) -> bool:
        """Take back what ``open_case`` did to a client, because the investigation found it harmless.

        That is no way to talk the defender into loosening anything. It works only if nothing but patrol had a
        question about the client, and it leaves the client where it was before patrol asked.
        """
        with self._lock, self.store.atomic():
            now = self.clock()
            state, record = self._load(principal, now), self.store.incident(incident)
            opened, before = state["labels"].get("_case") or ("", 0.0)
            if not record or opened != incident or state["incident"] != incident or set(record["rules"]) != {"patrol.unusual"} \
                    or "_strong" in state["labels"]:
                return False
            for label in ("_case", "_hold_watch"):
                state["labels"].pop(label, None)
            state["labels"]["_soft"] = incident         # as for an incident that only a learned rule asked for
            state["danger"] = min(state["danger"], float(before))
            self.store.save_principal(state)
            self.store.unflag(incident)
        notify.emit(self.home, "case-closed", {"principal": principal, "incident": incident})
        return True

    def release(self, principal: str, *, source: str = "operator") -> bool:
        """Clear a principal's state. Loosening is an operator action, never the defender's."""
        notify.emit(self.home, "release", {"principal": principal, "by": source})
        with self._memo:
            self._blocked.pop(principal, None)
            self._uncounted.pop(principal, None)
        return self.store.reset_principal(principal)

    def flag_tool_output(self, session: str, evidence=(), *, signals=(), instruction=True) -> None:
        """Keep scoped, bounded evidence on a session which previously took in untrusted data."""
        with self._lock, self.store.atomic():
            state = self.store.principal("session:" + session)
            if "untrusted_input" in state["labels"]:
                if instruction:
                    state["labels"]["instruction_like"] = self.clock()
                if signals:
                    from .innate import extractors
                    extractors.remember(state["labels"], signals, self.clock())
                if evidence:
                    from .innate import effects
                    effects.remember(state["labels"], evidence, self.clock())
                self.store.save_principal(state)

    def add_danger(self, principal: str, danger: float, why: str = "") -> str:
        """Add danger from a signal that did not come through evaluate (for example a host log line)."""
        now = self.clock()
        stages = self.config["stages"]
        with self._lock:
            state = self._load(principal, now)
            state["danger"] += danger
            state["updated"] = now
            if state["danger"] >= stages["blocked"] and state["blocked_until"] <= now:
                state["offenses"] += 1
                state["blocked_until"] = now + min(stages["block_max_seconds"],
                                                   stages["block_seconds"] * 2 ** (state["offenses"] - 1))
                state["danger"] = float(stages["quarantine"])
            reached = self.stage_of(state, now)
            if reached != "normal":
                self._hold(state, reached, now)
            self.store.save_principal(state)
            if reached == "blocked":
                self._remember_blocked([state], now)
            return reached

    def status(self) -> dict[str, Any]:
        now = self.clock()
        counts = {stage: 0 for stage in STAGES}
        for state in self.store.principals(limit=500):
            state["danger"] *= 0.5 ** (max(0.0, now - state["updated"]) / self.config["stages"]["half_life_seconds"])
            counts[self.stage_of(state, now)] += 1
        antibodies: dict[str, int] = {}
        for record in self.store.antibodies():
            antibodies[record["state"]] = antibodies.get(record["state"], 0) + 1
        return {"mode": self.config.get("mode", "enforce"), "fever": self.fever(now), "principals": counts,
                "antibodies": antibodies, "rules": len(self._rules),
                "flagged_events": self.store.count_events(flagged=1, drill=0)}
