"""The AI defender: an always-on agent built from short runs.

    inbox  ->  one worker  ->  tools (gated)  ->  outbox

Each run starts from one inbox event, does a bounded amount of work, records
what it concluded and ends. Between runs nothing is "thinking"; the reflex
layer keeps enforcing. If no model is connected, or every model fails, the
worker falls back to model-free rule synthesis so the immune cycle keeps
turning in a reduced form.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from .. import dreaming, experience, fleet, knowledge, lessons, notify, owners, project, sources, weak_spots, work
from ..engine import Engine
from ..immune import lifecycle, synthesize, unnoticed
from ..immune.verify import _view as stored, capability, example_view
from ..memory import fingerprint, prune as prune_memory, record as record_memory
from ..rules import CAPABILITY_FIELDS, Rule
from . import authors, prompts
from .inbox import Inbox
from .providers import ProviderError, Roster, extract_json, extract_tool_call
from .tools import Toolbox, describe_event, largest_answers, wrap

DEFAULTS = {
    "enabled": True,
    "max_steps": 10,
    "step_timeout_seconds": 180,
    "run_timeout_seconds": 600,
    "settle_seconds": 3,        # wait this long after an incident opens, so the first look sees more than one event
    "regrowth_events": 10,      # look again after this many new events
    "daily_runs": None,         # a ceiling on model-backed runs per day, for an operator who wants one
    "reserve": 0.5,             # where there is a ceiling: the share of it that work nobody waits for leaves to attacks
    # "arena": once a day the guard spars with a simulated attacker on a private copy of its rules.
    "timers": {"cycle": 60, "patrol": 900, "sensors": 60, "drill": 21600, "feed": 3600,
               "arena": 86400, "dream": 21600, "evolve": 21600},
}
MAX_REWRITES = 3           # of one rule, after that it stays under observation
UNREADABLE = "gave an unreadable answer"
SKIP_DIRS = project.SKIP | {"vendor", ".next", "target", ".tox", ".mypy_cache"}
PRIORITY = ("requirements", "pyproject", "package.json", "go.mod", "gemfile", "pom.xml", "dockerfile", "compose",
            "nginx", "route", "url", "view", "controller", "handler", "auth", "login", "admin", "upload", "config",
            "settings", "server", "app", "main", "mcp", "prompt")


def pack_files(root: Path, budget: int = 120_000, *, exclude=(), first=()) -> str:
    """Text of the files most likely to matter for a defensive review, for providers that cannot read files. ``first`` names
    files that come before all others."""
    scored: list[tuple[int, int, Path]] = []
    for path in project.files(root, SKIP_DIRS):
        try:
            full = path.resolve(strict=True)
            if not full.is_relative_to(root.resolve()) or any(full.is_relative_to(p) for p in exclude):
                continue
            stat = path.stat()
            if stat.st_nlink != 1:
                continue
            size = stat.st_size
        except OSError:
            continue
        if size == 0 or size > 60_000:
            continue
        name = path.name.lower()
        if project.private(name):
            continue
        rank = -1 if path.relative_to(root).as_posix() in first else next((i for i, key in enumerate(PRIORITY) if key in name), len(PRIORITY))
        scored.append((rank, size, path))
    parts, used = [], 0
    for _, size, path in sorted(scored):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if used + len(text) > budget:
            continue
        parts.append(f"=== {path.relative_to(root).as_posix()} ===\n{text}")
        used += len(text)
    return "\n\n".join(parts)


class Defender:
    def __init__(self, engine: Engine, roster: Roster | None = None, outbox: Any = None,
                 owner: str | None = None) -> None:
        self.engine = engine
        self.roster = roster if roster is not None else Roster(engine.config, store=engine.store)
        self.outbox = outbox
        self.inbox = Inbox(engine.store, engine.clock)
        self.settings = {**DEFAULTS, **(engine.config.get("defender") or {})}
        timers = dict(DEFAULTS["timers"])
        if (engine.config.get("control") or {}).get("enabled"):
            timers["control"] = 5
        if engine.store.get("adapter_registry"):
            timers["onboard"] = 60
        if any((engine.config.get("feeds") or {}).get(field)
               for field in ("nginx", "paths", "sboms", "installed_python", "vendor_files")):
            timers["feed"] = 300
        if "advisory_watch" in engine.config:
            timers["advisory-watch"] = 300
        elif any(isinstance(plan, dict) and isinstance(plan.get("response"), dict)
               and plan["response"].get("automatic") in ("scan", "prepare")
               for plan in (engine.config.get("updates") or {}).values()):
            timers["response"] = 300
        if any(isinstance(plan, dict) and plan.get("automatic") is True
               for plan in (engine.config.get("defense_reviews") or {}).values()):
            timers["defense-review"] = 300
        if engine.config.get("virtual_patches"):
            timers["virtual-patch"] = 60
        self.settings["timers"] = {**timers, **((engine.config.get("defender") or {}).get("timers") or {})}
        if lessons.settings(engine)["auto"]:
            timers["experience"] = 900
        if not dreaming.enabled(engine):
            self.settings["timers"]["dream"] = 0
        for statement in work.SCHEMA:
            engine.store._run(statement)
        self.owner = owner or f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self._author = ""
        self._objections: dict[str, str] = {}
        self._observed: dict[str, float] = {}       # since when a rule had observed when the reviewer held it back
        self._repair_due = self._study_due = self._survey_due = False
        self._matches: dict[tuple[str, str, str], list[str]] | None = None      # packages with a vulnerability, not looked at yet
        self._mending: threading.Thread | None = None
        self._counting = threading.Lock()
        self._studied: dict[str, Any] = {}
        self._beside: dict[str, Any] = {}           # what came of the other slow work, by the kind that asked for it

    # ── scheduling ────────────────────────────────────────
    def setup(self) -> None:
        """Register timers only. Recovery is part of acquiring the worker lease."""
        self.engine.store.put("defender_able", bool(self.roster))       # what a fleet's hub tells its nodes
        if "onboard" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'onboard'")
        if "control" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'control'")
        if "response" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'response'")
        if "advisory-watch" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'advisory-watch'")
        if "defense-review" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'defense-review'")
        if "experience" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'experience'")
        if "source" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'source'")
        if "virtual-patch" not in self.settings["timers"]:
            self.engine.store._run("DELETE FROM timers WHERE name = 'virtual-patch'")
        for name, every in self.settings["timers"].items():
            if every and every > 0:
                # The arena takes a second or two; it waits for its first full interval instead of
                # running right after start.
                first = float(every) if name == "arena" else min(float(every), 30.0)
                self.inbox.schedule(name, name, float(every), first_in=first)
            else:
                self.engine.store._run("DELETE FROM timers WHERE name = ? AND every > 0", (name,))

    def _verify_edge(self) -> None:
        """Compare an edge that judges by itself with this engine on the requests it wrote down."""
        from .. import edge
        try:
            edge.verify(self.engine, self.engine.home / edge.DIR_NAME / edge.SHADOW_NAME)
            edge.crossings(self.engine, self.engine.home / edge.DIR_NAME / edge.CROSSINGS_NAME)
        except Exception as exc:
            notify.emit(self.engine.home, "guard-failure", {"where": "edge-verify", "error": type(exc).__name__})

    def tick(self, max_items: int = 3) -> dict[str, Any]:
        """One pass of the worker. Safe to call from a timer thread or a cron job."""
        if not self.settings.get("enabled", True):
            return {"skipped": "defender disabled"}
        if not self.inbox.acquire(self.owner):
            return {"skipped": "another worker holds the inbox"}
        with self.inbox.heartbeat(self.owner):
            summary = self._drain(max_items)
        if self._slow():
            self.inbox.release(self.owner)      # so that another worker sees to what comes in meanwhile
            repair = self._repair_due
            result = self.mend()
            for handled in summary["handled"]:
                if handled["kind"] == "repair" and repair:
                    handled["result"] = result
                elif handled["kind"] == "experience":
                    handled["aside"] = self._studied
                elif handled["kind"] in self._beside:
                    handled["aside"] = self._beside[handled["kind"]]
        return summary

    def _slow(self) -> bool:
        return self._repair_due or self._study_due or self._survey_due or self._matches is not None

    def mend(self) -> dict[str, Any]:
        """Read code that changed, prepare new versions, learn, and draft the repairs that are due. That takes minutes to hours, so
        it runs beside the inbox and not in it."""
        repair, study = self._repair_due or not self._slow(), self._study_due
        survey, matches = self._survey_due, self._matches
        self._repair_due = self._study_due = self._survey_due = False
        self._matches, self._beside = None, {}
        result: dict[str, Any] = {}
        for kind, wanted, work in (("feed", matches is not None, lambda: self._raise(matches)), ("source", survey, lambda: sources.watch(self))):
            if wanted:
                try:
                    self._beside[kind] = work()
                except Exception as exc:
                    notify.emit(self.engine.home, "guard-failure", {"where": kind, "error": type(exc).__name__})
                    self._beside[kind] = {"error": f"{type(exc).__name__}: {exc}"}
        if study:
            self._studied = lessons.aside(self)
        if repair:
            try:
                result = weak_spots.repair(self)
            except Exception as exc:
                notify.emit(self.engine.home, "guard-failure", {"where": "repair", "error": type(exc).__name__})
                result = {"error": f"{type(exc).__name__}: {exc}"}
        return result

    def _drain(self, max_items: int) -> dict[str, Any]:
        summary: dict[str, Any] = {"fired": self.inbox.due(), "queued": self._queue_incidents(), "handled": []}
        self.engine.sync_policy()
        self._verify_edge()
        self._forward_alerts()
        self.pump()
        for _ in range(max_items):
            if not self.inbox.renew(self.owner):
                summary["skipped"] = "lease lost"
                break
            # An application with many old packages has hundreds of advisories. They wait for a day with room for them.
            # They wait as well for a model that cannot be reached right now.
            room = self.spare("advisory") and (not self.roster or bool(self.roster.usable("advisory")))
            row = self.inbox.claim(self.owner, hold="advisory") or (self.inbox.claim(self.owner) if room else None)
            if row is None:
                break
            try:
                result = self._handle(row["kind"], row["payload"])
                if not self.inbox.done(row["id"], result, attempt=row["attempts"]):
                    summary["skipped"] = "lease lost"
                    break
                summary["handled"].append({"kind": row["kind"], "result": result})
            except Exception as exc:  # a failing run must not stop the worker
                self.inbox.fail(row["id"], f"{type(exc).__name__}: {exc}", row["attempts"])
                summary["handled"].append({"kind": row["kind"], "error": f"{type(exc).__name__}: {exc}"})
        return summary

    def pump(self) -> None:
        if self.outbox is None:
            return
        if getattr(self.outbox, "store", None) is self.engine.store:
            self.outbox.pump(inbox=self.inbox)
        else:
            for resolved in self.outbox.pump():
                self.inbox.put("approval", resolved, source=f"approval:{resolved['id']}")

    def check_feeds(self, packages: list[dict[str, str]] | None = None, *, rules: bool = True,
                    immediate: bool = False) -> dict[str, Any]:
        from ..feeds import monitor, news
        from ..ops import versions
        pending: list[dict[str, Any]] = []
        also: dict[str, set[Any]] = {}

        def enqueue(advisory: dict[str, Any]) -> None:
            names = {advisory.get("id"), *(a for a in advisory.get("aliases") or [] if isinstance(a, str))}
            advisory = news.coordinates(advisory)
            if not {"id", "ecosystem", "package", "version"} <= advisory.keys():
                return
            pending.append(advisory)
            also[advisory["id"]] = names

        drafts = rules and "advisory_watch" not in self.engine.config
        def matched(found: dict[tuple[str, str, str], list[str]]) -> None:
            self._matches = found

        result = monitor.scan(self.engine, self.outbox, packages=packages, enqueue=enqueue if drafts else None,
                              flush=self.pump, matched=matched if packages is None and versions.on(self.engine) else None)
        # Deliver urgent notices before any model-backed investigation.
        self.pump()
        if not immediate:
            for advisory in self._worst(pending, also):
                key = [advisory[k] for k in ("id", "ecosystem", "package", "version")]
                self.inbox.put("advisory", advisory, source="advisory:" + hashlib.sha256(json.dumps(key).encode()).hexdigest())
        exposure = result.get("exposure", {})
        if (rules and exposure.get("matched_assets") and exposure.get("changed")
                and self.engine.config["learning"].get("asset_routes")
                and self.engine.config["learning"].get("contracts")
                and self.settings["timers"].get("evolve") and self.engine.config["learning"]["enabled"]
                and self.engine.config["learning"].get("strategy_search", True)):
            self.inbox.put("exposure", source=f"exposure:{int(self.engine.clock() // 300)}")
        if immediate and pending:
            result["investigations"] = [self.vaccinate(advisory) for advisory in pending]
        return result

    def _worst(self, advisories: list[dict[str, Any]], also: dict[str, set[Any]]) -> list[dict[str, Any]]:
        """The advisories that a model reads, the most severe first. Each vulnerability of a package once, whatever its names are and
        whichever version is in use: the temporary rule would be the same."""
        order, chosen = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 3, "MEDIUM": 3, "LOW": 4}, []
        for advisory in sorted(advisories, key=lambda a: order.get(a.get("severity", ""), 2)):
            names = {work.trait(advisory["ecosystem"], advisory["package"].lower(), name) for name in also[advisory["id"]]}
            if not work.known(self.engine, "advisory", names):
                chosen.append(advisory)
            work.remember(self.engine, "advisory", names)
        return chosen

    def _raise(self, matches: dict[tuple[str, str, str], list[str]]) -> dict[str, Any]:
        from ..ops import versions
        if fleet.left_to_hub(self.engine, "source"):
            return {"skipped": "the hub does this"}
        with work.alone(self.engine, "versions") as mine:
            return versions.prepare(self, matches) if mine else {"skipped": "somebody is at it already"}

    def serve(self, interval: float = 5.0, stop: threading.Event | None = None) -> None:
        stop = stop or threading.Event()
        configured = False
        delay = interval
        try:
            with self.inbox.heartbeat(self.owner):
                while not stop.is_set():
                    try:
                        if self.settings.get("enabled", True):
                            if configured:
                                configured = self.inbox.renew(self.owner)
                            elif self.inbox.acquire(self.owner, recovering=True):
                                self.setup()
                                configured = True
                            if configured:
                                self._drain(3)
                                if self._slow() and not (self._mending and self._mending.is_alive()):
                                    self._mending = threading.Thread(target=self.mend, name="immunity-repair", daemon=True)
                                    self._mending.start()
                        delay = interval
                    except (sqlite3.OperationalError, OSError) as exc:
                        # Do not spin on an unavailable database or lose the worker.
                        configured = False
                        delay = min(60.0, max(1.0, delay * 2))
                        try:
                            notify.emit(self.engine.home, "guard-failure", {
                                "where": "defender", "error": type(exc).__name__, "retry_seconds": delay})
                        except OSError:
                            pass
                    stop.wait(delay)
        finally:
            self.inbox.release(self.owner)

    def start_thread(self, interval: float = 5.0) -> threading.Event:
        stop = threading.Event()
        threading.Thread(target=self.serve, args=(interval, stop), name="immunity-defender", daemon=True).start()
        return stop

    def _queue_incidents(self) -> int:
        now = self.engine.clock()
        queued = 0
        if fleet.left_to_hub(self.engine, "incidents"):
            return 0        # the hub has the same incident, with what happened on the other machines
        for incident in self.engine.store.incidents(limit=30, pending=True):
            if incident["reviewed"] == 0 and now - incident["opened"] < self.settings["settle_seconds"]:
                continue
            if not work.unread(incident, self.settings["regrowth_events"]):
                continue
            source = f"incident:{incident['id']}:{incident['reviewed_events']}"
            if self.inbox.put("incident", {"incident": incident["id"]}, source=source):
                queued += 1
        return queued

    def _forward_alerts(self) -> None:
        """Hand new engine alerts to the outbox. The engine itself never does network I/O."""
        if self.outbox is None:
            return
        path = self.engine.home / "alerts.jsonl"
        if not path.is_file():
            return
        position = int(self.engine.store.get("alerts_position", 0))
        size = path.stat().st_size
        if size < position:
            position = 0
        if size == position:
            return
        with open(path, "r", encoding="utf-8") as handle:
            handle.seek(position)
            lines = handle.readlines()
            self.engine.store.put("alerts_position", handle.tell())
        for line in lines[-50:]:
            try:
                alert = json.loads(line)
            except ValueError:
                continue
            kind = alert.get("kind", "")
            if kind == "stage" and alert.get("stage") in ("quarantine", "blocked"):
                self.outbox.notify("stage", f"{alert.get('principal')} is now {alert.get('stage')}",
                                   severity="warning", incident=alert.get("incident", ""),
                                   untrusted=str(alert.get("why", "")), dedupe=f"stage:{alert.get('principal')}:{alert.get('stage')}")
            elif kind == "antibody" and alert.get("state") in ("active", "rejected"):
                self.outbox.notify("antibody", f"Antibody {alert.get('id')} is now {alert.get('state')}",
                                   str(alert.get("why", "")), severity="info", untrusted=str(alert.get("title", "")))
            elif kind in ("web-user-change", "web-retraining"):
                title = ("Review authenticated account changes with immunity web-users" if kind == "web-user-change"
                         else "Review the local training result with immunity web-profile")
                self.outbox.notify(kind, title, severity="warning", dedupe=f"{kind}:{int(self.engine.clock()//3600)}")
            elif kind in ("fever", "canary", "tool-drift", "tool-held", "guard-overload", "edge-missed", "edge-diverged"):
                self.outbox.notify(kind, f"Engine alert: {kind}", severity="critical" if kind == "canary" else "warning",
                                   untrusted=json.dumps({k: v for k, v in alert.items() if k not in ("ts", "kind")})[:600])

    def _handle(self, kind: str, payload: dict[str, Any]) -> Any:
        if kind=="review-question" and self.outbox is not None:
            from ..outbox import review
            result=review.process(self.outbox,payload["turn"],self)
            self.outbox.pump(inbox=self.inbox)
            return result
        if kind == "onboard":
            from ..onboarding.workflow import refresh
            if not self.engine.config["learning"]["enabled"]:
                return {"skipped": "learning disabled"}
            return {"registrations": refresh(self.engine, self.outbox)}
        if kind == "control":
            from ..control.service import central
            cfg = self.engine.config.get("control") or {}
            if not cfg.get("enabled"):
                return {"skipped": "control disabled"}
            return central(self.engine, cfg, self.outbox)
        if kind == "incident":
            from .. import outcomes
            result = self.investigate(payload["incident"])
            incident = self.engine.store.incident(payload["incident"])
            if incident:
                family = incident["surface"] if incident["surface"] in ("server", "agent", "host") else "unknown"
                elapsed = max(0, self.engine.clock() - incident["opened"])
                verdict = result.get("verdict")
                acted = any(isinstance(a, dict) and a.get("tool") in ("escalate", "add_decoy", "raise_fever")
                            for a in result.get("actions", []))
                review = ("failed" if "error" in result else "unreviewed" if verdict in (None, "unreviewed")
                          else "reviewed")
                with self.engine.store.atomic():
                    outcomes.record(self.engine, "runtime", "incident", incident["id"],
                                    {"failed": "failed", "unreviewed": "unknown", "reviewed": "ok"}[review],
                                    family=family, seconds=elapsed)
                    record_memory(self.engine, "incident", fingerprint(incident["id"]), review,
                                  surface=family, events=incident["events"], acted=acted)
                if acted:
                    outcomes.record(self.engine, "runtime", "action", incident["id"], "ok",
                                    family=family, seconds=elapsed)
            learning = self.engine.config["learning"]
            if (incident and incident["surface"] == "server" and learning["enabled"]
                    and learning.get("strategy_search", True) and self.settings["timers"].get("evolve")
                    and self.engine.store.principal(incident["principal"])["labels"].get("_strong")):
                # Coalesce bursts. A client cannot advance the classroom, choose
                # its examples or force a model call by triggering this job.
                self.inbox.put("adapt", source=f"adapt:{int(self.engine.clock() // 60)}")
            self._queue_repair()
            # What the guard went through waits while something is being investigated. This was the last of it.
            if lessons.settings(self.engine)["auto"] and lessons.settled(self.engine, self.engine.store.get(lessons.STATE, {})):
                self.inbox.put("experience", source=f"experience:{payload['incident']}:{int(self.engine.clock())}")
            return result
        if kind == "cycle":
            if any(isinstance(c, dict) and c.get("arena_response")
                   for c in self.engine.config["learning"].get("contracts", [])):
                from ..immune import arena_memory
                arena_memory.request_reviews(self.engine, self.outbox, urgent_only=True)
            self._objections = {}
            changed = lifecycle.cycle(self.engine, reviewer=self._promotion_reviewer())
            changed["corrected"] = self.correct()
            changed["refined"] = [new for old, why in self._objections.items() if (new := self.refine(old, why))]
            # A rewrite was replayed against everything that was sent while its predecessor observed. It goes back to the reviewer at once:
            # one word that a second model objects to would leave a page without the rest of the rule for another day.
            due = changed["corrected"] + changed["refined"]
            while due:
                self._objections = {}
                for one in due:
                    for what, ids in lifecycle.cycle(self.engine, reviewer=self._promotion_reviewer(), only=one).items():
                        changed[what] += [i for i in ids if i not in changed[what]]
                due = [new for old, why in self._objections.items() if (new := self.refine(old, why))]
                changed["refined"] += due
            weak_spots.review(self.engine)
            self._queue_repair()
            from .. import outcomes
            if self.engine.clock() >= self.engine.store.get("outcome_prune_at", 0):
                outcomes.prune(self.engine)
                prune_memory(self.engine)
                owners.prune(self.engine)
                work.prune(self.engine)
                knowledge.record(self.engine, knowledge.prune)
                if self.engine.store.get("knowledge_indexed") is None:
                    knowledge.record(self.engine, knowledge.reconcile)
                from ..immune import observer, web_users, workflows
                web_users.prune(self.engine)
                workflows.prune(self.engine)
                observer.prune(self.engine)
                self.engine.store.put("outcome_prune_at", self.engine.clock() + outcomes.DAY)
            self.engine.store.trim_events(int(self.engine.config["audit"]["max_events"]))
            self.inbox.trim()
            if self.engine.store.get("web_retraining"):
                from ..immune import web_watch
                web_watch.refresh(self.engine)
            if self.engine.store.get("workflow_watch"):
                from ..immune import workflows
                workflows.refresh(self.engine)
            if self.engine.store.get("observer_settings"):
                from ..immune import observer
                observer.refresh(self.engine, self.outbox)
            return changed
        if kind == "patrol":
            return self.patrol()
        if kind == "experience":
            return lessons.turn(self)
        if kind == "repair":
            self._repair_due = True
            return {"started": True}
        if kind == "source":
            self._survey_due = True
            return {"started": True}
        if kind == "advisory":
            from ..feeds.news import coordinates
            advisory = coordinates(payload)
            if not {"id", "ecosystem", "package", "version"} <= advisory.keys():
                return {"rules": [], "model": False}
            return self.vaccinate(advisory)
        if kind == "approval":
            return self.execute_approval(payload)
        if kind == "survey":
            return self.survey(Path(payload["path"]))
        if kind == "dream":
            if not self.settings["timers"].get("dream"):
                return {"skipped": "dream timer disabled"}
            snapshot = dreaming.run(self.engine)
            if "skipped" in snapshot:
                return snapshot
            return {"day": snapshot["day"], "focus": snapshot["focus"], "topics": sorted(snapshot["deep"]),
                    "withdrawn": snapshot["withdrawn"], "incomplete": snapshot["light"]["incomplete"]}
        if kind == "drill":
            from ..immune import drill
            return drill.run(self.engine)
        if kind == "arena":
            return self.spar()
        if kind == "invent":
            return self.invent(scheduled=True)
        if kind in ("evolve", "adapt", "exposure"):
            from ..immune import evolution
            if kind != "evolve" and not self.settings["timers"].get("evolve"):
                return {"skipped": "evolution disabled"}
            result = evolution.run(self.engine, outbox=self.outbox, reactive=kind == "adapt",
                                   advisory=kind == "exposure")
            if kind == "evolve" and "skipped" not in result:
                from ..immune import hypotheses
                review = hypotheses.run(self.engine)
                if review.get("updated"):
                    result = dict(result, hypotheses=review)
                if self._research_provider():
                    self.inbox.put("invent", source=f"invent:{int(self.engine.clock() // 21600)}")
            return result
        if kind == "feed":
            return self.check_feeds()
        if kind == "advisory-watch":
            from ..ops import watch
            return watch.run(self) if "advisory_watch" in self.engine.config else {"state": "disabled"}
        if kind == "response":
            if "advisory_watch" in self.engine.config:
                return {"state": "managed_by_watch"}
            from ..ops import response
            return response.run(self.engine, self.outbox, automated=True)
        if kind == "defense-review":
            from ..immune import adapt
            return adapt.run(self)
        if kind == "virtual-patch":
            from ..ops import virtual_patch
            return virtual_patch.tick(self)
        if kind == "sensors":
            from ..sensors.configured import run_configured
            return run_configured(self.engine)
        return {"ignored": kind}

    def _queue_repair(self) -> None:
        """A client showed a weakness and nobody has a repair in hand. Without a model there is nobody to draft one."""
        if fleet.left_to_hub(self.engine, "source"):
            return
        if not (self.engine.config["learning"]["enabled"] and self.roster):
            return
        if weak_spots.daily(self.engine) == 0 or weak_spots.source(self.engine) is None:
            weak_spots.announce(self)
        elif job := weak_spots.job(self.engine):
            self.inbox.put("repair", source=job)

    def _research_provider(self, manual=False):
        options = self.engine.config["learning"]
        roles = self.settings.get("roles") or {}
        if not (options.get("enabled") and options.get("authored", True)
                and options.get("strategy_search", True) and (manual or self.settings["timers"].get("evolve"))):
            return None
        gateway = self.roster.gateway
        names = (gateway.policy["routes"].get("research", []) if gateway.managed else
                 roles.get("research", ["openai", "anthropic"] if manual else []))
        if not isinstance(names, list) or not names or (not gateway.managed and any(n not in authors.NAMES for n in names)):
            return None
        configured = {p.name: p for p in self.roster.usable("research")}
        allowed = [authors.isolated(configured[k]) for k in dict.fromkeys(names) if k in configured]
        return [p for p in allowed if authors.ready(p)] or None

    def _research_budget(self):
        store = self.engine.store
        day = int(self.engine.clock() // 86400)
        said = self.engine.config["learning"].get("research_calls_per_day")
        maximum = float("inf") if said is None else int(said)       # the timer and one attempt per input pace the rest

        def reserve():
            with store.atomic():
                # Acquire the SQLite writer before reading either daily allowance.
                store._run("UPDATE kv SET value=value WHERE key='research_budget'")
                counts = store.get("research_budget", {})
                used = counts.get("calls", 0) if counts.get("day") == day else 0
                if used >= maximum or not self._spend():
                    raise ProviderError("research budget exhausted")
                store.put("research_budget", {"day": day, "calls": used + 1})

        counts = store.get("research_budget", {})
        used = counts.get("calls", 0) if counts.get("day") == day else 0
        return maximum - used, reserve

    def gap_author(self, *, scheduled=False, failover=False):
        """Use only explicitly routed, metered profiles. Never start a worker."""
        if not self.settings.get("enabled", True) or not self.roster.gateway.managed:
            raise ProviderError("configure a research route first")
        providers = self._research_provider(manual=not scheduled)
        available, reserve = self._research_budget()
        if not providers or available < 1:
            raise ProviderError("research unavailable")
        return authors.Route(providers[:3] if failover else providers[:1], reserve)

    def league(self, seed, rounds, count, *, remember, scheduled=False):
        """Pin each author to a distinct approved research profile, even on transport failure."""
        from ..immune import arena_league
        if type(count) is not int or not 0 <= count <= min(rounds, 3):
            return {"skipped": "choose 0..3 red models and at least one round per model"}
        routes = []
        reason = None
        if count:
            providers = {}
            for provider in self._research_provider() or ():
                providers.setdefault(self.roster.gateway.identity(provider.name), provider)
            available, reserve = self._research_budget()
            if len(providers) < count:
                reason = "too few distinct authorized research profiles"
            elif available < count:
                reason = "research budget exhausted"
            else:
                pool = list(providers.values())
                offset = seed % len(pool)
                routes = [authors.Route([p], reserve) for p in (pool[offset:] + pool[:offset])[:count]]
            if reason and not scheduled:
                return {"skipped": reason}
        return arena_league.practice(self.engine, seed, rounds, routes=routes, remember=remember, reason=reason)

    def invent(self, manual=False, *, scheduled=False, benchmark=False, study_id=None, signals=False,
               web=False, workflow=False, sensor=False):
        from ..immune import benchmarks, discovery, hyper, web_research, meaning, observer

        providers = self._research_provider(manual)
        if not providers:
            return {"skipped": "no authorized research provider or learning disabled"}
        available, reserve = self._research_budget()
        external = benchmark or study_id is not None or (scheduled and benchmarks.pending(self.engine))
        discover = signals or (scheduled and discovery.pending(self.engine))
        grammar = web or (scheduled and web_research.pending(self.engine))
        business = workflow or (scheduled and meaning.pending(self.engine))
        observe = sensor or (scheduled and observer.pending(self.engine))
        if available < (2 if not (external or discover or grammar or business or observe) and hyper.installed(self.engine).get("challenger") else 1):
            return {"skipped": "research budget exhausted"}
        if observe:
            return observer.write(self.engine, authors.Route(providers, reserve))
        if business:
            return meaning.write(self.engine, authors.Route(providers, reserve), only=study_id)
        if grammar:
            return web_research.write(self.engine, authors.Route(providers, reserve), only=study_id)
        if discover:
            return discovery.write(self.engine, authors.Route(providers, reserve), only=study_id)
        if external:
            return benchmarks.propose(self.engine, authors.Route(providers, reserve), only=study_id)
        return hyper.train(self.engine, authors.Route(providers, reserve), require_forecast=True)

    # ── budget ────────────────────────────────────────────
    def spare(self, role: str) -> bool:
        """Whether work that nobody waits for may call a model now. An attack may come at any time of the day, so where the operator
        allows only so much for a day, a share of it is kept for that. What finds no room today is done tomorrow."""
        share = self.settings.get("reserve")
        kept = float(share) if type(share) in (int, float) and 0 <= share <= 1 else float(DEFAULTS["reserve"])
        used, ceiling = self.engine.store.get("defender_runs", {}), self.settings.get("daily_runs")
        runs = used.get("runs", 0) / max(1, int(ceiling)) if ceiling is not None and used.get("day") == time.strftime("%Y-%m-%d") else 0.0
        return max(runs, self.roster.gateway.used(role)) < 1 - kept

    def _spend(self, runs: int = 1) -> bool:
        day = time.strftime("%Y-%m-%d")
        with self._counting:        # a repair spends beside the inbox
            used = self.engine.store.get("defender_runs", {})
            if used.get("day") != day:
                used = {"day": day, "runs": 0}
            ceiling = self.settings.get("daily_runs")
            if ceiling is not None and used["runs"] + runs > int(ceiling):
                return False
            used["runs"] += runs
            self.engine.store.put("defender_runs", used)
        return True

    # ── investigating an incident ─────────────────────────
    def spar(self) -> dict[str, Any]:
        """Idle-time practice: a simulated attacker against a private, in-memory copy of the current rules.

        No exercise is sent upstream. Optional problem designers see synthetic inputs only.
        Save results for status and the dashboard. The league replays the installed policy and
        retains training progress without publishing rules.
        """
        from ..immune import arena, arena_memory, evolution

        now = self.engine.clock()
        learning = self.engine.config["learning"]
        writer = None
        if learning["enabled"] and learning.get("strategy_search", True) and self.settings["timers"].get("evolve"):
            learned = self.engine.store.get("evolution", {})
            writer = evolution.Practice(learned.get("research", {}), self.engine.store.get("evolution_revoked", []),
                                        procedures=learned.get("methods"), blocked=self.engine.store.get("method_revoked", []),
                                        agent=self.engine.store.get("hyper"), withdrawn=self.engine.store.get("hyper_revoked"))
        result = arena.spar(generations=6, profile="typical", seed=int(now // 86400), source=self.engine, writer=writer)
        last = result["generations"][-1]
        summary = {"ts": now, "got_through_last_day": [last["escaped"], last["worked"]],
                   "strategy": writer.active if writer else "synthesis",
                   "extra_proposals": writer.proposed if writer else None,
                   "open_at_end": [result["open_at_end"], result["archive"]], "exam": result["exam"],
                   "open_examples": result["open_examples"][:5]}
        if "defenses" in result:
            summary["defenses"] = dict(result["defenses"],
                                       approvals=arena_memory.request_reviews(self.engine, self.outbox))
        if writer is not None and learning.get("authored", True):
            league = self.league(int(now // 86400), 6, learning.get("arena_red_models", 0),
                                 remember=True, scheduled=True)
            if "skipped" in league:
                summary["league_skipped"] = league["skipped"]
            else:
                summary["league"] = league["summary"]
        gaps = last["escaped"] or result["open_at_end"] or result["exam"][0] < result["exam"][1]
        with self.engine.store.atomic():
            self.engine.store.put("arena_last", summary)
            record_memory(self.engine, "arena", "simulation", "gaps" if gaps else "ok",
                          seed=int(now // 86400), exam=summary["exam"], remaining=summary["open_at_end"],
                          rounds=len(result["generations"]), strategy=summary["strategy"])
        if self.outbox is not None and gaps:
            self.outbox.notify("arena", "Practice run found gaps in coverage",
                               f"Final round missed {last['escaped']} of {last['worked']}. "
                               f"After learning, {result['open_at_end']} of {result['archive']} archived cases remain. "
                               f"Separate exam covered {result['exam'][0]} of {result['exam'][1]}.",
                               severity="info", dedupe=f"arena:{int(now // 86400)}")
        return summary

    def investigate(self, incident_id: str) -> dict[str, Any]:
        store = self.engine.store
        incident = store.incident(incident_id)
        if incident is None:
            return {"error": "no such incident"}
        judged = self._judged(incident)
        if again := self._known(incident, judged):
            return again
        if not self.roster.usable("investigate") or not self._spend():
            return self._without_model(incident, "No model is connected" if not self.roster else
                                       "No model is available right now")

        toolbox = Toolbox(self.engine, self.outbox, cross_check=self._cross_check, grants=self.roster.gateway.grant)
        opening = toolbox.call("get_incident", {"incident": incident_id})
        before = knowledge.investigation_version(self.engine, self.roster)
        reviews, sources = knowledge.recall(self.engine, incident, before.get("policy")) if before else ({}, [])
        if reviews:
            opening["past_human_reviews"] = reviews
            opening["review_scope"] = ("Different clients with matching rule IDs. Context only. "
                                       "Do not infer this incident's verdict or permission to act.")
        if incident["surface"] == "server" and (taught := experience.taught(self.engine)):
            opening["what_earlier_attacks_taught"] = wrap(taught, len(taught))
            opening["what_earlier_attacks_taught_note"] = (
                "The guide that this operator's services keep from the attacks they went through, for writing rules. It says what kinds of pages and "
                "parameters went wrong and in which variants. It knows nothing about this incident: judge that by its requests alone.")
        receipts = []
        steps: list[tuple[dict[str, Any], dict[str, Any]]] = []
        seen: Counter[str] = Counter()
        deadline = time.time() + float(self.settings["run_timeout_seconds"])
        bad_replies = 0
        ended = "reached the step limit"
        providers: list[str] = []

        for step in range(int(self.settings["max_steps"])):
            prompt = self._render(opening, steps, toolbox.spec(), step)
            try:
                reply = self.roster.ask("investigate", prompts.DEFENDER_SYSTEM, prompt,
                                        timeout=int(self.settings["step_timeout_seconds"]))
            except ProviderError as exc:
                ended = f"no model reply ({exc})"
                break
            if before:
                receipts.append([fingerprint([prompts.DEFENDER_SYSTEM, prompt]), fingerprint(reply.text)])
            self._author = reply.provider
            toolbox.author = reply.provider
            if reply.provider not in providers:
                providers.append(reply.provider)
            try:
                action = extract_tool_call(reply.text)
                name, args = str(action.get("tool", "")), action.get("args") or {}
                if not name:
                    raise ProviderError("no tool named")
            except ProviderError:
                bad_replies += 1
                if bad_replies > 2:
                    ended = "the model did not reply in the required format"
                    break
                steps.append(({"tool": "(unreadable reply)"},
                              {"error": "Reply with exactly one JSON object containing 'tool' and 'args'."}))
                continue
            key = name + json.dumps(args, sort_keys=True, default=str)
            seen[key] += 1
            if seen[key] >= 3:
                ended = "the model repeated the same call"
                break
            result = toolbox.call(name, args)
            steps.append(({"thought": str(action.get("thought", ""))[:400], "tool": name, "args": args}, result))
            if toolbox.finished is not None:
                ended = "finished"
                break
            if time.time() > deadline:
                ended = "ran out of time"
                break

        # A run that ends while the model corrects a detail of its conclusion has a conclusion.
        toolbox.finished = toolbox.finished or toolbox.concluded
        verdict = toolbox.finished or {
            "verdict": "suspicious", "confidence": 0.3,
            "summary": f"The run ended before a conclusion ({ended}). Actions already taken stay in place.",
        }
        if verdict["verdict"] != "benign":
            self._unreported(toolbox.actions)
        store.review_incident(incident_id, verdict=verdict["verdict"], summary=verdict["summary"],
                              actions=toolbox.actions, reviewed_events=incident["events"])
        if toolbox.finished and verdict["verdict"] == "benign":
            self.engine.close_case(incident["principal"], incident_id)
        elif toolbox.finished and verdict["verdict"] == "attack":
            store.drop_corpus(principals=[incident["principal"]])
        family = [self.roster.gateway.identity(name) for name in providers]
        if toolbox.finished:
            self._remember(incident_id, judged, [a["id"] for a in toolbox.actions if a["tool"] == "propose_antibody"])
            from ..immune import label_review
            label_review.capture(self.engine, incident, verdict, family)
        if before:
            knowledge.record(self.engine, knowledge.incident, incident,
                             verdict["verdict"] if toolbox.finished else "unreviewed", family,
                             receipts, before, sources)
        notify.emit(self.engine.home, "verdict", {"incident": incident_id, "principal": incident["principal"],
                                                  **verdict, "actions": len(toolbox.actions), "by": providers})
        if (self.outbox is not None and (verdict["verdict"] == "attack" or toolbox.actions)
                and self.roster.gateway.grant(self._author, "notify")):
            lines = [f"{a['tool']}: " + ", ".join(f"{k}={v}" for k, v in a.items() if k != "tool" and v is not None)
                     for a in toolbox.actions]
            self.outbox.notify("verdict", f"{verdict['verdict'].capitalize()} from {incident['principal']}",
                               "Actions: " + ("; ".join(lines) if lines else "none"),
                               severity="warning" if verdict["verdict"] == "attack" else "info",
                               incident=incident_id, untrusted=verdict["summary"],
                               fields={"confidence": verdict["confidence"], "model": ", ".join(providers)})
        return {"incident": incident_id, **verdict, "actions": toolbox.actions, "steps": len(steps),
                "ended": ended, "models": providers}

    def _judged(self, incident: dict[str, Any]) -> list[dict[str, Any]]:
        """What an investigator of this incident gets to read about it."""
        store = self.engine.store
        rows = store.incident_events(incident["id"], limit=200)
        return rows + (store.passed_before(incident["id"], incident["principal"], incident["updated"]) if incident["surface"] == "server" else [])

    def _remember(self, incident_id: str, rows: list[dict[str, Any]], rules: list[str]) -> None:
        """Put on record what a verdict was about."""
        store, sent = self.engine.store, work.evidence(rows, whose="other")
        work.remember(self.engine, "incident", work.evidence(rows), incident_id)
        work.remember(self.engine, "incident whole", [work.trait(sorted(sent))], incident_id)
        written = [Rule.from_dict({**record["rule"], "id": record["id"]}) for record in map(store.antibody, rules) if record]
        # What the attack was, and not just what the client also did: a rule says so, or bait that nobody else asks for.
        core = [row for row in rows if row["action"] == "decoy" or any(rule.matches(stored(row["payload"])) for rule in written)]
        work.remember(self.engine, "attack", work.evidence(core), incident_id)

    def _known(self, incident: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        """The verdict that is on record for exactly this, so that nobody pays for it again.

        It is the same work if the client has done nothing since its verdict that was not in front of the model then. It is also
        the same if a client that nobody knows sends what another one was found to attack with: all that the other one sent, or
        a part of it that holds the attack itself. Anything else is new, however similar."""
        store = self.engine.store
        if not rows or not self.roster or any(row["drill"] for row in rows):
            return None         # an operator who has turned the models off does not want their verdicts either
        if incident["reviewed"] and incident["verdict"] in ("attack", "suspicious", "benign"):
            if incident["id"] in work.covering(self.engine, "incident", work.evidence(rows, whose="same" if incident["verdict"] == "attack" else "exact")):
                store.review_incident(incident["id"], verdict=incident["verdict"], summary=incident["summary"], actions=incident["actions"],
                                      reviewed_events=incident["events"])
                return {"incident": incident["id"], "verdict": incident["verdict"], "summary": incident["summary"], "actions": [], "model": False,
                        "same_as": incident["id"]}
        if incident["surface"] != "server" or self.engine.known_client(incident["principal"]):
            return None
        traits = work.evidence(rows, whose="other")
        refs = work.covering(self.engine, "incident whole", [work.trait(sorted(traits))])
        if work.known(self.engine, "attack", traits):
            refs += work.covering(self.engine, "incident", traits)
        for ref in refs:
            other = store.incident(ref)
            if ref == incident["id"] or not other or other["verdict"] != "attack":
                continue
            if store._all("SELECT 1 FROM case_opinions WHERE incident = ? AND human NOT IN ('', 'attack')", (ref,)):
                continue        # a person has said that it was none
            done = [a for a in other["actions"] if isinstance(a, dict) and a.get("tool") == "escalate" and a.get("principal") == other["principal"]]
            taken = []
            may = any(self.roster.gateway.grant(p.name, "contain") for p in self.roster.for_role("investigate"))
            for action in done[-1:] if may else ():
                minutes = action.get("minutes")
                result = self.engine.escalate(incident["principal"], stage=action["stage"], seconds=float(minutes or 60) * 60,
                                              reason=f"sent the same requests as {ref}", source="defender")
                taken = [{"tool": "escalate", "principal": incident["principal"], "stage": result["after"], "minutes": minutes, "reason": f"same as {ref}"}]
            summary = f"The same requests as in {ref}, which was found to be an attack. {other['summary']}"[:1200]
            store.review_incident(incident["id"], verdict="attack", summary=summary, actions=taken, reviewed_events=incident["events"])
            store.drop_corpus(principals=[incident["principal"]])
            self._remember(incident["id"], rows, [])
            for spot in weak_spots.listing(self.engine):        # it still gives way, and whoever repairs it should know
                through = [r for r in rows if unnoticed.arrived(r) and capability(json.loads(r["payload"]).get("view", {})) == spot["page"]]
                if through:
                    weak_spots.report(self.engine, through, kind=spot["kind"], title=spot["title"], why=spot["why"], by=str(spot.get("by", "")))
            if self.outbox is not None:
                self.outbox.notify("verdict", f"Attack from {incident['principal']}", f"The same requests as in {ref}. Nobody had to look again.",
                                   severity="info", incident=incident["id"], dedupe=f"same-as:{ref}")
            return {"incident": incident["id"], "verdict": "attack", "summary": summary, "actions": taken, "model": False, "same_as": ref}
        return None

    def _unreported(self, actions: list[dict[str, Any]]) -> None:
        """A rule written from requests that got through names a weakness, also when the run ended before it was reported."""
        store = self.engine.store
        known = {s["page"] for s in weak_spots.listing(self.engine)}
        for record in [store.antibody(a["id"]) for a in actions if a["tool"] == "propose_antibody"]:
            rows = [row for row in map(store.event, record["evidence"] if record else []) if row and unnoticed.arrived(row)
                    and capability(json.loads(row["payload"]).get("view", {})) not in known]
            if rows:
                weak_spots.report(self.engine, rows, kind="other", title=str(record["rule"].get("title", "")), why=record["note"],
                                  by=str(record["rule"].get("_author", "")))

    def _without_model(self, incident: dict[str, Any], why: str) -> dict[str, Any]:
        proposed = synthesize.synthesize(self.engine, incident["surface"])
        accepted = [p["id"] for p in proposed if p["accepted"]]
        summary = f"{why}, so nobody has judged this incident. Model-free synthesis proposed {len(accepted)} rule(s)."
        self.engine.store.review_incident(incident["id"], verdict="unreviewed", summary=summary,
                                          actions=[{"tool": "synthesize", "id": a} for a in accepted],
                                          reviewed_events=incident["events"])
        knowledge.record(self.engine, knowledge.incident, incident, "unreviewed", [], [], {}, [])
        return {"incident": incident["id"], "verdict": "unreviewed", "summary": summary, "actions": accepted}

    @staticmethod
    def _render(opening: dict[str, Any], steps: list[tuple[dict[str, Any], dict[str, Any]]], spec: str,
                step: int) -> str:
        parts = [prompts.tool_message(spec), "",
                 "An incident needs your judgement. This is what the engine recorded:",
                 json.dumps(opening, ensure_ascii=False, indent=1)]
        if steps:
            parts.append("\nYour calls so far and their results:")
            start = max(0, len(steps) - 6)
            if start:
                parts.append("(earlier calls: " + ", ".join(s[0].get("tool", "?") for s in steps[:start]) + ")")
            for action, result in steps[start:]:
                parts.append("CALL " + json.dumps(action, ensure_ascii=False, default=str)[:1500])
                parts.append("RESULT " + json.dumps(result, ensure_ascii=False, default=str)[:6000])
        parts.append(f"\nThis is step {step + 1}. Reply with one JSON object naming the next tool.")
        return "\n".join(parts)

    # ── second opinions ───────────────────────────────────
    def _cross_check(self, description: str) -> tuple[bool | None, str]:
        reply = self.roster.second_opinion(prompts.REVIEW_SYSTEM, description, exclude=self._author,
                                           timeout=int(self.settings["step_timeout_seconds"]))
        if reply is None:
            return None, "only one model is connected"
        try:
            answer = extract_json(reply.text)
        except ProviderError:
            return False, f"{reply.provider} {UNREADABLE}"
        return answer.get("agree") is True, f"{reply.provider}: {str(answer.get('why', ''))[:500]}"

    def _promotion_reviewer(self):
        review = (bool(self.roster.gateway.policy["routes"].get("review")) if self.roster.gateway.managed
                  else len(self.roster.providers) >= 2)
        return self.review_promotion if review else None

    def review_promotion(self, record: dict[str, Any]) -> tuple[bool | None, str]:
        """Second model's view before an observing antibody starts blocking. None when there was no answer."""
        store = self.engine.store
        review_rule = {k: v for k, v in record["rule"].items() if not k.startswith(("_arena_", "_review_"))}
        description = (
            "Promote this learned rule from observing to blocking.\n"
            f"Rule: {json.dumps(review_rule, ensure_ascii=False)}\n{prompts.RULE_READING}"
            f"While observing it matched {record['hostile_matches']} hostile and {record['benign_matches']} normal "
            "requests.\n"
        )
        if record["rule"].get("_contract") or "_arena_response" in record["rule"]:
            samples = [describe_event(row) for row in map(store.event, record["evidence"][:5]) if row]
            description += f"Sample of the attack events it was written from: {json.dumps(samples, ensure_ascii=False)}"
        else:
            description += self._learned(record) if record["evidence"] else self._sightings(record)
        self._author = record["rule"].get("_author", "")
        agreed, why = self._cross_check(description)
        if agreed is None:
            return None, "review unavailable"
        if not agreed and why.endswith(UNREADABLE):
            return None, why
        if not agreed:
            self._objections[record["id"]] = why
            self._observed[record["id"]] = record["observe_started"]
        return agreed, why

    def correct(self) -> list[str]:
        """Have rules in force rewritten that several people with a clean history keep running into. Returns the new ones.

        Such a rule lets these people through and still refuses the next newcomer who does the same. One of them may be an intruder
        with patience. So it is their requests that count, which a model reads, and the rewrite has to pass a second one."""
        out, store, learning = [], self.engine.store, self.engine.config["learning"]
        if not learning["enabled"] or not self.roster.usable("investigate") or self._promotion_reviewer() is None:
            return out
        waiting = {record["rule"].get("_replaces") for record in store.antibodies(states=("observing",))}
        for record in store.antibodies(states=("active",)):
            rule = record["rule"]
            if record["origin"] not in ("survey", "defender") or record["id"] in waiting or not record["benign_matches"] or rule.get("_contract") or "_arena_response" in rule:
                continue
            met = store.sightings(record["id"], max(record["created"], float(rule.get("_corrected", 0))), 40, "spared")
            people = {row["principal"] for row in met}
            if len(people) < max(2, int(learning["clean_quorum"])):
                continue
            with store.atomic():
                latest = store.antibody(record["id"])
                if not latest or latest["state"] != "active":
                    continue
                latest["rule"]["_corrected"] = self.engine.clock()      # only what is sent from now on asks again
                store.save_antibody(latest)
            if new := self._reword(record, "The rule is in force. Since then %d people with a clean history have sent %d requests that it matches. They were let through, "
                                   "but newcomers who send the same are refused." % (len(people), len(met)), met):
                out.append(new)
        return out

    def refine(self, antibody_id: str, objection: str) -> str:
        """Rewrite a rule the reviewer held back, from the objection and the requests it has met.

        A rule written before any attack has to guess what one looks like, and one written from an attack can still
        catch ordinary text. Both are often a little too wide. The rewrite is a new rule from recorded requests: it passes every check again, also
        against what was sent while the first version observed, and is reviewed again. The first version is withdrawn only when the rewrite is
        accepted. Returns the new rule's id, or "".

        It keeps the origin. It is still about a weakness of this application, which is not for a vaccine pack,
        and it refuses nobody before the second model has agreed (``learning.contain_while_observing``).
        """
        store = self.engine.store
        record = store.antibody(antibody_id)
        if (not record or record["state"] != "observing" or record["origin"] not in ("survey", "defender")
                or record["rule"].get("_contract") or "_arena_response" in record["rule"]
                or int(record["rule"].get("_rewrites", 0)) >= MAX_REWRITES or not self.engine.config["learning"]["enabled"] or not self.roster.usable("investigate")):
            return ""
        if record["rule"].get("_foreseen"):
            return self._reword(record, objection)
        rows = [row for row in map(store.event, record["evidence"][:40]) if row] or store.sightings(antibody_id, record["created"], 40)
        if not rows or not self._spend():
            return ""
        rule = {k: v for k, v in record["rule"].items() if k in ("title", "surface", "match", "action", "danger")}
        try:
            reply = self.roster.ask("investigate", prompts.REFINE_SYSTEM, json.dumps(
                {"rule": rule, "guards": self._weakness(record), "objection": objection, "requests_it_matched": [describe_event(r) for r in rows],
                 "ordinary_requests_to_this_page": [wrap(u, 200) for u in self._ordinary(record)], "ordinary_requests": [wrap(json.dumps(k["example"], ensure_ascii=False), 300)
                                       for k in store.keeps(record["surface"])][:40]}, ensure_ascii=False, indent=1),
                                    timeout=int(self.settings["step_timeout_seconds"]))
            answer = extract_json(reply.text)
        except ProviderError:
            return ""
        known = {row["id"] for row in rows}
        attacks = [e for e in answer.get("attacks") or [] if isinstance(e, str) and e in known] \
            if isinstance(answer.get("attacks"), list) else []
        if not attacks or not isinstance(answer.get("rule"), dict) or not self.roster.gateway.grant(reply.provider, "propose"):
            return ""
        better = {**answer["rule"], "title": rule["title"], "surface": record["surface"]}
        outcome = lifecycle.propose(self.engine, better, origin=record["origin"], rewrites=int(record["rule"].get("_rewrites", 0)) + 1, evidence=attacks, author=reply.provider,
                                    observed_since=self._observed.pop(antibody_id, 0.0), replaces=str(record["rule"].get("_replaces", "")),
                                    note=f"rewritten from {antibody_id} after review: {objection}"[:300])
        if outcome["accepted"] and outcome["id"] != antibody_id and lifecycle.supersede(self.engine, antibody_id, outcome["id"]):
            return outcome["id"]
        return ""

    def _reword(self, record: dict[str, Any], objection: str, spared: list[dict[str, Any]] | None = None) -> str:
        """Rewrite a rule that was written ahead of any attack from the objection alone, or one in force from the ordinary requests it meets.

        Waiting for a match would mean waiting for the first attack, and the objection usually names what is wrong."""
        store = self.engine.store
        if not self._spend():
            return ""
        rule = {k: v for k, v in record["rule"].items() if k in ("title", "surface", "match", "action", "danger")}
        met = spared[:12] if spared else store.sightings(record["id"], record["created"], 12)
        try:
            reply = self.roster.ask("investigate", prompts.REWORD_SYSTEM, json.dumps(
                {"rule": rule, "guards": self._weakness(record), "objection": objection, "requests_it_matched": [describe_event(r) for r in met],
                 "ordinary_requests_to_this_page": [wrap(u, 200) for u in self._ordinary(record, 30)]}, ensure_ascii=False, indent=1),
                                    timeout=int(self.settings["step_timeout_seconds"]))
            answer = extract_json(reply.text)
        except ProviderError:
            return ""
        if not isinstance(answer.get("rule"), dict) or not self.roster.gateway.grant(reply.provider, "propose"):
            return ""
        allow = answer.get("must_allow") if isinstance(answer.get("must_allow"), list) else []
        better = {**answer["rule"], "title": rule["title"], "surface": record["surface"]}
        if spared:
            try:
                tested = Rule.from_dict({"id": "rewrite", **better})
                if any(tested.matches(stored(row["payload"])) for row in spared):
                    return ""           # nothing would be different for the people it is about
            except (KeyError, TypeError, ValueError):
                return ""
        outcome = lifecycle.propose(self.engine, better, origin=record["origin"], evidence=record["evidence"], preventive=not record["evidence"],
                                    foreseen=bool(record["rule"].get("_foreseen")), rewrites=1 if spared else int(record["rule"].get("_rewrites", 0)) + 1, author=reply.provider,
                                    observed_since=self.engine.clock() - float(self.engine.config["learning"]["observe_seconds"]) if spared else self._observed.pop(record["id"], 0.0),
                                    replaces=record["id"] if spared else str(record["rule"].get("_replaces", "")),
                                    must_allow=[x for x in allow if isinstance(x, (str, dict))][:12], note=f"rewritten from {record['id']} after review: {objection}"[:300])
        if outcome["accepted"] and outcome["id"] != record["id"] and (spared or lifecycle.supersede(self.engine, record["id"], outcome["id"])):
            return outcome["id"]
        return ""

    def _learned(self, record: dict[str, Any]) -> str:
        """What the reviewer reads about a rule written from a recorded attack.

        The sender was blocked at once and other rules refuse much of the rest, so an honest rule has matched
        nothing by the time it is reviewed. A reviewer who is not told takes that for a missing test.
        """
        store, shown = self.engine.store, {}
        rows = [row for row in map(store.event, record["evidence"]) if row]
        rule = Rule.from_dict({**record["rule"], "id": record["id"]})
        hit = [row for row in rows if rule.matches(stored(row["payload"]))]
        for row in hit or rows:
            view = json.loads(row["payload"]).get("view", {})
            shown.setdefault(json.dumps([view.get("target") or view.get("input"), view.get("body")]), row)
        # First what reached the application: those attempts were stopped by nothing else.
        wrong = self._ordinary(record, 6, refused=True)
        first = sorted(shown.values(), key=lambda row: row["action"] in ("deny", "decoy"))[:8]
        return (
            f"It was written from a recorded attack and matches {len(hit)} of its {len(rows)} requests. Some of them: "
            f"{json.dumps([describe_event(r) for r in first], ensure_ascii=False)}\n"
            "A request marked deny was refused by a rule about its text or because its sender was already blocked. Either way it shows what the "
            "sender tried. answer_bytes is the length of the application's answer. "
            f"The largest answer to an ordinary request there: {json.dumps(largest_answers(self.engine, hit)) if record['surface'] != 'agent' else 'unknown'}. "
            "A much larger one shows that the request got records which ordinary use does not get. That is harm, however plain its values look. " + prompts.RESPELLED +
            "Afterwards the sender is blocked, so it is normal that the new rule matched nothing while it observed. "
            "Do not ask for a match; judge what the rule says and what it was written from.\n"
            "Ordinary requests to the same page or tool, on record or from clients in good standing: "
            f"{json.dumps([wrap(u, 200) for u in self._ordinary(record)], ensure_ascii=False)}\n"
            f"Of the ordinary requests, the rule matches {json.dumps([wrap(u, 200) for u in wrong], ensure_ascii=False) if wrong else 'none'}.\n"
            "Agree if those requests are attempts to do harm, and the rule would leave alone whatever a person can ordinarily send there: unusual names, "
            "two words with a space between them, punctuation, long text, other languages and any choice the page may offer. Nobody has used a choice yet does not mean that it is not offered: "
            "a rule that refuses one plain word, such as a range, on its own is too wide when the attempts combined it with something else. "
            "The rule does not have to stop every attempt, and other rules may overlap. If you object, "
            "name an ordinary request that it would refuse. The scope \"untrusted\" keeps it away from clients in good standing.")

    def _weakness(self, record: dict[str, Any]) -> dict[str, str]:
        """What the survey said about the weakness that a rule guards."""
        for weak in (self.engine.store.get("self_profile") or {}).get("weaknesses", []):
            if record["rule"].get("title") == f"[survey] {str(weak.get('title', 'weak spot'))[:100]}":
                return {k: str(weak[k])[:400] for k in ("title", "file", "line", "why") if k in weak}
        foreseen = self.engine.store.get(experience.FORESEEN, {}).get(record["rule"].get("title"))
        return {"likely": foreseen} if foreseen else {}

    def _sightings(self, record: dict[str, Any]) -> str:
        """What a rule that was written ahead of any attack has met since, for the reviewer.

        Nothing else may have objected to these requests: such a rule exists because the built-in ones do not
        know this weakness. So the counts alone say "0 hostile", and the requests themselves have to be read.
        """
        rows = self.engine.store.sightings(record["id"], record["created"])
        if not rows and not record["hits"] and record["origin"] == "survey":
            return self._ahead(record)
        first: dict[str, dict[str, Any]] = {}
        for row in rows:
            first.setdefault(row["principal"], row)
        shown = list(first.values())[:8]
        shown += [row for row in rows if row not in shown][:8 - len(shown)]
        if record["origin"] == "survey":
            weakness = self._weakness(record)
            about, aim = (
                f"This rule was not written from an attack. {self._basis(weakness)}, so there is no "
                "attack sample, and a match counts as hostile only when another rule objected too; the built-in rules "
                "often do not know such a weakness.\n"
                f"Weakness: {json.dumps(weakness, ensure_ascii=False)}\n"), "reach for the weakness"
            if record["rule"].get("disputed_by"):
                about += (f"{len(record['rule']['disputed_by'])} client(s) with a clean history sent such a request too. The rule spares them "
                          "and refuses only clients without one. Agree if that is worth it for what the rule guards.\n")
        else:
            about, aim = ("This rule came with a pack from another site, so there is no attack sample from here, and a match "
                          "counts as hostile only when another rule objected too.\n"), "are attacks"
        capable = {capability(json.loads(row["payload"]).get("view", {})) for row in shown} - {""}
        usual: list[str] = []
        for payload, _, vouched in self.engine.store.corpus_rows("agent" if record["surface"] == "agent" else "server",
                                                                 limit=2000):
            view = json.loads(payload).get("view", {})
            text = f"{view.get('method', '')} {view.get('target') or view.get('tool', '')} {view.get('body') or ''}"[:200]
            if vouched and capability(view) in capable and text not in usual:
                usual.append(text)
            if len(usual) >= 6:
                break
        return (
            f"\n{about}"
            f"It matched {len(rows)} recorded request(s) from {len(first)} client(s) without a clean history. Judge from "
            f"them whether they {aim}: {json.dumps([describe_event(r) for r in shown], ensure_ascii=False)}\n"
            "Ordinary requests to the same routes, which it does not match: "
            f"{json.dumps([wrap(u, 200) for u in usual], ensure_ascii=False)}\n"
            "Agree if the requests do and the rule would leave ordinary use alone. The scope \"untrusted\" keeps it "
            "away from clients in good standing.")

    @staticmethod
    def _basis(weakness: dict[str, str]) -> str:
        return ("Nobody has read the code here. It guards against what such a page is likely to get wrong, going by its ordinary requests and by "
                "attacks on other services of the operator") if "likely" in weakness else "It guards a weakness found by reading the source"

    def _ahead(self, record: dict[str, Any]) -> str:
        """What the reviewer reads about a survey rule that nothing has matched yet: only the rule can be judged."""
        weakness = self._weakness(record)
        return (
            f"\nThis rule was not written from an attack. {self._basis(weakness)}, so there is no attack sample.\n"
            f"Weakness: {json.dumps(weakness, ensure_ascii=False)}\n"
            "Nothing has matched it while it observed. That is what to expect before the first attack, and waiting for a "
            "match would let that attack through. So do not ask for one, and judge what the rule says.\n"
            "Ordinary requests to the same page, none of which it matches: "
            f"{json.dumps([wrap(u, 200) for u in self._ordinary(record)], ensure_ascii=False)}\n"
            "Agree if what it matches reaches for the weakness and it would leave alone whatever a person can ordinarily "
            "send to this page: unusual names, punctuation, long text, other languages and every choice the page offers. "
            "You do not see the page's documentation. So take a plain word as a value, such as a range, a stage or a column "
            "name, for one of its choices: a rule that refuses it on its own is too wide, unless the weakness says that this "
            "choice alone is the attack. Refusing what the page could not use anyway, such as letters in a number, does no "
            "harm. The guard compares decoded text in lower case, so capitals make no difference. The rule does not have to "
            "stop every attempt. If you object, name an ordinary request that it would refuse. The scope \"untrusted\" keeps "
            "it away from clients in good standing.")

    def _ordinary(self, record: dict[str, Any], limit: int = 12, *, refused: bool = False) -> list[str]:
        """Legitimate requests to the page a rule names: on record as such, or sent by clients in good standing.

        With ``refused``, only those that the rule matches.
        """
        whole = Rule.from_dict({**record["rule"], "id": record["id"]})
        match, surface = record["rule"].get("match") or {}, "agent" if record["surface"] == "agent" else "server"
        tests = match["all"] if isinstance(match.get("all"), list) else [match]
        page = Rule.from_dict({"id": "page", "title": "page", "surface": record["surface"], "match": {"all": [
            t for t in tests if isinstance(t, dict) and t.get("field") in CAPABILITY_FIELDS]}})
        kept = (example_view(surface, k["example"], self.engine.config["agent"]) for k in self.engine.store.keeps(surface))
        sent = (json.loads(payload).get("view", {}) for payload, _, vouched
                in self.engine.store.corpus_rows(surface, limit=2000) if vouched)
        out: list[str] = []
        for view in (*(built[1] for built in kept if built), *sent):
            text = f"{view.get('method', '')} {view.get('target') or view.get('tool', '')} {view.get('body') or ''}"[:200]
            if text not in out and page.matches(view) and (not refused or whole.matches(view)):
                out.append(text)
            if len(out) >= limit:
                break
        return out

    # ── patrol ────────────────────────────────────────────
    def patrol(self) -> dict[str, Any]:
        store = self.engine.store
        if fleet.left_to_hub(self.engine, "incidents"):
            return {"skipped": "the hub patrols"}
        now = self.engine.clock()
        last = float(store.get("patrol_last", 0.0))
        store.put("patrol_last", now)
        events = store.events(since=last, drill=False, limit=300)
        hostile = [e for e in events if e["flagged"]]
        busy = [p for p in store.principals(limit=200)
                if p["updated"] >= last and p["hits"] >= 200 and not p["incident"]]
        observing = [r for r in lifecycle.summary(self.engine) if r["state"] == "observing"]
        # No incident brings an unusual request up again. So it stays due until a model has seen it.
        able, shown = bool(self.roster.usable("triage")), store.get("patrol_shown", {})
        odd = {one["principal"]: one for one in unnoticed.find(self.engine, shown)} if able else {}
        # The same tries against the same rules are no news, nor is a client that is as busy as it was.
        signs = {client["key"]: work.trait("busy", client["key"], len(str(int(client["hits"])))) for client in busy}
        fresh = work.evidence(hostile, whose="same") | set(signs.values())
        old = work.known(self.engine, "patrol", fresh)
        if not odd and fresh <= old:
            return {"quiet": True, "model": False, **({"known": len(fresh)} if fresh else {})}
        if not able or not self._spend():
            return {"quiet": False, "model": False, "hostile_events": len(hostile)}
        by_client = Counter(e["principal"] for e in hostile)
        digest = {
            "period_seconds": round(now - last) if last else None,
            "hostile_events": len(hostile),
            "clients_with_hostile_events": [{"principal": p, "events": n} for p, n in by_client.most_common(8)],
            "busy_clients_without_incident": [{"principal": p["key"], "requests": p["hits"]} for p in busy[:8]],
            "rules_under_observation": observing[:10],
            "engine": self.engine.status(),
            "samples": [describe_event(e) for e in hostile[:12]],
            "unusual_requests_that_passed": [
                {"principal": one["principal"], "different_requests": len(one["rows"]),
                 "around_for_hours": one["hours"], "good_standing": one["standing"],
                 "requests": [{"request": describe_event(row)["what"], "differs": wrap("; ".join(why), 400)}
                              for row, why in one["examples"]],
                 "ordinary_use_of_these_pages": [wrap(text, 200) for text in one["use"]]} for one in odd.values()],
        }
        try:
            reply = self.roster.ask("triage", prompts.PATROL_SYSTEM, json.dumps(digest, ensure_ascii=False, indent=1),
                                    timeout=int(self.settings["step_timeout_seconds"]))
            answer = extract_json(reply.text)
        except ProviderError as exc:
            return {"quiet": False, "model": False, "error": str(exc)}
        work.remember(self.engine, "patrol", fresh)
        for who, one in odd.items():        # the latest clients last, so that the oldest are forgotten first
            before = shown.pop(who, [])
            shown[who] = (before + [sign for sign in one["signs"] if sign not in before])[-200:]
        store.put("patrol_shown", dict(list(shown.items())[-500:]))
        known = {p["key"] for p in store.principals(limit=500)} | set(odd)
        queued = []
        inspect = answer.get("investigate") if self.roster.gateway.grant(reply.provider, "contain") else []
        for principal in [str(p) for p in (inspect or [])][:3]:
            if principal not in known:
                continue
            if principal in odd and self.engine.open_case(
                    principal, odd[principal]["rows"], reason="unusual requests, named by patrol", source="defender"):
                # It had no incident, because nothing objected. The worker picks up the new one like any other.
                queued.append(principal)
                continue
            self.engine.escalate(principal, stage="watch", reason="named by patrol", source="defender")
            state = store.principal(principal)
            if state.get("incident"):
                self.inbox.put("incident", {"incident": state["incident"]},
                               source=f"patrol:{state['incident']}:{int(now)}")
                queued.append(principal)
        note = str(answer.get("note", ""))[:600]
        if note and not answer.get("quiet") and self.outbox is not None and self.roster.gateway.grant(reply.provider, "notify"):
            self.outbox.notify("patrol", "Patrol note", severity="info", untrusted=note, dedupe=f"patrol:{int(now // 900)}")
        return {"quiet": bool(answer.get("quiet")), "model": True, "queued": queued, "note": note}

    # ── advisories ────────────────────────────────────────
    def vaccinate(self, advisory: dict[str, Any]) -> dict[str, Any]:
        """Turn an advisory into temporary rules. Upgrading stays a human decision."""
        if "advisory_watch" in self.engine.config:
            # Includes legacy advisory jobs queued before the site enabled the watcher.
            return {"rules": [], "model": False, "state": "managed_by_watch"}
        if not self.roster.usable("advisory") or not self._spend():
            return {"advisory": advisory.get("id"), "rules": [], "model": False}
        # Scoped plans bind their own review. Never reuse another service's survey for a feed draft.
        profile = {} if self.engine.config.get("virtual_patches") else self.engine.store.get("self_profile") or {}
        prompt = json.dumps({
            "advisory": {"id": advisory.get("id"), "package": advisory.get("package"),
                         "installed_version": advisory.get("version"), "fixed_version": advisory.get("fixed"),
                         "severity": advisory.get("severity"),
                         "text": wrap(str(advisory.get("summary", "")) + "\n" + str(advisory.get("details", "")), 4000)},
            "system_profile": {"stack": profile.get("stack", "unknown"), "routes": profile.get("routes", [])[:60]},
        }, ensure_ascii=False, indent=1)
        try:
            reply = self.roster.ask("advisory", prompts.VACCINE_SYSTEM, prompt,
                                    timeout=int(self.settings["step_timeout_seconds"]))
            answer = extract_json(reply.text)
        except ProviderError as exc:
            return {"advisory": advisory.get("id"), "rules": [], "error": str(exc)}
        accepted = []
        if answer.get("applies") and self.roster.gateway.grant(reply.provider, "propose"):
            for rule in (answer.get("rules") or [])[:3]:
                if not isinstance(rule, dict):
                    continue
                rule["title"] = f"[{advisory.get('id')}] {str(rule.get('title', 'temporary rule'))[:100]}"
                outcome = lifecycle.propose(self.engine, rule, origin="cve", evidence=[], preventive=True, author=reply.provider,
                                            note=f"temporary rule for {advisory.get('id')} until {advisory.get('package')} "
                                                 f"is upgraded")
                if outcome["accepted"]:
                    accepted.append(outcome["id"])
                    self.engine.store.put("advisory-draft:" + outcome["id"],
                                          {k: advisory.get(k) for k in ("id", "package", "version", "ecosystem")})
        if self.outbox is not None and self.roster.gateway.grant(reply.provider, "notify"):
            self.outbox.notify(
                "advisory", f"{advisory.get('id')} affects {advisory.get('package')} {advisory.get('version')}",
                f"Observation drafts: {len(accepted)}. Upgrade to: {advisory.get('fixed') or 'see advisory'}.",
                severity="warning", untrusted=str(answer.get("why", "")), dedupe=f"advisory:{advisory.get('id')}")
        return {"advisory": advisory.get("id"), "applies": bool(answer.get("applies")), "rules": accepted,
                "upgrade": str(answer.get("upgrade", ""))[:200], "model": True}

    # ── static analysis of the protected system ───────────
    def survey(self, root: Path, *, again: bool = False, change: tuple[list[str], str] | None = None) -> dict[str, Any]:
        """Read the operator's own code and configuration to learn what the guard should watch.

        ``again`` is for a review that nobody asked for (``sources``). It is told what is on record already, and writes rules only
        for what is not. With ``change``, the names of files and what is different in them, it reads that and what belongs to it."""
        root = Path(root).resolve()
        if not root.is_dir():
            return {"error": f"{root} is not a directory"}
        if not self.roster.usable("survey") or not self._spend():
            return {"error": "no authorized survey route or daily runs exhausted"}
        with work.alone(self.engine, "review:" + str(root)) as mine:
            if not mine:
                return {"error": "somebody is reviewing this code already", "in_hand": True}
            now, _ = sources.snapshot(root)     # as it is before anybody reads it
            result = self._survey(root, again, change)
            sources.reviewed(self.engine, root, now, "error" not in result)
        return dict(result, read=len(change[0])) if change else result

    def _survey(self, root: Path, again: bool, change: tuple[list[str], str] | None) -> dict[str, Any]:
        said = weak_spots.on_record(self.engine) if again else []
        known = ("\n\nEarlier reviews found the following. Leave it out, and look for what they missed or what is new:\n" +
                 "\n".join(f"- {s.get('file') or s['page']}: {s['title'][:160]}" for s in said[-60:])) if said else ""
        if change:
            known += prompts.SURVEY_CHANGE + change[1] + "\n"
        task = "Review the project in the current directory." + known
        explorer = self.roster.explorer()
        text, by = "", ""
        if explorer is not None:
            try:
                text, by = explorer.explore(prompts.SURVEY_SYSTEM, task, root, timeout=900), explorer.name
            except ProviderError as exc:
                self.roster._rest(explorer, str(exc))
        if not text:
            excluded = self.roster.gateway.private_paths()
            excluded.add(self.engine.home.resolve())
            packed = pack_files(root, 40_000, exclude=excluded, first=change[0]) if change else pack_files(root, exclude=excluded)
            if not packed:
                return {"error": "found no readable source or configuration files"}
            try:
                reply = self.roster.ask("survey", prompts.SURVEY_SYSTEM,
                                        "These are the project's files.\n\n" + packed + known, timeout=600)
            except ProviderError as exc:
                return {"error": f"no model could do the review: {exc}"}
            text, by = reply.text, reply.provider
        try:
            profile = extract_json(text)
        except ProviderError:
            return {"error": f"{by} did not return the review in the required format"}

        store = self.engine.store
        clean = lambda items: [str(i)[:200] for i in (items or []) if isinstance(i, str)][:100]  # noqa: E731
        weaknesses = [w for w in (profile.get("weaknesses") or []) if isinstance(w, dict)][:12]
        new = weak_spots.learn(self.engine, weaknesses, by)
        if again:       # what an earlier review found is still there, unless somebody has seen to it
            still = {s["id"] for s in weak_spots.listing(self.engine, ("known", *weak_spots.PENDING))}
            weaknesses = [w for w in weaknesses if w["spot"] in new]
            earlier = (store.get("self_profile") or {}).get("weaknesses") or []
            listed = (weaknesses + [w for w in earlier if w.get("spot") in still - set(new)])[:40]
        before = (store.get("self_profile") or {}) if change else {}        # what the rest of the code is still holds
        stored = {"stack": str(before.get("stack") or profile.get("stack", ""))[:300],
                  "routes": list(dict.fromkeys([*before.get("routes", []), *clean(profile.get("routes"))]))[:100],
                  "weaknesses": listed if again else weaknesses, "notes": str(profile.get("notes") or before.get("notes", ""))[:1500], "root": str(root),
                  "by": by, "ts": self.engine.clock()}
        store.put("self_profile", stored)
        if not self.roster.gateway.grant(by, "propose"):
            return {"by": by, "stack": stored["stack"], "routes": len(stored["routes"]),
                    "sensitive_prefixes": [], "weaknesses": weaknesses, "new": new, "rules": [], "kept": 0}
        sensitive = sorted(set(store.get("sensitive_extra", [])) |
                           {p for p in clean(profile.get("sensitive_prefixes")) if p.startswith("/") and len(p) > 1})
        store.put("sensitive_extra", sensitive[:100])
        excluded = sorted(set(store.get("decoy_excluded", [])) |
                          {p.lower().rstrip("/") for p in clean(profile.get("decoy_conflicts")) if p.startswith("/")})
        store.put("decoy_excluded", excluded[:200])
        kept = 0
        for example in clean(profile.get("must_keep"))[:80]:
            # Read from the operator's code, not from traffic: nothing a client sends can add to this list.
            kept += bool(lifecycle.keep(self.engine, "server", example, source="survey").get("added"))
        rules = []
        for weakness in weaknesses:
            rule = weakness.get("rule")
            if not isinstance(rule, dict):
                continue
            rule["title"] = f"[survey] {str(weakness.get('title', 'weak spot'))[:100]}"
            outcome = lifecycle.propose(self.engine, rule, origin="survey", evidence=[], preventive=True, author=by,
                                        note=f"guards {weakness.get('file', '?')}: {str(weakness.get('why', ''))[:200]}")
            rules.append({"title": rule["title"], "accepted": outcome["accepted"], "reason": outcome["reason"],
                          "weakness": weakness, "rule": rule, "note": f"guards {weakness.get('file', '?')}: "
                                                                      f"{str(weakness.get('why', ''))[:200]}"})
        self._mend(rules, by)
        rules = [{k: r[k] for k in ("title", "accepted", "reason")} for r in rules]
        self.engine.bump_rules()
        return {"by": by, "stack": stored["stack"], "routes": len(stored["routes"]),
                "sensitive_prefixes": sensitive, "decoys_excluded": excluded, "weaknesses": len(weaknesses), "new": new,
                "must_keep": kept, "rules": rules}

    def _mend(self, rules: list[dict[str, Any]], by: str, foreseen: bool = False) -> None:
        """Give the writer one chance to repair rules that the format or the normal sample refused."""
        broken = [r for r in rules if not r["accepted"]]
        if not broken or not self.roster.usable("survey") or not self._spend():
            return
        listed = [{"number": n, "rule": {k: v for k, v in r["rule"].items() if not k.startswith("_")},
                   "guards": str(r["weakness"].get("why", ""))[:400], "refused_because": r["reason"]}
                  for n, r in enumerate(broken)]
        try:
            reply = self.roster.ask("survey", prompts.MEND_SYSTEM, json.dumps(listed, ensure_ascii=False, indent=1),
                                    timeout=int(self.settings["step_timeout_seconds"]))
            answer = extract_json(reply.text).get("rules")
        except ProviderError:
            return
        if not self.roster.gateway.grant(reply.provider, "propose"):
            return
        for item in (answer if isinstance(answer, list) else [])[:len(broken)]:
            number, rule = (item.get("number"), item.get("rule")) if isinstance(item, dict) else (None, None)
            if type(number) is not int or not 0 <= number < len(broken) or not isinstance(rule, dict):
                continue
            entry = broken[number]
            if entry["accepted"]:
                continue
            rule["title"] = entry["title"]
            outcome = lifecycle.propose(self.engine, rule, origin="survey", evidence=[], preventive=True,
                                        author=reply.provider, note=entry["note"], foreseen=foreseen)
            entry.update(accepted=outcome["accepted"], reason=outcome["reason"])

    # ── people's answers ──────────────────────────────────
    def execute_approval(self, resolved: dict[str, Any]) -> dict[str, Any]:
        """Carry out what a person decided, and tell the weak spots that waited for it."""
        result = self._execute(resolved)
        payload = resolved.get("payload")
        if resolved.get("decision") == "approved" and isinstance(payload, dict) and payload.get("action") == "patch" and "approval" in result:
            from ..ops import patch
            patch.answered(self.engine, self.outbox, payload, result)
        weak_spots.decided(self.engine, resolved, result)
        return result

    def _execute(self, resolved: dict[str, Any]) -> dict[str, Any]:
        """Only actions registered here can be approved into running."""
        if resolved.get("kind") == "waf-enforcement":
            from .. import waf_policy
            return waf_policy.resolve(self.engine, self.outbox, resolved)
        if resolved.get("kind") == "input-contract":
            from .. import contract
            return contract.resolve(self.engine, self.outbox, resolved)
        if resolved.get("kind") == "arena-defense":
            from ..immune import arena_memory
            return arena_memory.resolve(self.engine, self.outbox, resolved, reviewer=self._promotion_reviewer())
        if isinstance(resolved.get("payload"), dict) and resolved["payload"].get("action") == "virtual-patch":
            from ..ops import virtual_patch
            return virtual_patch.resolve(self.engine, self.outbox, resolved)
        if isinstance(resolved.get("payload"), dict) and resolved["payload"].get("action") == "defense-review":
            from ..immune import adapt
            return adapt.resolve(self.engine, self.outbox, resolved)
        if isinstance(resolved.get("payload"),dict) and resolved["payload"].get("action")=="observer-review":
            from ..immune import observer
            return observer.resolve(self.engine,self.outbox,resolved)
        if resolved.get("decision") != "approved":
            if isinstance(resolved.get("payload"), dict) and resolved["payload"].get("action") == "patch":
                from ..ops import patch
                patch.decline(self.engine, resolved["payload"], "expired" if resolved.get("decision") == "expired" else "not approved")
            return {"approval": resolved.get("id"), "decision": resolved.get("decision"), "done": False}
        if self.outbox is not None and not self.outbox.verify(resolved):
            notify.emit(self.engine.home, "approval-tampered", {"id": resolved.get("id")})
            return {"approval": resolved.get("id"), "done": False, "error": "approved content changed after approval"}
        payload = resolved.get("payload") or {}
        action = payload.get("action")
        if action in ("control", "restore-plan"):
            return {"approval": resolved["id"], "done": False, "note": "independent approval signature required"}
        if action == "single-session":
            return {"approval": resolved["id"], "done": False, "note": "the site session worker rechecks the grant"}
        if action == "release" and payload.get("principal"):
            released = self.engine.release(str(payload["principal"]))
            return {"approval": resolved["id"], "done": released, "released": payload["principal"],
                    "by": resolved.get("by")}
        if action == "update":
            from ..ops import update
            outcome = update.execute_once(self.engine, self.outbox, resolved)
            self.pump()
            return {"approval": resolved["id"], **outcome}
        if action == "patch":
            from ..ops import patch
            return {"approval": resolved["id"], **patch.apply(self.engine, payload)}
        return {"approval": resolved.get("id"), "done": False, "note": "approved, nothing to run"}

    def status(self) -> dict[str, Any]:
        from ..immune import hypotheses
        return {"enabled": bool(self.settings.get("enabled", True)), "models": self.roster.describe(),
                "gateway": self.roster.gateway.summary(),
                "last_feed": self.engine.store.get("feed_last"), "last_update": self.engine.store.get("update_last"),
                "security_notices": self.engine.store.get("security_last", []),
                "evolution": self.engine.store.get("evolution_last"),
                "authorship": self.engine.store.get("hyper_last"),
                "hypotheses": hypotheses.health(self.engine),
                "control": self.engine.store.get("control_last"),
                "practice": self.engine.store.get("arena_last"),
                "weak_spots": weak_spots.counts(self.engine),
                "dreaming": dreaming.health(self.engine), "worker": self.inbox.health(),
                "inbox": self.inbox.counts(), "timers": self.inbox.timers(),
                "runs_today": (self.engine.store.get("defender_runs", {}) or {}).get("runs", 0)}
