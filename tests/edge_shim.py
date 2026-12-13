"""Let the Rust engine do the judging in tests that were written for the Python engine.

``install()`` changes ``Engine.evaluate`` and ``Engine.feedback`` for the whole process: a request for
the server surface goes to ``immunity-edge replay``, working on the same store, and the answer comes
back as the ``Decision`` the test expects. Everything else an engine does (agent calls, drills,
escalating and releasing, loading rules) stays in Python, as it does in production, where the Python
side is the control plane of an edge that judges.

Before each request the policy is written again if anything the edge reads has changed, and after
each one the Python engine reloads if the edge changed a rule. The tests give their engines a clock;
its time goes with every request, so both sides live in the test's time.
"""

from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from dynamic_immunity import edge
from dynamic_immunity.engine import Decision, Engine, Reason
from dynamic_immunity.events import Event
from dynamic_immunity.store import Store

# ``IMMUNITY_EDGE`` names another build, for example one that is being worked on elsewhere.
BINARY = Path(os.environ.get("IMMUNITY_EDGE") or edge.release_binary())
_TEMPORARY: list[str] = []
_JUDGES: list["Judge"] = []
FIELDS = ("action", "stage", "principal", "event_id", "danger", "total", "delay_ms", "decoy", "observed", "spared",
          "disputed", "incident", "fever", "enforced", "shed")


class Judge:
    """One ``immunity-edge replay`` for one Python engine."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.home = self._home()
        self.process: subprocess.Popen[str] | None = None
        self.published = ""
        self.judged: set[str] = set()
        _JUDGES.append(self)

    def _home(self) -> Path:
        """The directory the edge is given: where the store is, with the policy and the alerts beside it."""
        database = Path(self.engine.store.path)
        home = database.parent
        if database.name != "immunity.db":
            raise RuntimeError(f"the store is {database}; the edge looks for immunity.db")
        alerts, own = home / "alerts.jsonl", self.engine.home / "alerts.jsonl"
        if home != self.engine.home and not alerts.exists():
            self.engine.home.mkdir(parents=True, exist_ok=True)
            own.touch()
            # Avoid requiring Windows developer mode to create a symlink.
            (os.link if os.name == "nt" else os.symlink)(own, alerts)
        return home

    def _publish(self) -> bool:
        policy = edge.snapshot(self.engine)
        text = json.dumps({key: policy[key] for key in ("config", "engine", "rules_version")}, sort_keys=True)
        if text == self.published:
            return False
        edge.write(policy, self.home / "edge" / "policy.json")
        self.published = text
        return True

    def _ask(self, message: dict[str, Any]) -> dict[str, Any]:
        if self.process is None:
            self.process = subprocess.Popen([str(BINARY), "replay", "--home", str(self.home)], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, text=True, encoding="utf-8")
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"immunity-edge replay ended (exit {self.process.poll()}) on {str(message)[:300]}")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(f"immunity-edge replay: {reply['error']}")
        return reply

    def _before(self, now: float) -> None:
        if self._publish() and self.process is not None:
            self._ask({"op": "reload", "t": now})

    def _after(self, now: float) -> None:
        engine = self.engine
        if engine.store.get("rules_version", 0) != engine._version:
            engine.reload()         # the edge narrowed a rule; in production the defender's worker notices
            self._before(now)
        counters = self._ask({"op": "counters"}).get("counters", {})
        for key in engine.counters:
            if isinstance(counters.get(key), int):
                engine.counters[key] = counters[key]

    def evaluate(self, event: Event) -> Decision:
        now = self.engine.clock()
        self._before(now)
        # A test that wants a busy engine holds the Python engine's lock from another thread. The edge
        # has a lock for each client instead; "busy" has the request find its client's lock held, and
        # it then waits and answers as it would beside another request of that client.
        wait = float(self.engine.config["server"].get("max_wait_ms", 0) or 0) / 1000.0
        free = self.engine._lock.acquire(timeout=wait) if wait > 0 else self.engine._lock.acquire()
        if free:
            self.engine._lock.release()
        reply = self._ask({"op": "evaluate", "t": now, "id": event.id, "principals": event.principals,
                           "view": event.view, "busy": not free})["decision"]
        self.judged.add(event.id)
        self._after(now)
        return Decision(reasons=[Reason(**reason) for reason in reply["reasons"]],
                        **{field: reply[field] for field in FIELDS})

    def feedback(self, event_id: str, status: int | None, ok: bool | None) -> None:
        now = self.engine.clock()
        self._before(now)
        self._ask({"op": "feedback", "t": now, "id": event_id, "status": status, "ok": ok})
        self._after(now)

    def close(self) -> None:
        if self.process is not None:
            try:
                self.process.stdin.close()      # type: ignore[union-attr]
                self.process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait()
            if self.process.stdout is not None:
                self.process.stdout.close()
            self.process = None


def _judge(engine: Engine) -> Judge:
    judge = engine.__dict__.get("_shim")
    if judge is None:
        judge = engine.__dict__["_shim"] = Judge(engine)
    return judge


def close_all() -> None:
    while _JUDGES:
        _JUDGES.pop().close()
    while _TEMPORARY:
        shutil.rmtree(_TEMPORARY.pop(), ignore_errors=True)


def install() -> Callable[[], None]:
    """Route server requests of every ``Engine`` to the Rust engine. Returns the function that undoes it."""
    store_init, store_close = Store.__init__, Store.close
    evaluate, feedback = Engine.evaluate, Engine.feedback

    def close(self: Store) -> None:
        # A test may delete its SQLite home immediately after closing it.
        for judge in _JUDGES:
            if judge.engine.store is self:
                judge.close()
        store_close(self)

    def init(self: Store, path: Any, *args: Any, **kwargs: Any) -> None:
        if str(path) == ":memory:":     # a store only this process can see is one the edge cannot share
            directory = tempfile.mkdtemp(prefix="immunity-shim-")
            _TEMPORARY.append(directory)
            path = Path(directory) / "immunity.db"
        store_init(self, path, *args, **kwargs)

    def judged_by_the_edge(self: Engine, event: Event) -> Decision:
        if event.surface != "server" or event.dry_run:
            return evaluate(self, event)
        return _judge(self).evaluate(event)

    def reported_to_the_edge(self: Engine, event_id: str, *, status: int | None = None, ok: bool | None = None) -> None:
        judge = self.__dict__.get("_shim")
        if judge is not None and event_id in judge.judged:
            judge.feedback(event_id, status, ok)
        else:
            feedback(self, event_id, status=status, ok=ok)

    Store.__init__ = init  # type: ignore[method-assign]
    Store.close = close  # type: ignore[method-assign]
    Engine.evaluate = judged_by_the_edge  # type: ignore[method-assign]
    Engine.feedback = reported_to_the_edge  # type: ignore[method-assign]

    def uninstall() -> None:
        Store.__init__ = store_init  # type: ignore[method-assign]
        Store.close = store_close  # type: ignore[method-assign]
        Engine.evaluate = evaluate  # type: ignore[method-assign]
        Engine.feedback = feedback  # type: ignore[method-assign]
        close_all()

    return uninstall


atexit.register(close_all)
