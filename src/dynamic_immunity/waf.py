"""Request-phase comparison and bounded enforcement. A WAF decision is never a training label."""
from __future__ import annotations

import base64
from collections import Counter, deque
from concurrent.futures import Future, TimeoutError
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
import time

from .control.model import parse, require
from .events import http_event

CELLS = ("both", "immunity_only", "waf_only", "neither")
LABELS = ("restricted", "normal", "unknown")


class Comparisons:
    def __init__(self):
        self.cells = {label: dict.fromkeys(CELLS, 0) for label in LABELS}

    def add(self, immunity, other, label="unknown"):
        require(type(immunity) is bool and type(other) is bool and label in LABELS)
        key = (("neither", "waf_only"), ("immunity_only", "both"))[immunity][other]
        self.cells[label][key] += 1

    def report(self):
        return {k: dict(cells, total=sum(cells.values())) for k, cells in self.cells.items()}


def message(method, target, version, headers, body):
    return {"Method": method, "Target": target, "Version": version, "Headers": sorted(headers.items()),
            "Body": base64.b64encode(body).decode("ascii")}


class Worker:
    """One serial, bounded stdio transport. Timeout terminates the worker, never reuses its reply."""
    def __init__(self, target):
        from .waf_install import VERSION
        env = {k: os.environ[k] for k in ("SystemRoot", "TEMP", "TMP", "TMPDIR") if k in os.environ}
        env.update(GOMAXPROCS="3", GOMEMLIMIT="256MiB")
        self.proc = subprocess.Popen([str(target.resolve()), "--shadow"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env=env, cwd=target.parent)
        self.rules = []
        self.deadline = time.monotonic() + 15
        self.stop = threading.Event()
        self.watchdog = threading.Thread(target=self._watch, daemon=True)
        self.watchdog.start()
        try:
            require(self._read() == VERSION, "WAF worker unavailable")
        except BaseException:
            self.close()
            raise

    def _watch(self):
        while not self.stop.wait(.2):
            if time.monotonic() > self.deadline:
                self.proc.kill()
                return

    def _read(self):
        line = self.proc.stdout.readline(4096)
        require(line.endswith(b"\n"), "WAF worker unavailable")
        self.deadline = float("inf")
        return json.loads(line)

    def judge(self, method, target, version, headers, body):
        return self.batch([(method, target, version, headers, body)])[0]

    def batch(self, items):
        require(1 <= len(items) <= 8 and all(len(item[-1]) <= 65536 for item in items))
        raw = json.dumps([dict(message(*item), Evidence=True) for item in items], separators=(",", ":")).encode()
        require(len(raw) < 4 * 1024 * 1024 - 1, "WAF input too large")
        self.deadline = time.monotonic() + 3
        self.proc.stdin.write(raw + b"\n")
        self.proc.stdin.flush()
        result = self._read()
        require(type(result) is list and len(result) == len(items))
        self.rules = []
        decisions = []
        for v in result:
            # Legacy /2 bundles report the verdict only.
            if isinstance(v, bool):
                v = {"denied": v}
            require(type(v) is dict and type(v.get("denied")) is bool and valid_rules(v.get("rules", [])))
            self.rules.append(v.get("rules", []))
            decisions.append(v["denied"])
        return decisions

    def close(self):
        self.stop.set()
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.watchdog.join(timeout=1)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def valid_rules(rules):
    return (type(rules) is list and len(rules) <= 16
            and all(type(v) is int and 0 <= v < 2**32 for v in rules))


class Shadow:
    """One bounded worker queue. Only an approved veto can delay a DI pass."""
    def __init__(self, home, policy=None):
        from .waf_install import installed
        target, self.pin = installed(home)
        self.home = home
        self.policy = policy or {"mode": "observe"}
        require(self.policy.get("pin", self.pin) == self.pin, "worker changed during startup")
        self.enforcing = self.policy["mode"] == "enforce"
        self.fallback = 503 if self.policy.get("on_error") == "deny" else None
        self.recent = deque(maxlen=64)
        self.pending = queue.Queue(maxsize=32)
        self.lock = threading.Lock()
        self.counts = Counter()
        self.results = Comparisons()
        self.started = int(time.time())
        self.closing = threading.Event()
        self.worker = Worker(target)
        self.thread = threading.Thread(target=self._run, name="waf-shadow", daemon=True)
        self.thread.start()

    def submit(self, method, target, version, headers, body, verdict, *, limit=65536, reference=""):
        queued = False
        wait = self.enforcing and verdict is not True
        ticket = Future() if wait else None
        with self.lock:
            self.counts["received"] += 1
            if verdict is None:
                self.counts["no_decision"] += 1
                if not wait:
                    return None
            if len(body) > min(65536, max(0, limit)) or len(target.encode("utf-8")) > 8192:
                self.counts["oversized"] += 1
            elif self.closing.is_set() or self.worker.proc.poll() is not None:
                self.counts["unavailable"] += 1
            else:
                try:
                    self.pending.put_nowait(((method, target, version, headers, body), verdict, reference, ticket))
                except queue.Full:
                    self.counts["queue_full"] += 1
                else:
                    queued = True
            if ticket is None:
                return None
            if not queued:
                return self._failed()
        try:
            answer = ticket.result(timeout=self.policy["timeout_ms"] / 1000)
        except TimeoutError:
            with self.lock:
                self.counts["timeouts"] += 1
                return self._failed()
        with self.lock:
            if answer is None:
                return self._failed()
            if answer:
                self.counts["waf_denied"] += 1
                return 403
        return None

    def _failed(self):
        self.counts["failure_denied" if self.fallback else "di_fallback"] += 1
        return self.fallback

    def _publish(self, running):
        from .waf_install import write
        with self.lock:
            data = {"started": self.started, "updated": int(time.time()), "sha256": self.pin,
                    "running": running, "worker_alive": running and self.worker.proc.poll() is None,
                    "mode": self.policy["mode"], "recent": list(self.recent),
                    "counts": dict(self.counts), "pairs": self.results.report()["unknown"]}
        try:
            write(self.home / "waf" / "shadow.json", data)
        except OSError:
            with self.lock:
                self.counts["write_errors"] += 1

    def _run(self):
        next_report = 0.
        try:
            while not self.closing.is_set():
                if time.monotonic() >= next_report:
                    self._publish(True)
                    next_report = time.monotonic() + 5
                try:
                    item = self.pending.get(timeout=.2)
                except queue.Empty:
                    continue
                batch = [item]
                while len(batch) < 8:
                    try:
                        batch.append(self.pending.get_nowait())
                    except queue.Empty:
                        break
                try:
                    answers = self.worker.batch([record[0] for record in batch])
                    require(len(answers) == len(batch) and all(type(a) is bool for a in answers))
                    rules = self.worker.rules
                    with self.lock:
                        for i, answer in enumerate(answers):
                            verdict, ref, ticket = batch[i][1:]
                            if verdict is not None:
                                self.results.add(verdict, answer)
                                if verdict != answer and re.fullmatch("[a-f0-9]{32}", ref):
                                    self.recent.append({"id": ref, "ts": int(time.time()),
                                                        "side": "waf_only" if answer else "immunity_only",
                                                        "rules": rules[i] if isinstance(rules, list) else []})
                            if ticket is not None:
                                ticket.set_result(answer)
                except (ValueError, OSError, TypeError, IndexError):
                    with self.lock:
                        self.counts["worker_errors"] += len(batch)
                finally:
                    for entry in batch:
                        if entry[-1] is not None and not entry[-1].done():
                            entry[-1].set_result(None)
                        self.pending.task_done()
                    del entry
                    del item, batch
        finally:
            while not self.pending.empty():
                ticket = self.pending.get_nowait()[-1]
                if ticket is not None:
                    ticket.set_result(None)
                self.counts["shutdown_drop"] += 1
                self.pending.task_done()
            self._publish(False)

    def close(self):
        self.closing.set()
        self.thread.join(timeout=5)
        self.worker.close()


def replay(engine, filename, worker):
    """Replay complete local records against an isolated copy of the installed DI policy."""
    from .immune.arena_twin import replica
    results = Comparisons()
    n = 0
    fingerprint = hashlib.sha256()
    with replica(engine, engine.clock()) as twin, Path(filename).open("rb") as stream:
        while line := stream.readline(262145):
            fingerprint.update(line)
            n += 1
            require(n <= 1_000_000)
            row = parse(line, 262144)
            require(type(row) is dict and set(row) <= {"method", "target", "headers", "body", "label", "waf_blocked"})
            method, target = row["method"], row["target"]
            headers = row.get("headers", {})
            require(type(method) is str and method.isascii() and method.isalpha() and 1 <= len(method) <= 32
                    and type(target) is str and target.startswith("/") and len(target.encode()) <= 8192)
            require(type(headers) is dict and len(headers) <= 100 and
                    all(type(k) is type(v) is str for k, v in headers.items()))
            require(len({k.lower() for k in headers}) == len(headers))
            require(not any("\r" in s or "\n" in s for s in (target, *headers, *headers.values())),
                    "invalid request metadata")
            require(type(row.get("body", "")) is str)
            body = row.get("body", "").encode("utf-8")
            limit = max(0, int(engine.config["server"]["max_inspect_bytes"]))
            require(len(body) <= min(limit, 65536) and (worker is None) == ("waf_blocked" in row))
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True)
            decision = twin.evaluate(event)
            require(not decision.shed and not event.view.get("unreadable"))
            other = row["waf_blocked"] if worker is None else worker.judge(method, target, "HTTP/1.1", headers, body)
            results.add(decision.action in ("deny", "decoy"), other, row.get("label", "unknown"))
    require(n > 0)
    return {"mode": "replay", "records": n, "evidence": fingerprint.hexdigest(), "pairs": results.report(),
            "waf": "recorded" if worker is None else "local", "enforcement": False}


def status(home):
    from .waf_install import installed, VERSION
    if not (home / "waf" / "current.json").is_file():
        return {"installed": False, "enforcement": False}
    _, pin = installed(home)
    result = {"installed": True, "version": VERSION, "sha256": pin, "enforcement": False}
    path = home / "waf" / "shadow.json"
    if path.is_file():
        with path.open("rb") as f:
            row = parse(f.read(65537))
        require(isinstance(row, dict) and isinstance(row.get("counts"), dict) and isinstance(row.get("pairs"), dict))
        require(type(row.get("updated")) is int and type(row.get("started")) is int)
        counts = ("received", "no_decision", "oversized", "queue_full", "unavailable", "worker_errors",
                  "shutdown_drop", "write_errors", "timeouts", "waf_denied", "failure_denied", "di_fallback")
        keys = (*CELLS, "total")
        require(all(type(row["counts"].get(k, 0)) is int for k in counts))
        require(all(type(row["pairs"].get(k)) is int for k in keys))
        recent = row.get("recent", [])
        require(isinstance(recent, list) and len(recent) <= 64 and all(
            isinstance(r, dict) and set(r) == {"id", "ts", "side", "rules"}
            and isinstance(r["id"], str) and re.fullmatch("[a-f0-9]{32}", r["id"])
            and r["side"] in ("waf_only", "immunity_only") and type(r["ts"]) is int and valid_rules(r["rules"])
            for r in recent))
        require(row.get("mode", "observe") in ("observe", "enforce"))
        result["last_session"] = {
            "mode": row.get("mode", "observe"), "disagreements": recent,
            "current_build": row.get("sha256") == pin, "started": row["started"], "updated": row["updated"],
            "recent": row.get("running") is True and 0 <= time.time() - row["updated"] <= 15,
            "worker_alive_at_update": row.get("worker_alive") is True,
            "counts": {k: row["counts"].get(k, 0) for k in counts}, "unlabelled": {k: row["pairs"][k] for k in keys},
        }
    return result
