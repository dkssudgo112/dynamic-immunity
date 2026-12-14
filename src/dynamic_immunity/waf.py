"""Read-only, request-phase WAF comparisons. A WAF decision is never a training label."""
from __future__ import annotations

import base64
from collections import Counter
import json
import os
from pathlib import Path
import queue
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
        line = self.proc.stdout.readline(128)
        require(line.endswith(b"\n"), "WAF worker unavailable")
        self.deadline = float("inf")
        return json.loads(line)

    def judge(self, method, target, version, headers, body):
        return self.batch([(method, target, version, headers, body)])[0]

    def batch(self, items):
        require(1 <= len(items) <= 8 and all(len(item[-1]) <= 65536 for item in items))
        raw = json.dumps([message(*item) for item in items], separators=(",", ":")).encode()
        require(len(raw) < 4 * 1024 * 1024 - 1, "WAF input too large")
        self.deadline = time.monotonic() + 3
        self.proc.stdin.write(raw + b"\n")
        self.proc.stdin.flush()
        result = self._read()
        require(type(result) is list and len(result) == len(items) and all(type(v) is bool for v in result))
        return result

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


class Shadow:
    """Bounded asynchronous observation. Neither worker delays nor verdicts can alter the response."""
    def __init__(self, home):
        from .waf_install import installed
        target, self.pin = installed(home)
        self.home = home
        self.pending = queue.Queue(maxsize=32)
        self.lock = threading.Lock()
        self.counts = Counter()
        self.results = Comparisons()
        self.started = int(time.time())
        self.closing = threading.Event()
        self.worker = Worker(target)
        self.thread = threading.Thread(target=self._run, name="waf-shadow", daemon=True)
        self.thread.start()

    def submit(self, method, target, version, headers, body, verdict, *, limit=65536):
        with self.lock:
            self.counts["received"] += 1
            if verdict is None:
                self.counts["no_decision"] += 1
            elif len(body) > min(65536, max(0, limit)) or len(target) > 8192:
                self.counts["oversized"] += 1
            elif self.closing.is_set() or self.worker.proc.poll() is not None:
                self.counts["unavailable"] += 1
            else:
                try:
                    self.pending.put_nowait((method, target, version, headers, body, verdict))
                except queue.Full:
                    self.counts["queue_full"] += 1

    def _publish(self, running):
        from .waf_install import write
        with self.lock:
            data = {"started": self.started, "updated": int(time.time()), "sha256": self.pin,
                    "running": running, "worker_alive": running and self.worker.proc.poll() is None,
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
                    answers = self.worker.batch([record[:-1] for record in batch])
                    with self.lock:
                        for record, answer in zip(batch, answers, strict=True):
                            self.results.add(record[-1], answer)
                    del record
                except (ValueError, OSError, TypeError):
                    with self.lock:
                        self.counts["worker_errors"] += len(batch)
                finally:
                    for _ in range(len(batch)):
                        self.pending.task_done()
                    del item, batch
        finally:
            while not self.pending.empty():
                self.pending.get_nowait()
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
    with replica(engine, engine.clock()) as twin, Path(filename).open("rb") as stream:
        while line := stream.readline(262145):
            n += 1
            require(n <= 1_000_000)
            row = parse(line, 262144)
            require(type(row) is dict and set(row) <= {"method", "target", "headers", "body", "label", "waf_blocked"})
            method, target = row["method"], row["target"]
            headers = row.get("headers", {})
            require(type(method) is str and method.isascii() and method.isalpha() and 1 <= len(method) <= 32
                    and type(target) is str and target.startswith("/") and len(target) <= 8192)
            require(type(headers) is dict and len(headers) <= 100 and
                    all(type(k) is type(v) is str for k, v in headers.items()))
            require(len({k.lower() for k in headers}) == len(headers))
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
    return {"mode": "replay", "records": n, "pairs": results.report(),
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
            row = parse(f.read(8193), 8192)
        require(isinstance(row, dict) and isinstance(row.get("counts"), dict) and isinstance(row.get("pairs"), dict))
        require(type(row.get("updated")) is int and type(row.get("started")) is int)
        counts = ("received", "no_decision", "oversized", "queue_full", "unavailable", "worker_errors",
                  "shutdown_drop", "write_errors")
        keys = (*CELLS, "total")
        require(all(type(row["counts"].get(k, 0)) is int for k in counts))
        require(all(type(row["pairs"].get(k)) is int for k in keys))
        result["last_session"] = {
            "current_build": row.get("sha256") == pin, "started": row["started"], "updated": row["updated"],
            "recent": row.get("running") is True and 0 <= time.time() - row["updated"] <= 15,
            "worker_alive_at_update": row.get("worker_alive") is True,
            "counts": {k: row["counts"].get(k, 0) for k in counts}, "unlabelled": {k: row["pairs"][k] for k in keys},
        }
    return result
