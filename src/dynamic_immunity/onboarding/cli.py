"""Operator entry points. Input records travel on stdin or through local files, never command-line values."""
from __future__ import annotations

import argparse
import sqlite3
import sys
import threading
import time

from ..control import gates, service
from ..control.model import Refused, canonical, exact, parse, require
from ..defender import authors
from . import discovery, kernel, kit, setup, wizard, workflow


def register(parser):
    commands = parser.add_subparsers(dest="task")
    def add(name, help_text, *fields):
        p = commands.add_parser(name, help=help_text)
        for field in fields:
            p.add_argument(field)
        return p
    wizard.options(add("wizard", "guide system registration or run unattended with explicit options"))
    driver = add("driver", "generate the optional Linux sensor Kbuild project without loading it", "directory")
    driver.add_argument("--sources", default="drivers/linux")
    driver.add_argument("--capacity", type=int, default=128)
    monitor = add("monitor", "consume the read-only Linux driver feed with a local allowlist", "config")
    monitor.add_argument("--interval", type=int)
    monitor.add_argument("--frames", action="store_true", help="emit only control ingest frames")
    providers = add("providers", "check available authors without a prompt, or explicitly test one")
    providers.add_argument("--probe", choices=authors.NAMES, help="make one synthetic author call")
    providers.add_argument("--model")
    add("kit", "generate the product-specific Python client, audit collector and hooks", "spec", "directory")
    pull = add("pull", "read unlabelled JSON events into a private review inbox", "spec", "directory")
    pull.add_argument("--origin", required=True, help="operator-provided HTTPS origin or loopback test service")
    pull.add_argument("--key-env", required=True, help="reader credential environment variable name")
    pull.add_argument("--interval", type=int, help="repeat every N seconds, 10 or more")
    add("discover", "infer product and capabilities from an offline record array", "records").add_argument("--openapi")
    add("prepare", "write role templates to a new directory without secrets or activation", "intent", "directory")
    add("inspect", "validate a registration against reviewed samples with no model calls", "spec", "samples")
    add("register", "enroll a design job and immediately test an adapter", "config")
    add("list", "list registration IDs and last results for this home")
    add("remove", "stop scheduled design work for a registration", "identifier")
    add("step", "run one pass of a preconfigured role", "config")
    watch = add("watch", "run a role until stopped, with no automatic human decisions", "config")
    watch.add_argument("--interval", type=float, default=5.0)
    watch.add_argument("--port", type=int, help="offer a signed, local pre-operation check on a pilot or site")
    add("status", "inspect the current role and local release", "config")
    add("review", "read the exact signed adapter, conditions and evaluation awaiting a decision", "config")
    add("renew", "manually repeat an expired validation or request a fresh decision after timeout", "config")
    add("sign", "countersign an approved outbox ticket in the independent review home",
        "config", "ticket", "key")
    add("check", "check one operation from trusted JSON on stdin", "config")
    add("collect", "emit an authenticated control signal for a matching observation", "config", "destination")


def emit(result):
    print(canonical(result).decode(), flush=True)


def _watch(worker, interval, port):
    if port is None:
        return _loop(worker, interval)
    require(worker.guard is not None and 1 <= port <= 65535, "port requires an execution role")
    from .site import Endpoint
    with gates.server(Endpoint(worker), port, signed_only=True) as http:
        worker.tick()
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            return _loop(worker, interval)
        finally:
            http.shutdown()
            thread.join(timeout=5)


def _loop(worker, interval):
    require(.2 <= interval <= 300, "use a polling interval of 0.2 to 300 seconds")
    last = None
    while True:
        try:
            report = worker.tick()
            if worker.outbox:
                worker.outbox.pump()
            change = (report["stage"], report.get("revision"), report.get("high"), report.get("installation_error"))
        except workflow.FAILURES + (sqlite3.Error,) as exc:
            report = {"stage": "review_required", "error": type(exc).__name__}
            change = (report["stage"], report["error"])
        if last != change:
            emit(report)
        last = change
        time.sleep(interval)


def run(args):
    from ..cli import _engine, _outbox
    try:
        if args.task is None:
            if not sys.stdin.isatty():
                emit({"stage": "setup_required", "next": "immunity onboard wizard --help"})
                return 2
            parser = argparse.ArgumentParser()
            wizard.options(parser)
            args = parser.parse_args([], namespace=args)
            args.task = "wizard"
        if args.task == "driver":
            emit(kernel.generate(args.directory, args.sources, args.capacity))
            return 0
        if args.task == "kit":
            emit(kit.generate(service.read(args.spec), args.directory))
            return 0
        if args.task == "pull":
            require(args.interval is None or 10 <= args.interval <= 86400, "invalid collector interval")
            spec = service.read(args.spec)
            while True:
                emit(kit.snapshot(spec, args.origin, args.key_env, args.directory))
                if args.interval is None:
                    return 0
                time.sleep(args.interval)
        if args.task == "discover":
            emit(discovery.discover(service.read(args.records), service.read(args.openapi) if args.openapi else None))
            return 0
        if args.task == "prepare":
            emit(setup.prepare(service.read(args.intent), args.directory))
            return 0
        if args.task == "inspect":
            emit(discovery.identify(service.read(args.spec), service.read(args.samples)))
            return 0
        engine = _engine(args)
        if args.task == "monitor":
            require(args.interval is None or 1 <= args.interval <= 3600)
            settings = service.read(args.config)
            outbox = _outbox(engine)
            while True:
                report = kernel.monitor(engine, outbox, settings)
                outbox.pump()
                for row in report["frames"] if args.frames else [report]:
                    emit(row)
                if args.interval is None:
                    return 0
                time.sleep(args.interval)
        if args.task == "providers":
            report = wizard.providers(engine, args.probe, args.model)
            emit(report)
            return 2 if report.get("state") == "check_failed" else 0
        if args.task == "wizard":
            report = wizard.run(engine, _outbox(engine), args)
            if sys.stdin.isatty() and sys.stdout.isatty() and not args.non_interactive:
                print(wizard.summary(report))
            else:
                emit(report)
            return 2 if report["stage"] == "review_required" else 0
        if args.task == "list":
            registry = engine.store.get("adapter_registry", {})
            emit([{"id": k, "last": engine.store.get("onboard_" + k + "_last")} for k in sorted(registry)])
            return 0
        if args.task == "remove":
            with engine.store.atomic():
                registry = engine.store.get("adapter_registry", {})
                require(args.identifier in registry, "unknown registration")
                del registry[args.identifier]
                engine.store.put("adapter_registry", registry)
            emit({"unscheduled": args.identifier})
            return 0
        if args.task == "register":
            emit(workflow.register(engine, args.config, _outbox(engine)))
            return 0
        config = workflow.config_at(args.config)
        worker = workflow.Worker(engine, config, _outbox(engine))
        if args.task == "status":
            emit(worker.status())
        elif args.task == "review":
            emit(worker.review())
        elif args.task == "renew":
            emit(worker.renew())
        elif args.task == "watch":
            _watch(worker, args.interval, args.port)
        elif args.task == "sign":
            emit(worker.sign(args.ticket, args.key))
        elif args.task in ("check", "collect"):
            require(worker.guard is not None, "an execution site is required")
            request = parse(sys.stdin.buffer.read(65537))
            exact(request, ("actor", "target", "event"))
            if args.task == "collect":
                frame = worker.guard.evidence(**request, destination=service.read(args.destination),
                                               source=worker.profile["system"])
                if frame:
                    emit(frame)
            else:
                result = worker.guard.check(**request)
                emit(result)
                return 0 if result.get("decision") == "pass" else 1
        else:
            report = worker.tick()
            emit(report)
            if report.get("installation_error") or report["stage"] == "rollback":
                return 1
        return 0
    except KeyboardInterrupt:
        return 130
    except workflow.FAILURES + (sqlite3.Error,) as exc:
        # External records, failed model responses and credentials must not be echoed on a CLI error.
        message = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        emit({"stage": "review_required", "error": message})
        return 2
