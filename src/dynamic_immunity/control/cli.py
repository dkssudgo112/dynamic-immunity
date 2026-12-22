"""Operator and role-specific entry points. Keep private key paths out of the worker configuration."""
from __future__ import annotations

import argparse
import csv
import sqlite3
import subprocess
import sys
import threading
import time
from http.client import HTTPException
from pathlib import Path

from . import adapters, gates, node, policy, release, service, stream
from .model import MAX_BODY, Refused, canonical, digest, exact, parse, require
from .service import read


def register(parent):
    parent.add_argument("--config", metavar="FILE", help="trusted local JSON settings, or use the home's control block")
    sub = parent.add_subparsers(dest="operation", required=True)

    def command(name, help_text, *names):
        parser = sub.add_parser(name, help=help_text)
        for arg in names:
            parser.add_argument(arg)
        return parser

    from . import object_cli
    object_cli.register(command)
    command("collect", "normalize and sign local JSON lines from stdin", "source")
    command("baseline-state", "project a reviewed inventory from stdin for offline pinning")
    command("attest-state", "authenticate a fresh complete inventory from stdin")
    command("inventory", "inspect the local inventory drift and freshness")
    command("session-collect", "sign active session evidence for the central collector only", "source")
    command("session-ingest", "accept one signed central session snapshot, including empty snapshots", "source")
    command("ingest", "verify a batch of up to 256 signed JSON lines from stdin")
    command("tick", "consume signed events and process cases or local containment")
    command("cases", "show recent cross-domain cases")
    command("timelines", "review historical associations without enforcement")
    command("review-timeline", "label a historical association", "case_id").add_argument(
        "verdict", choices=("normal", "incident"))
    command("label", "adjudicate a case", "case_id").add_argument("verdict", choices=("normal", "incident"))
    command("learn", "propose an additive policy from labelled cases")
    command("candidate", "print the latest candidate for an independent review")
    command("validate", "evaluate a candidate on independent cases and sign", "candidate", "evidence", "key")
    command("request", "route a digest-bound approval through the outbox", "packet")
    command("approve", "countersign an approved request", "packet", "identifier", "key")
    command("publish", "publish to the canary, or the fleet with a witness", "approved", "key").add_argument("--proof")
    command("install", "install one verified artifact", "artifact")
    command("probe", "run local service and regression checks", "evidence").add_argument("--unhealthy", action="store_true")
    command("attest", "sign successful canary observations", "key")
    command("status", "show current local deployment and last tick")
    command("actions", "show pending site-specific leases")
    fleet = command("fleet-serve", "check product actions against a signed, live directory over mutual TLS")
    fleet.add_argument("--interval", type=float, default=1)
    command("fleet-check", "check a product action using the local workload certificate and JSON on stdin")
    command("libvirt-serve", "run the local deny-only polkit relay").add_argument("--sha256", required=True)
    sql = command("database-serve", "refresh short direct SQL permissions for one reviewed view plan")
    sql.add_argument("--sha256", required=True, help="independently reviewed worker digest")
    sql.add_argument("--interval", type=float, default=1)
    hook = command("fleet-hook", "run a trusted product callback through the mutual TLS gate")
    hook.add_argument("product", choices=("git-receive", "gerrit-review", "jenkins-deploy", "linux-open"))
    hook.add_argument("arguments", nargs=argparse.REMAINDER)
    command("fleet-signal", "submit an independent sensor observation using its certificate and JSON on stdin")
    sessions = command("sessions", "observe session directories or process explicitly approved responses")
    sessions.add_argument("--interval", type=int, help="repeat until stopped, at least five seconds")
    command("session-status", "show recent pseudonymous session action receipts")
    command("session-reconcile", "read back an unconfirmed action with an exact identity from stdin", "identifier")
    command("session-review", "inspect an exact session request locally", "identifier").add_argument(
        "--match-actor", action="store_true", help="read an actor object from stdin and check its identity")
    command("history", "show the latest site deployment and action receipts")
    command("command-samples", "read private unlabelled command projections for review", "channel").add_argument(
        "--limit", type=int, default=100)
    command("ack", "record a local bridge receipt", "identifier").add_argument("outcome", choices=("applied", "failed"))
    command("ticket", "issue a one-use recovery ticket", "request", "key")
    command("restore-points", "list eligible snapshots for a scoped recovery job", "job")
    command("restore-request", "request a quarantine restore with actor JSON on stdin", "job").add_argument(
        "--snapshot", help="full eligible snapshot ID, defaults to the newest at request time")
    command("restore-review", "inspect a local recovery plan and its approval", "identifier")
    command("restore-sign", "sign a reviewed approval offline", "review", "key").add_argument("--digest", required=True)
    command("restore-status", "inspect recovery claims and verified output receipts")
    command("restore-worker", "process separately authorized recovery jobs").add_argument("--interval", type=int)
    command("check", "veto a trusted operation, returning exit code 1 for a denial", "request").add_argument("--ticket")
    command("gerrit", "synchronous ref-update or commit-received hook").add_argument("hook", nargs=argparse.REMAINDER)
    command("context", "encode the identity context for local OPA", "request")
    command("opa", "compile the current local OPA bundle", "path")
    command("bridge", "write signed desired state for a local enforcement bridge", "path")
    serve = command("serve", "watch a site, optionally serving local HTTP authorization")
    serve.add_argument("--port", type=int, help="127.0.0.1 only, requires scoped clients")
    serve.add_argument("--interval", type=float, default=1)


def _emit(result):
    print(canonical(result).decode(), flush=True)


def _incoming():
    while True:
        raw = sys.stdin.buffer.readline(MAX_BODY + 1)
        if not raw:
            break
        yield parse(raw)


def _collect(config, source, stream):
    """Isolate bad individual source records. Keep configuration and output failures fatal."""
    adapters.validate_ingress(config)
    adapters._source(config, source)
    rejected = 0
    while raw := stream.readline(MAX_BODY + 1):
        try:
            if len(raw) > MAX_BODY:
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(MAX_BODY + 1)
                raise Refused("oversized evidence row")
            event = adapters.normalize(config, source, parse(raw))
        except (ValueError, TypeError, KeyError, OverflowError, AttributeError, IndexError, RecursionError):
            rejected += 1
            if rejected == 1:
                print("control: invalid evidence row skipped", file=sys.stderr)
            continue
        if event:
            _emit(adapters.seal(config, event))
    require(not rejected, f"rejected evidence rows: {rejected}")


def _serve(site, args):
    require(.1 <= args.interval <= 10, "polling interval must be 0.1 to 10 seconds")
    http = gates.server(site, args.port) if args.port is not None else None
    previous = None
    thread = None
    try:
        while True:
            status = service.local_tick(site)
            if http and not thread:
                thread = threading.Thread(target=http.serve_forever, daemon=True)
                thread.start()
            latest = (status["active"], status["healthy"], status["waiting"], status["errors"], status["rollback"])
            if previous != latest or status.get("input", {}).get("rejected"):
                _emit(status)
            previous = latest
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return
    finally:
        if http:
            if thread:
                http.shutdown()
                thread.join()
            http.server_close()


def _execute(args):
    from ..cli import _engine, _outbox
    op = args.operation
    engine = None if args.config else _engine(args)
    config = read(args.config) if args.config else engine.config.get("control", {})
    require(isinstance(config, dict) and config.get("tenant"), "missing control configuration")
    if op in ("baseline-state", "attest-state", "inventory"):
        from . import persistence
        if op == "inventory":
            engine = engine or _engine(args)
            stream.bind(engine.store, config)
            return persistence.status(engine.store, config, engine.clock())
        data = parse(sys.stdin.buffer.read(persistence.SIZE + 1), persistence.SIZE)
        if op == "baseline-state":
            return persistence.baseline(config, data)
        return persistence.attest(config, data, time.time())
    if op == "libvirt-serve":
        from .hypervisor import serve
        require(args.config and sys.platform == "linux", "libvirt relay requires Linux and a private configuration")
        return serve(args.config, args.sha256, _emit)
    if op == "database-serve":
        from .sql_windows import serve
        require(args.config, "use a private database view worker file")
        return serve(Path(args.config).resolve(strict=True), args.sha256, args.interval, _emit)
    if op in ("fleet-check", "fleet-signal", "fleet-hook"):
        from .managed_client import Client
        require(args.config)
        client = Client(Path(args.config).resolve().parent, config)
        if op == "fleet-hook":
            from ..onboarding.native import managed_hook
            args_list = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
            return {"decision": "pass" if managed_hook(client, args.product, args_list) else "deny"}
        body = parse(sys.stdin.buffer.read(8193), 8192)
        if op == "fleet-check":
            require(set(body) <= {"actor", "session", "target"})
            return client.check(**body)
        exact(body, ("member", "record"))
        return client.signal(**body)
    if op == "session-collect":
        from .sessions import collect
        root = Path(args.config).resolve().parent if args.config else engine.home.resolve()
        for frame in collect(config, root, args.source, time.time()):
            _emit(frame)
        return
    if op == "collect":
        _collect(config, args.source, sys.stdin.buffer)
        return
    if op == "validate":
        return release.validate(read(args.candidate), read(args.evidence), config, args.key, time.time(),
                                config.get("prior"))
    if op == "publish":
        return release.publish(read(args.approved), config, args.key, time.time(), read(args.proof) if args.proof else None)
    if op == "ticket":
        return node.recovery_ticket(config, read(args.request), args.key, time.time())
    if op == "restore-sign":
        from . import recovery
        require(args.config, "an independent trust file is required")
        packet = read(args.review)
        exact(packet, {"status", "statement", "digest"})
        require(packet["status"] == "approved" and packet["digest"] == args.digest)
        return recovery.sign(config, packet["statement"], args.digest, args.key, time.time())

    engine = engine or _engine(args)
    store, now = engine.store, engine.clock()
    if op == "request":
        outbox = _outbox(engine)
        identifier = release.request(read(args.packet), config, outbox, now)
        outbox.pump()
        return {"approval": identifier}
    if op == "approve":
        return release.approve(read(args.packet), config, _outbox(engine), args.identifier, args.key, now)
    if op == "ingest":
        data = []
        for frame in _incoming():
            require(len(data) < 256, "use a spool for large batches")
            data.append(frame)
        return stream.accept(store, config, data, now)
    if op == "session-ingest":
        from .sessions import ingest
        return ingest(store, config, args.source, _incoming(), now)
    if op in ("cases", "label", "timelines", "review-timeline", "learn", "candidate", "tick", "status") and not config.get("node"):
        require(config.get("audience") == "central", "central destination required")
        stream.bind(store, config)
        if op in ("timelines", "review-timeline"):
            from . import long_cases
            with store.atomic():
                long_cases.expire(store, now, config.get("history_days", 14))
                if op == "timelines":
                    return long_cases.review(store,config["tenant"])
                return long_cases.adjudicate(store,config["tenant"],args.case_id,args.verdict)
        if op == "cases":
            return stream.cases(store, config["tenant"])
        if op == "label":
            return service.adjudicate(engine, config, args.case_id, args.verdict)
        if op == "learn":
            return policy.investigate(engine, store, config)
        if op == "candidate":
            result = store.get("control_candidate", {})
            require(result.get("result") == "candidate", "no candidate available")
            return result
        if op == "status":
            return {"last": store.get("control_last"), "research": store.get("control_research")}
        outbox = _outbox(engine)
        result = service.central(engine, config, outbox)
        outbox.pump()
        return result

    site = node.Node(store, config, engine.clock)
    if op.startswith(("object-", "credential-")):
        from . import object_cli
        return object_cli.run(args, site, _outbox(engine))
    if op == "command-samples":
        from . import command_guard
        return command_guard.samples(site, args.channel, args.limit)
    if op.startswith("restore-"):
        from . import recovery
        require(args.config, "use an explicit recovery site file")
        root, pin = Path(args.config).resolve().parent, digest(config)
        outbox = _outbox(engine)
        worker = recovery.Worker(site, outbox, root,
                                 lambda: Path(args.config).resolve().parent == root and digest(read(args.config)) == pin)
        if op == "restore-points":
            return worker.points(args.job)
        if op == "restore-review":
            return worker.review(args.identifier)
        if op == "restore-request":
            result = worker.request(args.job, parse(sys.stdin.buffer.read(2049), 2048), args.snapshot)
            outbox.pump(deliver_only=True)
            return result
        if op == "restore-status":
            return worker.status()
        require(op == "restore-worker" and (args.interval is None or 5 <= args.interval <= 3600))
        try:
            while True:
                outbox.pump(deliver_only=True)
                result = worker.tick()
                outbox.pump(deliver_only=True)
                if args.interval is None:
                    return result
                _emit(result)
                time.sleep(args.interval)
        except KeyboardInterrupt:
            return
    if op == "fleet-serve":
        from .managed import serve
        require(args.config, "use an explicit site file")
        root, pin = Path(args.config).resolve().parent, digest(config)
        return serve(site, root, args.interval, _emit,
                     lambda: Path(args.config).resolve().parent == root and digest(read(args.config)) == pin)
    if op in ("sessions", "session-status", "session-review", "session-reconcile"):
        from . import sessions
        if op == "session-status":
            return sessions.status(store)
        outbox = _outbox(engine)
        if op == "session-review":
            actor = parse(sys.stdin.buffer.read(2049), 2048) if args.match_actor else None
            return sessions.review(site, outbox, args.identifier, actor)
        root = Path(args.config).resolve().parent if args.config else engine.home.resolve()
        if op == "session-reconcile":
            identity = parse(sys.stdin.buffer.read(2049), 2048)
            return sessions.reconcile(site, outbox, root, args.identifier, identity)
        require(args.interval is None or 5 <= args.interval <= 3600)
        pin = digest(config)
        def pinned():
            if args.config:
                return Path(args.config).resolve().parent == root and digest(read(args.config)) == pin
            current = read(root / "config.json").get("control", {})
            return digest({"enabled": False, **current}) == pin
        try:
            while True:
                result = sessions.tick(site, outbox, root, pinned)
                outbox.pump(deliver_only=True)
                if args.interval is None:
                    return result
                _emit(result)
                time.sleep(args.interval)
        except KeyboardInterrupt:
            return
    if op == "serve":
        return _serve(site, args)
    if op == "tick":
        return service.local_tick(site)
    if op == "install":
        return site.install(read(args.artifact))
    if op == "probe":
        return site.probe(read(args.evidence), service_ok=not args.unhealthy)
    if op == "attest":
        return site.attest(args.key)
    if op == "status":
        return {**site.status(), "last": store.get("control_last")}
    if op == "actions":
        return site.pending()
    if op == "history":
        return site.history()
    if op == "ack":
        site.acknowledge(args.identifier, args.outcome)
        return {"acknowledged": args.identifier}
    if op == "check":
        return site.check(read(args.request), read(args.ticket) if args.ticket else None)
    if op == "gerrit":
        return gates.gerrit(site, args.hook[1:] if args.hook[:1] == ["--"] else args.hook)
    if op == "context":
        return gates.context(site, read(args.request))
    if op == "opa":
        return gates.opa(site, args.path)
    if op == "bridge":
        return gates.export_actions(site, args.path)
    raise Refused("unsupported operation")


def run(args):
    try:
        result = _execute(args)
        if result is not None and args.operation not in ("gerrit", "fleet-hook"):
            _emit(result)
        if args.operation in ("credential-reconcile", "object-apply"):
            return 0 if result["state"] in ("active", "revoked") else 1
        if args.operation == "session-reconcile":
            return 0 if result.get("state") == "reconciled" else 1
        if args.operation in ("check", "object-check", "gerrit", "fleet-check", "fleet-hook"):
            if args.operation == "fleet-hook" and result["decision"] != "pass":
                print("Operation refused by the managed site.", file=sys.stderr)
            return 0 if result.get("decision") == "pass" else 1
        return 1 if args.operation in ("tick", "sessions", "restore-worker") and result and result.get("errors") else 0
    except (ValueError, KeyError, OSError, OverflowError, IndexError, AttributeError, RecursionError,
            sqlite3.Error, TypeError, csv.Error, HTTPException, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, Refused) else "invalid input or local operation failed"
        print("control: " + message, file=sys.stderr)
        return 2
