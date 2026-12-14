"""Operator entry points. Input records travel on stdin or through local files, never command-line values."""
from __future__ import annotations

import argparse
import sqlite3
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path

from ..control import commands as command_rules
from ..control import gates, service
from ..control.model import Refused, canonical, exact, parse, require
from . import (
    admission,
    backups,
    catalogs,
    collector,
    coverage,
    custom,
    databases,
    discovery,
    fleet,
    guacamole,
    haproxy,
    host_agent,
    inventory,
    kernel,
    kit,
    mesh,
    oauth,
    plugins,
    receiver,
    scope,
    setup,
    skills,
    sql_views,
    stream_access,
    virtualization,
    wizard,
    workflow,
)


def register(parser):
    commands = parser.add_subparsers(dest="task")
    def add(name, help_text, *fields):
        p = commands.add_parser(name, help=help_text)
        for field in fields:
            p.add_argument(field)
        return p
    wizard.options(add("wizard", "guide system registration or run unattended with explicit options"))
    collector.register(add)
    databases.register(add)
    sql_views.register(add)
    virtualization.register(add)
    guacamole.register(add)
    mesh.register(add)
    stream_access.register(add)
    scope.register(add)
    custom.register(add)
    skills.register(add)
    host_agent.register(add)
    add("member-id", "derive one catalog member ID from a local JSON array on stdin", "tenant", "group")
    add("fleet-draft", "read approved directories and draft observation profiles", "inventory", "output")
    repo = add("restic-draft", "pin one authorized backup repository", "tenant", "group", "source", "output")
    repo.add_argument("--tag", required=True)
    repo.add_argument("--max-age", type=int, default=86400)
    samples = add("restic-config", "match known workloads and prepare verification grants offline",
                  "inventory", "grants", "output")
    samples.add_argument("--restore-site", nargs=2, metavar=("SITE", "COPY"))
    samples.add_argument("--directory", default="quarantine")
    samples.add_argument("--exchange", default="exchange")
    grants = add("fleet-config", "prepare pinned signing channels for approved management profiles", "inventory", "output")
    grants.add_argument("--site", action="append", default=[], metavar="NODE=CHANNEL[,CHANNEL]",
                        help="also sign selected channels separately for this site, repeatable")
    grants.add_argument("--guard", action="append", default=[], metavar="NODE",
                        help="publish a signed membership list and verify per-member check receipts for a selected site")
    access = add("fleet-gate-config", "prepare an inactive site file for approved fleet channels",
                 "inventory", "site", "output")
    access.add_argument("--listen", default="127.0.0.1")
    access.add_argument("--port", required=True, type=int)
    for field in ("exchange", "cert", "key", "client-ca", "dns-suffix"):
        access.add_argument("--" + field, required=True)
    access.add_argument("--sensors", help="optional trusted local sensor grants file beside the site configuration")
    plan = add("session-config", "prepare an observation-only site copy from session catalogs",
               "inventory", "site", "output")
    plan.add_argument("--zone", help="also prepare inactive presence sources in this real trust zone")
    ship = add("ship", "deliver projected local records to a private mTLS receiver", "config")
    ship.add_argument("--interval", type=int, help="read and retry every N seconds (10 or more)")
    add("haproxy-spec", "emit a contract for a reviewed set of TCP services", "routes").add_argument(
        "--gate", action="store_true")
    add("haproxy-config", "write inactive mTLS frontends and their local policy binding", "routes", "directory")
    proxy = add("haproxy-agent", "answer HAProxy connection checks over a private Unix socket", "routes", "directory")
    proxy.add_argument("--site-port", type=int, required=True)
    proxy.add_argument("--site-key-env", default="DI_SITE_CLIENT")
    spec = add("pod-spec", "write a namespace-scoped registration to stdout", "tenant", "system", "namespace")
    spec.add_argument("--gate", action="store_true", help="prepare the contract for independent approval")
    config = add("pod-config", "emit an inactive Kubernetes webhook manifest", "spec", "namespace")
    config.add_argument("--origin", required=True)
    config.add_argument("--server-ca", required=True)
    hook = add("pod-admission", "serve authenticated reviews against an approved local gate", "spec", "namespace")
    hook.add_argument("--listen", default="127.0.0.1")
    hook.add_argument("--port", type=int, required=True)
    hook.add_argument("--site-port", type=int, required=True)
    hook.add_argument("--site-key-env", default="DI_SITE_CLIENT")
    for opt in ("cert", "key", "client-ca", "client-cert"):
        hook.add_argument("--" + opt, required=True)
    for verb, description in (("connect", "reconcile an authorized inventory or audit export directory"),
                              ("receive", "run private mTLS listeners and watch the authorized inventory")):
        connect = add(verb, description, "inventory")
        connect.add_argument("--tenant", help="required for a CSV inventory or directory of audit exports")
        connect.add_argument("--reviewed", help="trusted, separate directory with optional SYSTEM.json training panels")
        connect.add_argument("--require-gates", action="store_true", help="require recent checks for all systems")
        connect.add_argument("--scope", help="independent reference inventory and approved role requirements")
        connect.add_argument("--peer", action="append", default=[], metavar="NAME=HOME",
                             help="read another trusted observer home for the same organization")
        connect.add_argument("--interval", type=int, default=10 if verb == "receive" else None,
                             help="watch and retry every N seconds (10 or more)")
        connect.add_argument("--provider", default="local",
                             help="author for reviewed panels only (external providers may incur charges)")
    add("connections", "inspect inventory health without contacting products").add_argument(
        "--history", action="store_true", help="include the most recent 256 summaries and 90 UTC days of counts")
    catalog = add("plugins", "show built-in capabilities or inspect a local plugin or registry")
    catalog.add_argument("manifest", nargs="?")
    install = add("plugin-install", "install a pinned manifest without activating it", "manifest", "directory")
    install.add_argument("--sha256", required=True)
    driver = add("driver", "generate the optional Linux sensor Kbuild project without loading it", "directory")
    driver.add_argument("--sources", default="drivers/linux")
    driver.add_argument("--capacity", type=int, default=128)
    monitor = add("monitor", "consume the read-only Linux driver feed with a local allowlist", "config")
    monitor.add_argument("--interval", type=int)
    monitor.add_argument("--frames", action="store_true", help="emit only control ingest frames")
    providers = add("providers", "check available authors without a prompt, or explicitly test one")
    providers.add_argument("--probe", help="make one synthetic author call")
    providers.add_argument("--model")
    add("kit", "generate the product-specific Python client, audit collector and hooks", "spec", "directory")
    pull = add("pull", "read unlabelled API or binary events into a private review inbox", "spec", "directory")
    pull.add_argument("--origin", required=True, help="operator-provided HTTPS, TLS or loopback origin")
    credential = pull.add_mutually_exclusive_group(required=True)
    credential.add_argument("--key-env", help="reader credential environment variable name")
    credential.add_argument("--oauth", help="private product reader grant directory")
    pull.add_argument("--parameters", help="local JSON path and query arguments")
    auth = add("oauth-init", "bind an operator-authorized product grant to a new private directory",
               "spec", "directory")
    auth.add_argument("--role", choices=("reader", "service"), required=True)
    for flag in ("origin", "client-id", "refresh-env", "token-url"):
        auth.add_argument("--" + flag, required=True)
    auth.add_argument("--secret-env")
    add("oauth-status", "show only product grant health, expiry and generation", "directory")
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
            args.task = wizard.start(args)
            if args.task == "wizard":
                parser = argparse.ArgumentParser()
                wizard.options(parser)
                args = parser.parse_args([], namespace=args)
        if args.task == "skill":
            emit(skills.install(args))
            return 0
        if args.task in ("adapter", "adapter-test", "fields"):
            emit(custom.run(args))
            return 0
        if args.task == "coverage-config":
            emit(scope.configure(args))
            return 0
        if args.task == "cache-module":
            from . import cache_module
            emit(cache_module.prepare(stream_access.cache_policy(args), args.user, args.directory))
            return 0
        if args.task == "cache-stats":
            policy = stream_access.cache_policy(args)
            emit(command_rules.cache_stats(policy, sys.stdin.buffer.read(command_rules.MAX_FRAME + 1)))
            return 0
        if args.task == "cache-acl":
            emit(command_rules.acl_preview(stream_access.cache_policy(args), args.user))
            return 0
        if args.task == "script-review":
            from ..control import lua_review
            report = lua_review.report(sys.stdin.buffer.read(65537))
            emit(report)
            return 0 if report["stage"] == "analyzed" else 2
        if args.task in ("statement-id", "script-id"):
            import hashlib
            data = sys.stdin.buffer.read(command_rules.MAX_FRAME + 1)
            require(0 < len(data) <= command_rules.MAX_FRAME and b"\0" not in data)
            emit({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
            return 0
        if args.task == "stream-config":
            emit(stream_access.prepare(args))
            if sys.stdin.isatty():
                print("Verify the directory with onboard stream-check, then review TLS and the site policy. "
                      "No listener has started. See docs/stream-access.md.", file=sys.stderr)
            return 0
        if args.task == "stream-profile":
            emit(stream_access.profile(args))
            return 0
        if args.task == "stream-agent-profile":
            emit(stream_access.agent_profile(args))
            return 0
        if args.task in ("stream-windows-init", "stream-endpoint"):
            from . import windows_pipes
            if args.task == "stream-windows-init":
                emit(windows_pipes.initialize(Path(args.directory).absolute()))
            else:
                emit(windows_pipes.lookup(Path(args.directory).absolute(), args.member, args.sha256))
            return 0
        if args.task == "stream-agent":
            from . import stream_agent
            stream_agent.run(args, emit)
            return 0
        if args.task == "stream-socket":
            stream_access.run_socket(args, emit)
            return 0
        if args.task == "mesh-config":
            emit(mesh.prepare(args))
            if sys.stdin.isatty():
                print("Verify the scope with onboard mesh-check, then review the TLS, site policy and "
                      "Envoy filters. No listener has started. See docs/mesh.md.", file=sys.stderr)
            return 0
        if args.task in ("mesh-check", "stream-check"):
            kind = "stream" if args.task == "stream-check" else "envoy"
            report = mesh.inspect(args.inventory, int(time.time()), kind=kind)
            emit(report)
            return 0 if report["stage"] == "ready" else 2
        if args.task == "mesh-proxy":
            emit(mesh.proxy(args))
            return 0
        if args.task == "guacamole-config":
            emit(guacamole.prepare(args))
            if sys.stdin.isatty():
                print("Check the JDBC directory with onboard guacamole-check and verify the reviewed digest "
                      "before building a pilot extension. See docs/guacamole.md.", file=sys.stderr)
            return 0
        if args.task == "guacamole-check":
            report = guacamole.inspect(args.inventory, int(time.time()))
            emit(report)
            return 0 if report["stage"] == "ready" else 2
        if args.task == "guacamole-build":
            emit(guacamole.build(args))
            return 0
        if args.task == "libvirt-config":
            draft = virtualization.prepare(args)
            emit(draft)
            if sys.stdin.isatty():
                print("On the approved Linux host, run onboard libvirt-check with the new inventory.json. "
                      "Check the visible VM list against the administrator's inventory.", file=sys.stderr)
                if draft["guard"]:
                    print("The rule is inactive. Review the relay certificate, signed site policy and polkit "
                          "rule order on a pilot host first. See docs/virtualization.md.", file=sys.stderr)
            return 0
        if args.task == "libvirt-check":
            report = virtualization.inspect(args.inventory, int(time.time()))
            emit(report)
            return 0 if report["stage"] == "ready" else 2
        if args.task == "database-config":
            emit(databases.prepare(args))
            if sys.stdin.isatty():
                print("Review the catalog, TLS CA and reader environment. Run onboard database-check "
                      "with this inventory before scheduling onboard connect.", file=sys.stderr)
            return 0
        if args.task == "database-views":
            emit(sql_views.prepare(args))
            if sys.stdin.isatty():
                print("Have a DBA review install.sql and the worker digest. Check each account with check-*.sql "
                      "and keep the worker certificate separate from direct clients.", file=sys.stderr)
            return 0
        if args.task == "database-apps":
            emit(databases.applications(args, int(time.time())))
            return 0
        if args.task == "database-check":
            report = databases.check(args.inventory, int(time.time()))
            emit(report)
            return 0 if report["stage"] == "ready" else 2
        if args.task == "host-config":
            emit(host_agent.prepare(args))
            if sys.stdin.isatty():
                print("Use onboard host-check with agent/host.json on each authorized OS. "
                      "Supply distinct device certificates before starting onboard ship and onboard receive.",
                      file=sys.stderr)
            return 0
        if args.task == "host-bind":
            emit(host_agent.bind(args.inventory, args.directory_inventory, args.output))
            return 0
        if args.task == "host-check":
            report = host_agent.inspect(args.config, time.time())
            emit(report)
            return 0 if report["stage"] == "ready" else 2
        if args.task == "telemetry-config":
            emit(collector.prepare(args))
            if sys.stdin.isatty():
                print("Review plan.json, observer/inventory.json and collector/collector.yaml. "
                      "Use onboard telemetry-check before launching the Collector and onboard receive.",
                      file=sys.stderr)
            return 0
        if args.task == "telemetry-check":
            emit(collector.check(args.directory, args.base))
            return 0
        if args.task == "telemetry-bind":
            emit(collector.bind(args.inventory, args.output, args.site))
            return 0
        if args.task == "telemetry-id":
            emit(collector.member(args.tenant, args.group, parse(sys.stdin.buffer.read(16385), 16384), args.instances))
            return 0
        if args.task == "restic-draft":
            emit(backups.draft(args.tenant, args.group, args.source, args.output, args.tag, args.max_age))
            return 0
        if args.task == "restic-config":
            emit(backups.prepare(args.inventory, args.grants, args.output, args.restore_site,
                                 args.directory, args.exchange))
            return 0
        if args.task == "fleet-draft":
            emit(fleet.draft(args.inventory, args.output))
            return 0
        if args.task == "fleet-config":
            emit(fleet.prepare(args.inventory, args.output, args.site, args.guard))
            return 0
        if args.task == "fleet-gate-config":
            from .membership import prepare
            listener = {k: getattr(args, k) for k in ("cert", "key", "client_ca", "listen", "port", "dns_suffix")}
            emit(prepare(args.inventory, args.site, args.output, args.exchange, listener, sensors=args.sensors))
            return 0
        if args.task == "session-config":
            emit(setup.session_config(args.inventory, args.site, args.output, args.zone))
            return 0
        if args.task in ("haproxy-spec", "haproxy-config", "haproxy-agent"):
            routes = haproxy.Routes(args.routes)
            if args.task == "haproxy-spec":
                emit(routes.specification(args.gate))
            elif args.task == "haproxy-config":
                emit(routes.generate(args.directory))
            else:
                with routes.endpoint(args.directory, args.site_port, args.site_key_env) as http:
                    http.serve_forever()
            return 0
        if args.task == "pod-spec":
            emit(admission.specification(args.tenant, args.system, args.namespace, args.gate))
            return 0
        if args.task == "pod-config":
            emit(admission.configuration(service.read(args.spec), args.namespace, args.origin, args.server_ca))
            return 0
        if args.task == "pod-admission":
            keys = ("listen", "port", "cert", "key", "client_ca", "client_cert", "site_port", "site_key_env")
            with admission.server(service.read(args.spec), args.namespace,
                                  **{k: getattr(args, k) for k in keys}) as http:
                http.serve_forever()
            return 0
        if args.task == "member-id":
            emit({"id": catalogs.identifier(args.tenant, args.group, parse(sys.stdin.buffer.read(8193), 8192))})
            return 0
        if args.task == "plugins":
            emit(plugins.catalog(args.manifest))
            return 0
        if args.task == "plugin-install":
            emit(plugins.install(args.manifest, args.directory, args.sha256))
            return 0
        if args.task == "driver":
            emit(kernel.generate(args.directory, args.sources, args.capacity))
            return 0
        if args.task == "kit":
            emit(kit.generate(service.read(args.spec), args.directory))
            return 0
        if args.task == "oauth-init":
            emit(oauth.initialize(kit.manifest(service.read(args.spec)), args.directory, role=args.role,
                                  product=args.origin, token_url=args.token_url, client_id=args.client_id,
                                  refresh_env=args.refresh_env, secret_env=args.secret_env))
            return 0
        if args.task == "oauth-status":
            emit(oauth.status(args.directory))
            return 0
        if args.task == "pull":
            require(args.interval is None or 10 <= args.interval <= 86400, "invalid collector interval")
            spec = service.read(args.spec)
            reader = oauth.Session(kit.manifest(spec), "reader", args.origin, args.oauth) if args.oauth else args.key_env
            arguments = service.read(args.parameters) if args.parameters else None
            while True:
                emit(kit.snapshot(spec, args.origin, reader, args.directory, arguments))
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
        if args.task == "ship":
            from . import sender
            require(args.interval is None or 10 <= args.interval <= 86400, "invalid shipping interval")
            outbox = _outbox(engine)
            last = None
            while True:
                try:
                    report = sender.ship(engine, args.config)
                except inventory.FAILURES as exc:
                    report = {"stage": "not_delivered", "error": type(exc).__name__}
                if report["stage"] != last and report["stage"] in ("not_delivered", "delivery_gap"):
                    outbox.notify("control", "Local collector needs review", "Check sender health and recent gaps.",
                                  severity="warning", dedupe="sender-" + report["stage"])
                last = report["stage"]
                emit(report)
                outbox.pump()
                if args.interval is None:
                    return 0 if report["stage"] in ("delivered", "idle") else 2
                time.sleep(args.interval)
        if args.task == "coverage":
            require(not args.summary or not (args.gaps or args.resolve))
            report = coverage.status(engine, gaps=args.gaps, history=args.history, resolve=args.resolve)
            if args.summary:
                report = {k: v for k, v in report.items() if k in ("summary", "history", "daily")}
            emit(report)
            return 0 if report["summary"]["stage"] == "met" else 2
        if args.task == "connections":
            report = inventory.status(engine, args.history)
            emit(report)
            return 0 if report["stage"] == "connected" else 2
        if args.task in ("connect", "receive"):
            require(args.interval is None or 10 <= args.interval <= 86400, "invalid inventory interval")
            outbox = _outbox(engine)
            context = receiver.serving(engine, args.inventory, args.tenant) if args.task == "receive" else nullcontext()
            with context as listeners:
                while True:
                    try:
                        report = inventory.reconcile(engine, args.inventory, args.tenant, args.provider,
                                                     outbox, args.interval, args.reviewed, args.require_gates,
                                                     listeners=listeners, scope=args.scope, peers=args.peer)
                    except inventory.FAILURES as exc:
                        report = {"stage": "inventory_error", "error": type(exc).__name__}
                        engine.store.put("inventory_invalid", True)
                        outbox.notify("control", "Inventory needs review", "Check the local manifest and bindings.",
                                      severity="warning", dedupe="inventory-invalid")
                    emit(report)
                    outbox.pump()
                    if args.interval is None or (listeners and report["stage"] == "inventory_error"):
                        return 0 if report["stage"] == "connected" else 2
                    drain = any(c.get("receiver", {}).get("committed") and c["receiver"]["pending"]
                                for c in report.get("catalogs", []))
                    time.sleep(.2 if drain else args.interval)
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
    except inventory.FAILURES as exc:
        # External records, failed model responses and credentials must not be echoed on a CLI error.
        message = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        emit({"stage": "review_required", "error": message})
        return 2
