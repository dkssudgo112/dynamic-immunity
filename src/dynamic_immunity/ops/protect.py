"""Start an enforcement point and the site's authorized background work together."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing, contextmanager
import os
from pathlib import Path
import sqlite3
import sys
import threading
from urllib.parse import urlsplit

from .. import config, sources
from ..control.model import Refused, require
from ..defender.loop import Defender
from ..defender.providers import ProviderError
from ..engine import Engine
from ..immune import prepare
from ..outbox import Outbox

CHANNELS = ("proxy", "authz", "mcp")


def waf_arguments(parser):
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--waf", dest="waf_mode", choices=("off", "observe", "enforce"),
                         help="HTTP proxy only. Enforcement requires an approved release")
    options.add_argument("--waf-shadow", dest="waf_mode", action="store_const", const="observe",
                         help="alias for --waf observe")


def register(parser):
    waf_arguments(parser)
    select = parser.add_mutually_exclusive_group(required=True)
    select.add_argument("--upstream", help="HTTP(S) origin behind a loopback proxy")
    select.add_argument("--authz", choices=("nginx", "traefik", "envoy"), help="loopback authorization endpoint")
    select.add_argument("--mcp", metavar="NAME", help="guard a trusted stdio server given after --")
    select.add_argument("--worker", action="store_true", help="run the worker for already attached gates")
    parser.add_argument("--port", type=int, help="loopback port (proxy 8080, authorization 9191)")
    parser.add_argument("--ai", action="store_true", help="use configured AI routes or guide first-time setup")
    parser.add_argument("--source", metavar="FOLDER", help="where the code of the application is: its packages are checked for published "
                                                           "vulnerabilities, and a connected model reviews it now and after changes")
    parser.add_argument("server", nargs=argparse.REMAINDER, help="-- COMMAND [ARGS ...] for MCP")


def _note(message):
    print(message, file=sys.stderr, flush=True)


def _target(args):
    require(not getattr(args, "waf_mode", None) or args.upstream, "WAF requires --upstream")
    if args.mcp is not None:
        require(args.mcp.strip() and args.mcp.isprintable() and args.server[:1] == ["--"]
                and len(args.server) > 1 and args.port is None, "use --mcp NAME -- COMMAND [ARGS ...]")
        return "mcp"
    require(not args.server, "unexpected server command")
    if args.worker:
        require(args.port is None, "worker mode has no listener")
        return "worker"
    if args.port is None:
        args.port = 9191 if args.authz else 8080
    require(0 <= args.port <= 65535, "invalid listener port")
    if args.authz:
        return "authz"
    url = urlsplit(args.upstream)
    require(url.scheme in ("http", "https") and url.hostname and url.port != 0 and url.username is None
            and url.path in ("", "/") and not url.query and not url.fragment, "provide an HTTP(S) origin only")
    require(url.hostname not in ("localhost", "127.0.0.1", "0.0.0.0") or
            (url.port or (443 if url.scheme == "https" else 80)) != args.port, "proxy would forward to itself")
    return "proxy"


def _home(args, channel):
    # A checkout cannot select a worker, its command hooks, or its credentials.
    path = args.home or os.environ.get(config.HOME_ENV) or Path.home() / config.DIR_NAME
    home = Path(path).expanduser().resolve()
    require(not args.source or Path(args.source).expanduser().is_dir(), "there is no such source folder")
    if not (home / "config.json").is_file():
        require(channel != "worker", "initialize the site and attach its gates first")
        require(not home.exists() or not any(home.iterdir()), "choose an empty or initialized site directory")
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.new_home(home, {"defender": {"providers": []}})
    if args.source:
        sources.name(home, args.source)
    cfg = config.load(home)
    require(cfg["mode"] == "enforce", "site is not enforcing. Review its mode before starting protection")
    defender = cfg["defender"]
    if args.ai and defender.get("gateway", {}).get("mode", "off") == "off":
        require(channel != "mcp" and sys.stdin.isatty(), "configure roles with immunity ai setup first")
        from ..defender import setup
        require(setup.run(argparse.Namespace(task="setup", home=str(home))) == 0, "AI setup incomplete")
        defender = config.load(home)["defender"]
    require("gateway" in defender or "auto" not in defender.get("providers", ()),
            "choose explicit AI permissions with immunity ai setup or immunity ai off first")
    return home


class _Attached(Engine):
    """Only the adapter uses this engine. Simulations and the worker cannot generate receipts."""
    last_decision = None

    def evaluate(self, event):
        result = super().evaluate(event)
        if not event.dry_run and result.enforced and not result.shed:
            self.last_decision = int(self.clock())
        return result


def receipts(engine):
    return {channel: seen for channel in CHANNELS
            if type(seen := engine.store.get("protect:last:" + channel)) is int}


def _report(engine, channel, stop):
    # No I/O, accounting queries or model requests on the decision path.
    previous = None
    while True:
        done = stop.wait(2)
        seen = engine.last_decision
        if seen is not None and seen != previous:
            try:
                engine.store.put("protect:last:" + channel, seen)
                if previous is None:
                    _note(f"{channel}: first enforced decision recorded by this process.")
                previous = seen
            except (OSError, sqlite3.Error):
                pass
        if done:
            return


def _check(engine, channel):
    if channel == "worker":
        return
    surface = "agent" if channel == "mcp" else "server"
    result = prepare.run(engine, surface=surface, check_only=True, headers_only=channel == "authz",
                         pinned=lambda: config.load(engine.home) == engine.config)
    if result["stage"] == "contracts_required":
        _note("No startup examples registered for this surface.")
    else:
        require(result["stage"] == "ready", "startup examples failed: " + result["stage"])
        _note(f"Local startup checks passed ({result['contracts']} cases).")


def _worker(engine, args):
    worker = Defender(engine, outbox=Outbox(engine.home, engine.config, engine.store))
    enabled = worker.settings.get("enabled", True)
    routes = [role for role in ("triage", "investigate", "advisory", "review")
              if enabled and any(worker.roster.gateway.allowed(p.name, role)
                                 for p in worker.roster.for_role(role))]
    try:
        worker.gap_author(scheduled=True)
    except ProviderError:
        pass
    else:
        routes.append("research")
    if routes:
        _note("Available AI roles (no inference test): " + ", ".join(routes))
    else:
        _note("No automatic AI route available. Local rules remain available.")
        if args.ai:
            _note("AI was requested. Check credentials, permissions and budgets before relying on it.")
    if enabled:
        _note(sources.outlook(engine, worker.roster) or "Source code not named. With --source FOLDER its packages are checked and its code is reviewed.")
    if not enabled:
        require(not args.worker, "the site's worker is disabled")
        _note("Background defense is disabled in this site.")
        return None
    return worker


@contextmanager
def _background(engine, channel, args):
    stop = threading.Event()
    with ExitStack() as resources:
        other = Engine.open(engine.home)
        resources.callback(other.store.close)
        expected = config.load(engine.home)
        require(other.config == expected, "site changed during startup")
        if channel == "authz":
            expected["server"]["authz_proxy"] = args.authz
        require(engine.config == expected, "site changed during startup")
        worker = _worker(other, args)
        if worker:
            # The worker owns its connection until even a slow in-flight review has ended.
            def run():
                with closing(other.store):
                    worker.serve(stop=stop)
            thread = threading.Thread(target=run, name="immunity-defender", daemon=True)
            thread.start()
            resources.pop_all()
    reporter = threading.Thread(target=_report, args=(engine, channel, stop), daemon=True)
    reporter.start()
    try:
        yield
    finally:
        stop.set()
        reporter.join()
        if worker:
            thread.join(timeout=5)


def _listen(engine, channel, args):
    from ..adapters import authz, http_proxy, mcp_proxy
    if channel == "mcp":
        _note("MCP stdio guard starting. Waiting for the first tool decision.")
        with _background(engine, channel, args):
            return mcp_proxy.run_proxy(engine, args.mcp, args.server[1:], clean_env=True)
    listen = ("127.0.0.1", args.port)
    with ExitStack() as resources:
        if channel == "authz":
            engine.config["server"]["authz_proxy"] = args.authz
            server = authz.make_server(engine, listen)
        else:
            from .. import waf, waf_policy
            policy = waf_policy.select(engine, args.upstream, args.waf_mode)
            observer = None
            if policy:
                observer = resources.enter_context(closing(waf.Shadow(engine.home, policy)))
                _note("Coraza request inspection: " + policy["mode"])
            server = http_proxy.make_server(engine, listen, args.upstream, waf_shadow=observer)
        resources.enter_context(server)
        if channel == "proxy":
            http_proxy.learn_self(engine, args.upstream)
        with _background(engine, channel, args):
            _note(f"{channel} listening on {listen[0]}:{server.server_port} in enforce mode. "
                  "Route traffic here. Waiting for the first decision.")
            server.serve_forever()
    return 0


def run(args):
    try:
        channel = _target(args)
        home = _home(args, channel)
        engine = _Attached.open(home)
        with closing(engine.store):
            _check(engine, channel)
            if args.worker:
                _note("Worker only. Enforcement requires attached application gates or hooks.")
                _worker(engine, args).serve()
                return 0
            return _listen(engine, channel, args)
    except KeyboardInterrupt:
        return 0
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error, ProviderError) as exc:
        _note("Protection not started. " + (str(exc) if isinstance(exc, Refused) else type(exc).__name__))
        return 2
