"""Operator-only access to local defense knowledge and optional replication."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit

from . import config, fleet, knowledge, knowledge_fleet, knowledge_view as view
from .control.model import require
from .engine import Engine
from .store import Store


def register(parser):
    sub = parser.add_subparsers(dest="task", required=True)
    sub.add_parser("status", help="read recent evidence and current coverage")
    sub.add_parser("reconcile", help="index retained local records, without changing decisions")
    items = sub.add_parser("list", help="recent nodes of a given type")
    items.add_argument("kind", choices=view.KINDS)
    items.add_argument("--limit", type=int, default=20)
    trace = sub.add_parser("trace", help="follow a node or local incident")
    root = trace.add_mutually_exclusive_group(required=True)
    root.add_argument("--id")
    root.add_argument("--incident")
    trace.add_argument("--depth", type=int, default=3)
    trace.add_argument("--limit", type=int, default=64)
    mirror = sub.add_parser("mirror", help="publish one site to a dedicated PostgreSQL database")
    mirror.add_argument("--site", required=True)
    server = sub.add_parser("serve", help="serve authorized defense suggestions only")
    server.add_argument("--listen", default="127.0.0.1:9293")
    server.add_argument("--certfile", default="")
    server.add_argument("--keyfile", default="")
    pull = sub.add_parser("pull", help="receive suggestions without sending logs or importing authority")
    pull.add_argument("url")
    pull.add_argument("--cafile", default="")
    pull.add_argument("--follow", action="store_true")


def _sync(engine, args):
    token = os.environ.get("IMMUNITY_KNOWLEDGE_TOKEN", "")
    require(len(token) >= max(32, fleet.MIN_TOKEN)
            and token not in (os.getenv(fleet.TOKEN_ENV), engine.config["fleet"].get("token")),
            "use a dedicated IMMUNITY_KNOWLEDGE_TOKEN (32+ characters)")
    if args.task == "serve":
        knowledge_fleet._mapping(engine, "publish")
        host, _, port = args.listen.rpartition(":")
        require(host == "127.0.0.1" or args.certfile and args.keyfile, "TLS required off loopback")
        server = fleet.make_server(engine, (host, int(port)), token, certfile=args.certfile,
                                   keyfile=args.keyfile, hub=knowledge_fleet.Publisher(engine))
        try:
            server.serve_forever(poll_interval=0.5)
        finally:
            server.server_close()
    else:
        url = urlsplit(args.url)
        require(url.hostname and not url.username and not url.password and not url.query and not url.fragment
                and url.path in ("", "/") and (url.scheme == "https" or
                (url.scheme == "http" and url.hostname == "127.0.0.1")), "expected HTTPS or loopback URL")
        # Deliberately do not forward host names, existing Fleet node names or installation paths.
        send = fleet.http_sender(args.url, token, "subscriber", cafile=args.cafile)
        while True:
            result = knowledge_fleet.pull(engine, send, "subscriber")
            print(json.dumps(result), flush=True)
            if not args.follow:
                break
            time.sleep(60)


def run(args):
    home = Path(args.home) if args.home else config.find_home()
    db = home / "immunity.db"
    local = args.task in ("status", "list", "trace")
    if not db.is_file() or not (home / "config.json").is_file() or (not local and not args.home):
        print("Specify an initialized operator --home.", file=sys.stderr)
        return 2
    try:
        store = Store(db, read_only=args.task not in ("pull", "reconcile"))
        try:
            engine = Engine(home, store=store)
            require(knowledge.enabled(engine) and view.ready(store), "enable knowledge and start the updated worker")
            if args.task == "status":
                result = view.overview(engine)
            elif args.task == "list":
                result = view.recent(store, engine.clock(), args.kind, args.limit)
            elif args.task == "trace":
                key = args.id or knowledge.ref(knowledge.LOCAL, "incident", args.incident)
                result = view.trace(store, engine.clock(), key, args.depth, args.limit)
            elif args.task == "reconcile":
                result = knowledge.reconcile(engine)
            elif args.task == "mirror":
                from .knowledge_postgres import publish
                result = publish(engine, args.site, os.environ.get("IMMUNITY_KNOWLEDGE_DSN"))
            else:
                _sync(engine, args)
                return 0
            print(json.dumps(result, indent=2))
        finally:
            store.close()
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        # DSNs, collector names and potentially hostile data must never enter error messages.
        print(f"Knowledge {args.task} failed ({type(exc).__name__}). Check settings and evidence.", file=sys.stderr)
        return 2
    return 0
