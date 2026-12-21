"""Operator interface. No direct promotion or arbitrary command path."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sys

from .. import config
from ..control.model import Refused, exact, parse, require
from ..defender.loop import Defender
from ..engine import Engine
from ..outbox import Outbox
from . import virtual_patch as guard
from .response_cli import focus


def register(parser):
    sub = parser.add_subparsers(dest="task", required=True)
    demo = sub.add_parser("demo", help="create a disposable synthetic service")
    demo.add_argument("directory", type=Path)
    demo.add_argument("--mode", required=True, choices=("source", "runtime"))
    demo.add_argument("--target", required=True, help="web.request, agent.tool, mcp.call or an operation")
    demo.add_argument("--fail-health", action="store_true", help="simulate a failed permanent update")
    demo.add_argument("--grouped", action="store_true", help="include two distinct risks for the same service")
    for key in ("prepare", "status", "monitor", "withdraw"):
        cmd = sub.add_parser(key)
        cmd.add_argument("name")
        if key == "prepare":
            cmd.add_argument("--news", help="filter by a bulletin file or - for stdin")
        if key == "withdraw":
            cmd.add_argument("--false-positive", action="store_true")
    sub.add_parser("attest", help="authenticate a health report from stdin").add_argument("key_env")
    sub.add_parser("check", help="extra veto for an authenticated operation from stdin").add_argument("target")


def run(args):
    try:
        if args.task == "demo":
            from ..demo.virtual_patch import create
            result = create(args.directory, args.mode, args.target, args.fail_health, grouped=args.grouped)
        elif args.task == "attest":
            result = guard.attest(args.key_env, parse(sys.stdin.buffer.read(4097), 4096))
        else:
            home = Path(args.home) if args.home else config.find_home()
            require((home / "config.json").is_file(), "initialize an authorized home first")
            engine = Engine.open(home)
            with closing(engine.store):
                box = Outbox(home, engine.config, engine.store, clock=engine.clock)
                if args.task == "prepare":
                    result = guard.prepare(Defender(engine, outbox=box), args.name, focus=focus(args.news))
                elif args.task == "status":
                    result = guard.status(engine, args.name)
                elif args.task == "monitor":
                    result = guard.monitor(engine, box, args.name)
                elif args.task == "withdraw":
                    result = guard.withdraw(engine, box, args.name, false_positive=args.false_positive)
                else:
                    row = parse(sys.stdin.buffer.read(4097), 4096)
                    exact(row, ("actor", "resource", "qualifier"))
                    result = guard.check_operation(engine, args.target, **row)
    except guard.ERRORS as exc:
        reason = str(exc) if isinstance(exc, Refused) else "check deployment, evaluation, monitor or model settings"
        print("Temporary protection unavailable: " + reason, file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return int(result.get("decision") == "deny" or result.get("state") in (
        "stale", "unhealthy", "health_timeout", "expired", "false_positive", "rejected", "qualification_failed"))
