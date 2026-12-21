"""Manage supplemental alarms separately from policy, deployment and code review."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .. import config
from ..control.model import Refused, require
from ..defender.loop import Defender
from ..engine import Engine
from ..feeds import code_review
from ..immune import adapt
from ..outbox import Outbox


def register(parser):
    commands = parser.add_subparsers(dest="task", required=True)
    demo = commands.add_parser("demo", help="create an isolated two-round example home")
    demo.add_argument("directory", type=Path)
    demo.add_argument("--mode", choices=("source", "runtime"), required=True)
    demo.add_argument("--long-term", action="store_true", help="simulate months of activity and later feedback")
    pin = commands.add_parser("pin", help="print private source configuration for an already reviewed snapshot")
    pin.add_argument("--root", type=Path, required=True)
    pin.add_argument("--map", action="append", required=True, metavar="FACT=FILE")
    provider = pin.add_mutually_exclusive_group(required=True)
    provider.add_argument("--claude", type=Path, metavar="RESULTS", help="completed Claude review JSON")
    provider.add_argument("--survey", action="store_true", help="existing local survey for this root")
    for task, description in (
        ("learn", "test one proposal and request approval if it passes"),
        ("scan", "apply only the approved detector to later events"),
        ("status", "inspect evidence, decisions and recent alerts"),
        ("withdraw", "cancel pending and stop active supplemental alerts"),
    ):
        cmd = commands.add_parser(task, help=description)
        cmd.add_argument("service")


def run(args):
    try:
        if args.task == "demo":
            from ..demo.adapt import create
            data = create(args.directory, args.mode, long_term=args.long_term)
        else:
            home = Path(args.home) if args.home else config.find_home()
            require((home / "config.json").is_file(), "initialize an authorized home first")
            engine = Engine.open(home)
            with closing(engine.store):
                if args.task == "pin":
                    mapping = {}
                    for pair in args.map:
                        fact, sep, relative = pair.partition("=")
                        require(sep and relative not in mapping, "expected unique FACT=FILE pairs")
                        mapping[relative] = fact
                    data = dict(source=code_review.pin(engine.store, args.root, mapping, args.claude))
                else:
                    box = Outbox(home, engine.config, engine.store, clock=engine.clock)
                    if args.task == "learn":
                        data = adapt.learn(Defender(engine, outbox=box), args.service)
                    else:
                        action = {"scan": adapt.scan, "withdraw": adapt.withdraw, "status": adapt.status}
                        data = action[args.task](engine, box, args.service)
    except (*adapt.ERRORS, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, Refused) else "check the plan, review, ledgers and research route"
        print("Defense review unavailable: " + reason, file=sys.stderr)
        return 2
    print(json.dumps(data, ensure_ascii=True, indent=2))
    return int(data.get("state") in ("rejected", "insufficient_clean_evidence", "attempt_already_made",
                                     "stale", "paused"))
