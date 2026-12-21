"""Configure the verifier separately. The scheduled worker cannot invoke the signing command."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sys

from .. import config
from ..control.model import parse, require
from ..defender.loop import Defender
from ..engine import Engine
from ..feeds import attestation
from ..outbox import Outbox
from . import virtual_patch, watch


def register(parser):
    sub = parser.add_subparsers(dest="task", required=True)
    sub.add_parser("run", help="poll configured bulletins and check automatic plans once")
    sub.add_parser("status", help="last watch snapshot, without contacting providers")
    demo = sub.add_parser("demo", help="create an isolated offline service and synthetic verifier")
    demo.add_argument("directory", type=Path)
    demo.add_argument("--mode", choices=("source", "runtime"), required=True)
    demo.add_argument("--target", required=True)
    demo.add_argument("--grouped", action="store_true", help="include two distinct risks for the same service")
    sign = sub.add_parser("attest", help="independent verifier only, read reviewed evidence from stdin")
    sign.add_argument("key_env")
    sign.add_argument("--panel", nargs=3, action="append", default=[], metavar=("SLOT", "TRAIN", "CHECK"))


def run(args):
    try:
        if args.task == "attest":
            limit = attestation.LIMIT
            report = parse(sys.stdin.buffer.read(limit+1), limit)
            result = attestation.attest(args.key_env, report, args.panel)
        elif args.task == "demo":
            from ..demo.watch import create
            result = create(args.directory, args.mode, args.target, grouped=args.grouped)
        else:
            home = Path(args.home) if args.home else config.find_home()
            require((home / "config.json").is_file())
            engine = Engine.open(home)
            with closing(engine.store):
                if args.task == "status":
                    result = watch.status(engine)
                else:
                    box = Outbox(home, engine.config, engine.store, clock=engine.clock)
                    result = watch.run(Defender(engine, outbox=box))
    except virtual_patch.ERRORS:
        print("Watch unavailable. Check configuration, separate keys and evidence.", file=sys.stderr)
        return 2
    if args.task == "attest":
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        return 0
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return int(args.task == "run" and (
        any(feed["state"] == "unavailable" for feed in result["feeds"].values())
        or any(row["update"] in ("incomplete", "qualification_failed") or row.get("witness", "verified") != "verified"
               or any(v["state"] in ("qualification_unavailable", "qualification_failed", "unavailable", "rejected")
                      for v in row.get("virtual", []))
               for row in result["assets"])))
