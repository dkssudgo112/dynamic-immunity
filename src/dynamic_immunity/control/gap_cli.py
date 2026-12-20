"""Explicit file-based commands. No background jobs, installation or promotion."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import time

from . import gaps
from .model import Refused, canonical, require


def register(parser):
    commands = parser.add_subparsers(dest="task", required=True)
    demo = commands.add_parser("demo", help="write synthetic batches to a new directory without a model call")
    demo.add_argument("directory", type=Path)
    export = commands.add_parser("export", help="read central sensor cases and leave external decisions empty")
    export.add_argument("directory", type=Path)
    export.add_argument("--tool", dest="tools", action="append", required=True)
    export.add_argument("--start", type=int, required=True, help="inclusive event time, Unix seconds")
    export.add_argument("--end", type=int, required=True, help="exclusive cutoff, including reviews")
    audit = commands.add_parser("audit", help="reconcile product decisions with separate verdicts")
    audit.add_argument("directory", type=Path)
    audit.add_argument("--show-references", action="store_true", help="include up to 100 local event references")
    propose = commands.add_parser("propose", help="freeze one ordered correlation on training evidence only")
    propose.add_argument("training", type=Path)
    source = propose.add_mutually_exclusive_group(required=True)
    source.add_argument("--local", action="store_true", help="deterministic baseline without any network calls")
    source.add_argument("--ai", action="store_true", help="one authorized research call with aggregate counts")
    propose.add_argument("--out", required=True, type=Path, help="new private candidate file")
    verify = commands.add_parser("verify", help="rebuild training evidence and test on a distinct later batch")
    verify.add_argument("--show-references", action="store_true")
    verify.add_argument("--html", type=Path, help="also save a standalone review report to a new file")
    shadow = commands.add_parser("shadow", help="recheck the proposal and write a manual-review queue only")
    for cmd in (verify, shadow):
        cmd.add_argument("training", type=Path)
        cmd.add_argument("validation", type=Path)
        cmd.add_argument("--candidate", required=True, type=Path)
    shadow.add_argument("incoming", type=Path)
    shadow.add_argument("--out", required=True, type=Path, help="new private JSONL file with review references")


def _home(args):
    from .. import config

    return Path(args.home) if args.home else config.find_home()


def _propose(args, training):
    from ..immune.gap_rules import propose

    if args.local:
        return propose(training)
    from ..defender.loop import Defender
    from ..engine import Engine

    home = _home(args)
    require((home / "config.json").is_file(), "configure a research profile in an initialized home first")
    engine = Engine.open(home)
    with closing(engine.store):
        return propose(training, Defender(engine).gap_author())


def execute(args, now):
    if args.task == "demo":
        from ..demo.gaps import create
        return create(args.directory)
    if args.task == "export":
        from ..store import Store
        with closing(Store(_home(args) / "immunity.db", read_only=True)) as store:
            return gaps.export_cases(store, args.directory, args.tools, args.start, args.end, now)
    if args.task == "audit":
        return gaps.audit(gaps.load(args.directory, now), references=args.show_references)

    from ..immune import gap_rules
    output = getattr(args, "out", None) or getattr(args, "html", None)
    if output is not None:
        require(output.parent.is_dir() and not output.exists() and not output.is_symlink(),
                "choose a new output file in an existing directory")
    training = gaps.load(args.training, now)
    if args.task == "propose":
        result = _propose(args, training)
        if result["state"] == "needs_independent_review":
            gaps.write_new(args.out, canonical(result["candidate"]) + b"\n")
        return result

    candidate = gaps.read_object(args.candidate)
    validation = gaps.load(args.validation, now)
    if args.task == "verify":
        result = gap_rules.verify(training, validation, candidate, references=args.show_references)
        result["audit"] = gaps.audit(validation)
        if args.html is not None:
            from .gap_report import render
            gaps.write_new(args.html, render(result).encode("utf-8"))
        return result

    incoming = gaps.load(args.incoming, now)
    result = gap_rules.shadow(training, validation, candidate, incoming)
    findings = result.pop("findings")
    gaps.write_new(args.out, b"".join(
        canonical(dict(item, scope=incoming.manifest["scope"], candidate=candidate["fingerprint"],
                       advisory=True)) + b"\n" for item in findings
    ))
    return result


def run(args):
    from ..defender.providers import ProviderError

    try:
        result = execute(args, time.time())
    except Refused as exc:
        print(f"Gap review refused: {exc}", file=sys.stderr)
        return 2
    except ProviderError:
        print("Gap proposal unavailable. Check the authorized research route and budget.", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, OverflowError):
        print("Invalid gap input, unavailable local evidence, output or model response.", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(result.get("state") in ("insufficient_clean_evidence", "rejected"))
