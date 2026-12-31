"""Command line: ``immunity <command>``.

Commands an operator runs by hand are here. Loosening actions (release,
retire, approve) exist only as commands for people; the AI defender has no
way to reach them.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__, config as cfg, ui
from .engine import Engine


_OPENED: list[Engine] = []


def _engine(args: argparse.Namespace) -> Engine:
    home = Path(args.home) if getattr(args, "home", None) else cfg.find_home()
    if not (home / "config.json").is_file():
        cfg.new_home(home)
    engine = Engine.open(home)
    _OPENED.append(engine)       # main() closes the database when the command is done
    return engine


def _outbox(engine: Engine) -> Any:
    try:
        from .outbox import Outbox
    except ImportError:
        return None
    return Outbox(engine.home, engine.config, engine.store)


def _defender(engine: Engine) -> Any:
    from .defender.loop import Defender
    return Defender(engine, outbox=_outbox(engine))


def _host_port(text: str, default_host: str = "127.0.0.1") -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return (host or default_host, int(port))


def _print(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


# ── setup ─────────────────────────────────────────────────
def cmd_init(args: argparse.Namespace) -> int:
    home = Path(args.home) if args.home else Path.cwd() / cfg.DIR_NAME
    overrides: dict[str, Any] = {}
    if args.mode:
        overrides["mode"] = args.mode
    first = not (home / "config.json").exists()
    if first:
        overrides["defender"] = {"providers": []}
    from . import sources
    try:
        cfg.new_home(home, overrides, again=args.recommended)
        if args.source:
            sources.name(home, args.source)
    except ValueError as exc:
        print(f"immunity: {exc}", file=sys.stderr)
        return 2
    if args.ai or (first and not args.no_ai and sys.stdin.isatty() and
                   input("Set up AI profiles and permissions now? [y/N] ").strip().lower() in ("y", "yes", "네")):
        from .defender.setup import run
        code = run(argparse.Namespace(task="setup", home=str(home)))
        if code:
            return code
    elif args.no_ai:
        from .defender.setup import run
        if run(argparse.Namespace(task="off", home=str(home))):
            return 2
    elif first and not args.source and sys.stdin.isatty() and (folder := sources.ask()):
        sources.name(home, folder)
    engine = Engine.open(home)
    _OPENED.append(engine)
    print(f"Initialized {home}")
    if first or args.recommended:
        print("On from the start: reports of records and content that were not for the client, experience from every attack, and more.")
        print("  config.json lists all of it. What each does: docs/deployment.md#what-to-turn-on")
    if args.upstream:
        from .adapters.http_proxy import learn_self
        served = learn_self(engine, args.upstream)
        if served:
            print("These decoy paths exist on your server and were switched off: " + ", ".join(served))
    from .defender.providers import Roster
    roster = Roster(engine.config, store=engine.store)
    if roster:
        print("AI profiles detected: " + ", ".join(p.name for p in roster.providers))
    else:
        print("AI defender: no model connected. Local rules and offline learning are available.")
        print("  Run immunity ai setup to connect a model and select its permissions.")
    if told := sources.outlook(engine, roster):
        print(told)
    elif first or args.recommended:
        print("Source code: not named. 'immunity init --source FOLDER' has its packages checked, and its code reviewed by a connected model.")
    if args.survey:
        return cmd_survey(argparse.Namespace(home=str(home), path=args.survey, json=False))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .ops.protect import receipts
    engine = _engine(args)
    status = engine.status()
    status["protect_last_decision"] = receipts(engine)
    defender = _defender(engine).status()
    if args.json:
        _print({"engine": status, "defender": defender})
        return 0
    print(ui.paint("Dynamic Immunity", "bold") + f"  {__version__}   home: {engine.home}")
    print(f"mode: {status['mode']}   fever: {'yes' if status['fever'] else 'no'}   rules loaded: {status['rules']}")
    for channel, seen in status["protect_last_decision"].items():
        print(f"protect {channel} · last recorded decision {ui.ago(seen)} (history only)")
    counts = status["principals"]
    print("clients: " + "  ".join(f"{ui.stage(s)} {counts[s]}" for s in ("normal", "watch", "quarantine", "blocked")))
    if dream := defender.get("dreaming"):
        active = ", ".join(dream["active"]) or "none"
        print(f"Defense memory {dream['status']} · recurring themes {active}")
    if (tracking := defender.get("hypotheses")) and tracking["total"]:
        print(f"Research predictions {tracking['total']} · tracking {tracking['tracking']} · due {tracking['due']} · "
              f"oldest delay {tracking['overdue_days']}d")
    if worker := defender.get("worker"):
        print(f"Worker lease {worker['lease']} · pending {defender['inbox'].get('pending', 0)} · "
              f"failed {defender['inbox'].get('failed', 0)}")
    if defender.get("evolution"):
        study = defender["evolution"]
        print(f"Defense experiment {study['generation']} · {study['trials']} trials · "
              f"{len(study['proposed'])} proposed · {len(study['conflicts'])} possible conflicts")
        if search := study.get("search"):
            print(f"Offline strategy {search['active']} · {search['result']} · "
                  f"{search['generation']} classroom rounds")
            if search.get("program"):
                print(f"Context search {search['program']} · focus {search.get('focus', 'reuse')}")
            if search.get("learner"):
                print(f"Active authored learner {search['learner']}")
    if authored := defender.get("authorship"):
        print(f"AI generation {authored['generation']} · learner changed {authored['learner_promoted']} · "
              f"research procedure changed {authored['researcher_promoted']}")
        if replay := authored.get("retention"):
            print(f"Regression checks · {replay['decks']} past panels · {replay['solved_contracts']} solved local "
                  f"contracts · {replay['rejected']} candidates rejected")
    if practice := defender.get("practice"):
        misses, total = practice["got_through_last_day"]
        remaining, archived = practice["open_at_end"]
        correct, exam = practice["exam"]
        print(f"Practice misses {misses}/{total} · remaining in archive {remaining}/{archived} "
              f"· exam covered {correct}/{exam}")
        if league := practice.get("league"):
            print(f"Red team reproduced {league['reproduced']} · closed {league['closed']} · "
                  f"replica differences {league['target']['different']}/{league['target']['checked']}")
        if practice.get("league_skipped"):
            print("League practice skipped · " + practice["league_skipped"])
    if defender.get("last_feed") and defender["last_feed"]["errors"]:
        print("Incomplete feed check · " + ", ".join(defender["last_feed"]["errors"]))
    priority = (defender.get("last_feed") or {}).get("kev")
    if priority:
        print(f"CISA KEV · {priority['status']} · inventory matches: {priority['matches'] if priority['matches'] is not None else 'unknown'}")
    if defender.get("last_update"):
        update = defender["last_update"]
        print(f"Last update · {update['name']} · {update['state']} · {update['approval']}")
    ab = status["antibodies"]
    print("antibodies: " + ("  ".join(f"{k} {v}" for k, v in sorted(ab.items())) or "none yet"))
    connected = [m for m in defender["models"] if m["state"] == "connected"]
    if connected:
        print("AI defender: " + ui.paint("on", "green") + "  (" + ", ".join(m["name"] for m in connected) +
              f")  runs today: {defender['runs_today']}")
    else:
        print("AI defender: no verified model. Local rules and offline learning are available.")
    for model in defender["models"]:
        if model["state"] != "connected":
            print(ui.paint(f"  {model['name']}: {model['state']} ({model['detail']})", "grey"))
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    engine = _engine(args)
    if args.id:
        incident = engine.store.incident(args.id)
        if not incident:
            print("No such incident.")
            return 1
        from .defender.tools import describe_event
        rows = engine.store.incident_events(args.id, limit=60)
        base = rows[0]["ts"] if rows else incident["opened"]
        print(ui.paint(incident["id"], "bold"), incident["principal"], ui.stage(incident["stage"]),
              f"{incident['events']} events")
        print(f"verdict: {incident['verdict'] or 'not reviewed yet'}")
        if incident["summary"]:
            print(incident["summary"])
        for action in incident["actions"]:
            print("  action:", json.dumps(action, ensure_ascii=False))
        for row in rows:
            line = describe_event(row, base)
            what = line["what"].split(">>", 1)[-1].rsplit("<<END", 1)[0]
            print(f"  +{line['t']:>7.1f}s  {ui.action(row['action']):<16} {ui.clip(what, 90)}")
        return 0
    rows = []
    for inc in engine.store.incidents(limit=args.limit):
        rows.append([inc["id"], inc["principal"], inc["stage"], inc["events"], inc["verdict"] or "-",
                     ui.ago(inc["updated"]), ui.clip(inc["summary"], 60)])
    print(ui.table(rows, ["incident", "client", "stage", "events", "verdict", "last seen", "summary"])
          if rows else "No incidents.")
    return 0


def cmd_antibody(args: argparse.Namespace) -> int:
    from .immune import lifecycle
    engine = _engine(args)
    if args.action == "list":
        # "applies to": everyone the rule matches, or only clients without good standing.
        rows = [[r["id"], r["state"], "everyone" if r["scope"] == "all" else "no standing", r["origin"], r["surface"],
                 r["hostile"], r["normal"], r["age"], ui.clip(r["title"], 48)] for r in lifecycle.summary(engine)]
        print(ui.table(rows, ["id", "state", "applies to", "origin", "surface", "hostile", "normal", "age", "title"])
              if rows else "No antibodies yet.")
        return 0
    if not args.id:
        print("Give an antibody id.")
        return 2
    if args.action == "show":
        _print(engine.store.antibody(args.id))
        return 0
    done = lifecycle.retire(engine, args.id) if args.action == "retire" else \
        lifecycle.report_false_positive(engine, args.id)
    print("Done." if done else "No such antibody.")
    return 0 if done else 1


def cmd_release(args: argparse.Namespace) -> int:
    engine = _engine(args)
    print("Released." if engine.release(args.principal) else "Nothing recorded for that client.")
    return 0


def cmd_escalate(args: argparse.Namespace) -> int:
    engine = _engine(args)
    _print(engine.escalate(args.principal, stage=args.stage, seconds=args.minutes * 60, reason=args.reason,
                           source="operator"))
    return 0


# ── running ───────────────────────────────────────────────
def _start_background(engine: Engine, args: argparse.Namespace) -> None:
    if not getattr(args, "no_defender", False):
        defender = _defender(engine)
        defender.start_thread(interval=5.0)
        names = [p.name for p in defender.roster.providers]
        print("AI profiles: " + (", ".join(names) if names else "none, local rules and learning available"))
    if getattr(args, "dashboard", None):
        from .dashboard.server import start as start_dashboard
        port = start_dashboard(engine, _outbox(engine), port=args.dashboard)
        print(f"Dashboard: http://127.0.0.1:{port}")


def _prepare(engine, wait, *, surface="server", check_only=False, headers_only=False):
    from .immune import prepare
    try:
        result = prepare.run(engine, wait, surface=surface, check_only=check_only, headers_only=headers_only,
                             pinned=lambda: cfg.load(engine.home) == engine.config)
    except (ValueError, KeyError, TypeError, OSError, OverflowError, RecursionError) as exc:
        result = {"stage": "invalid_configuration", "error": type(exc).__name__}
    _print(result)
    return 0 if result["stage"] == "ready" else 2


def cmd_prepare(args: argparse.Namespace) -> int:
    return _prepare(_engine(args), args.wait, surface=args.surface, check_only=args.check_only)


def cmd_flow_review(args: argparse.Namespace) -> int:
    import sqlite3
    import time
    from .control.flow_review import review_file
    try:
        if args.event_review:
            from .control.flow_evidence import review as review_events

            if (args.input is None or args.queue or args.queue_from is not None or args.timeline
                    or args.journal is not None or args.review_sample):
                raise ValueError("event review needs a separate closed file")
            _print(review_events(args.input, time.time(), labels=args.labels, feedback=args.event_feedback,
                                 policy=args.event_policy, references=args.show_references, after=args.event_after,
                                 audit=args.audit_additions, audit_feedback=args.audit_feedback))
            return 0
        if (args.event_feedback is not None or args.event_policy is not None or args.event_after
                or args.audit_additions or args.audit_feedback is not None):
            raise ValueError("event options need --event-review")
        if args.queue_from is not None and not args.queue:
            raise ValueError("the hourly boundary applies only to queues")
        if args.queue:
            from .control.flow_queue import review
            if args.input is None or args.timeline or args.journal is not None or args.review_sample:
                raise ValueError("a queue needs a separate file of completed hours")
            _print(review(args.input, time.time(), labels=args.labels, references=args.show_references,
                          start=0 if args.queue_from is None else args.queue_from))
            return 0
        if args.timeline or args.journal is not None or args.review_sample:
            from .control.flow_journal import review
            _print(review(args.input, time.time(), folder=args.journal, labels=args.labels,
                          references=args.show_references, sample=args.review_sample))
            return 0
        if args.input is None:
            raise ValueError("a flow file is required")
        _print(review_file(args.input, time.time(), labels=args.labels, references=args.show_references))
        return 0
    except (OSError, TypeError, ValueError, KeyError, ArithmeticError, IndexError, sqlite3.Error, RecursionError):
        print("Flow comparison unavailable. Check the private journal, closed windows, aliases, labels and profile.",
              file=sys.stderr)
        return 2


def cmd_review_schedule(args: argparse.Namespace) -> int:
    import time
    from .control.review_schedule import review

    try:
        if args.hourly:
            from .control.hourly_review import review as hourly_review
            if args.burst_budget:
                raise ValueError("hourly reviews use their own fixed allowance")
            _print(hourly_review(args.input, time.time(), flows=args.flows, policy=args.policy,
                                 feedback=args.feedback, warning_feedback=args.warning_feedback,
                                 compare=args.compare, baseline_feedback=args.baseline_feedback,
                                 baseline_warning_feedback=args.baseline_warning_feedback,
                                 corroborate=args.corroborate, candidate_feedback=args.candidate_feedback,
                                 baseline_corroborate=args.baseline_corroborate,
                                 baseline_candidate_feedback=args.baseline_candidate_feedback,
                                 references=args.show_references, after=args.after))
            return 0
        if (args.warning_feedback is not None or args.baseline_warning_feedback is not None
                or args.corroborate is not None or args.candidate_feedback is not None
                or args.baseline_corroborate is not None or args.baseline_candidate_feedback is not None):
            raise ValueError("warning feedback needs hourly review")
        _print(review(args.input, time.time(), flows=args.flows, policy=args.policy,
                      burst_budget=args.burst_budget, feedback=args.feedback,
                      references=args.show_references, after=args.after,
                      compare=args.compare, baseline_feedback=args.baseline_feedback))
        return 0
    except (OSError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        print("Review schedule unavailable. Check aliases, closed times, policy and tickets.", file=sys.stderr)
        return 2


def cmd_order_capture(args: argparse.Namespace) -> int:
    from .control.episode_order import capture

    try:
        _print(capture(args.parent))
        return 0
    except (OSError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        print("Cannot prepare ordered evidence. Check the version two parent.", file=sys.stderr)
        return 2


def cmd_learn_corroboration(args: argparse.Namespace) -> int:
    import time
    if args.parent is not None:
        from .control.correction import learn
    else:
        from .control.corroboration import learn

    try:
        path = args.parent if args.parent is not None else args.capture
        options = {}
        if args.check_coverage is not None:
            if args.parent is None:
                raise ValueError("coverage needs a parent policy")
            options["check_coverage"] = args.check_coverage
        _print(learn(args.history, path, args.plan, time.time(), flows=args.flows, **options))
        return 0
    except (OSError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        print("Cannot fit evidence. Check independent histories, tickets and projections.", file=sys.stderr)
        return 2


def cmd_flow_learn(args: argparse.Namespace) -> int:
    import time
    from .control.flow_learning import learn

    try:
        _print(learn(args.history, args.programs, time.time(), independent_gains=args.independent_gains,
                     check_later=args.check_later))
        return 0
    except (OSError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        print("Flow learning unavailable. Check independent closed histories, tickets and programs.",
              file=sys.stderr)
        return 2


def cmd_incident_review(args: argparse.Namespace) -> int:
    import sqlite3
    import time
    from .control.incident_review import review
    try:
        _print(review(args.input, time.time(), reference=args.reference, folder=args.journal,
                      labels=args.labels, feedback=args.feedback, references=args.show_references))
        return 0
    except (OSError, TypeError, ValueError, KeyError, ArithmeticError, IndexError, sqlite3.Error, RecursionError):
        print("Incident review unavailable. Check aliases, closed intervals, reference data and journal.",
              file=sys.stderr)
        return 2


def cmd_review_cycle(args: argparse.Namespace) -> int:
    import sqlite3
    import time
    from .control.daily_review import review
    try:
        _print(review(args.input, time.time(), name=args.profile, folder=args.journal,
                      feedback=args.feedback, references=args.show_references))
        return 0
    except (OSError, TypeError, ValueError, KeyError, ArithmeticError, IndexError, sqlite3.Error, RecursionError):
        print("Daily comparison unavailable. Check private storage, complete days, aliases, chosen tickets and profile.",
              file=sys.stderr)
        return 2


def cmd_workday_review(args: argparse.Namespace) -> int:
    import sqlite3
    import time
    from .control.workday_review import review
    try:
        _print(review(args.input, time.time(), folder=args.journal, references=args.show_references,
                      compare_load=args.compare_load))
        return 0
    except (OSError, TypeError, ValueError, KeyError, ArithmeticError, IndexError, sqlite3.Error, RecursionError):
        print("Workday review unavailable. Check closed UTC dates, aliases, scope, duplicates and private journal.",
              file=sys.stderr)
        return 2


def cmd_access_review(args: argparse.Namespace) -> int:
    import time
    from .control.access_review import review_file
    try:
        if args.contacts_per_account is not None and not args.compare_relations:
            print("--contacts-per-account requires --compare-relations", file=sys.stderr)
            return 2
        if args.compare_relations:
            if args.markers is not None:
                print("--markers requires --compare-budget", file=sys.stderr)
                return 2
            from .control.relation_review import compare
            _print(compare(args.input, time.time(), references=args.show_references,
                           depth=args.contacts_per_account or 1))
        elif args.compare_budget:
            from .control.access_allocation import compare
            _print(compare(args.input, time.time(), args.show_references, markers=args.markers))
        elif args.markers is not None:
            print("--markers requires --compare-budget", file=sys.stderr)
            return 2
        else:
            _print(review_file(args.input, time.time(), references=args.show_references))
        return 0
    except (OSError, TypeError, ValueError, KeyError):
        print("Invalid or incomplete access counts. Check ordering, windows, aliases and duplicate links.",
              file=sys.stderr)
        return 2


def cmd_waf(args: argparse.Namespace) -> int:
    import sqlite3
    import subprocess
    import zipfile
    from . import waf, waf_install, waf_policy
    from .control.model import Refused
    home = Path(args.home) if args.home else cfg.find_home()
    try:
        if not (home / "config.json").is_file():
            raise ValueError("initialize this home first")
        if args.task == "install":
            result = waf_install.install(home, args.crs_directory)
        elif args.task in ("validate", "mode", "review"):
            engine = _engine(args)
            if args.task == "review":
                result = waf_policy.review(engine, args.reference, args.label)
            elif args.task == "mode":
                result = waf_policy.set_mode(engine, _outbox(engine), args.mode)
            else:
                waf_policy.prepare_worker(home)
                result = waf_policy.validate(engine, _outbox(engine), args.input, args.upstream,
                                             args.on_error, args.timeout_ms)
        else:
            from contextlib import closing, nullcontext
            from .store import Store
            database = home / "immunity.db"
            store = Store(database, read_only=True) if database.is_file() else Store(":memory:")
            with closing(store):
                engine = Engine(home, store=store)
                if args.task == "status":
                    _print(waf_policy.status(engine))
                    return 0
                with (nullcontext() if args.recorded else waf.Worker(waf_install.installed(home)[0])) as worker:
                    result = waf.replay(engine, args.input, worker)
        _print(result)
        return 0
    except Refused as exc:
        print(f"WAF: {exc}", file=sys.stderr)
        return 2
    except (OSError, TypeError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError, zipfile.BadZipFile):
        print("WAF task failed. Check the initialized home, Go toolchain, pinned files and input format.",
              file=sys.stderr)
        return 2


def cmd_proxy(args: argparse.Namespace) -> int:
    from .adapters import http_proxy
    from . import waf_policy
    from .control.model import Refused
    engine = _engine(args)
    try:
        policy = waf_policy.select(engine, args.upstream, args.waf_mode)
        # A project-local home found by walking up the directory tree cannot
        # implicitly choose an executable. The bundled worker is pinned by the wheel.
        if (policy and not args.home and not os.environ.get(cfg.HOME_ENV)
                and engine.home != Path.home() / cfg.DIR_NAME and args.waf_mode is None):
            from .waf_install import BUNDLE
            manifest = BUNDLE / "manifest.json"
            if not manifest.is_file() or json.loads(manifest.read_bytes())["sha256"] != policy["pin"]:
                raise Refused("Choose the trusted WAF installation explicitly with --home.")
    except (OSError, TypeError, ValueError, KeyError) as exc:
        print(str(exc) if isinstance(exc, Refused) else "No verified local worker. Run immunity waf install first.",
              file=sys.stderr)
        return 2
    if policy:
        print("Coraza request inspection: " + policy["mode"], file=sys.stderr)
    if getattr(args, "prepare", None) is not None and _prepare(engine, args.prepare):
        return 2
    served = http_proxy.learn_self(engine, args.upstream)
    if served:
        print("Decoys switched off because your server serves these paths: " + ", ".join(served))
    _start_background(engine, args)
    listen = _host_port(args.listen, "0.0.0.0")
    # The edge's proxy speaks plain HTTP on both sides. With a certificate to serve, or a server
    # that is reached over TLS, this process is the proxy.
    plain = not (args.cert or args.key) and args.upstream.lower().startswith("http://")
    if args.engine == "edge" and not plain:
        print("immunity: the edge's proxy does not speak TLS: drop --cert and --key and name an http:// upstream, "
              "or leave --engine out", file=sys.stderr)
        return 2
    if args.engine != "python" and plain:
        from . import edge
        if args.engine == "edge" or edge.binary(engine) is not None:
            print(f"Guarding {args.upstream} on {listen[0]}:{listen[1]}  (mode: {engine.config.get('mode', 'enforce')}), "
                  f"with the edge as the proxy ({edge.binary(engine)}). --engine python has this process do it.", flush=True)
            try:
                return edge.judge(engine, listen, upstream=args.upstream, alone=bool(args.no_defender),
                                  **({"waf_pin": policy["pin"], "waf_approval": policy.get("approval")}
                                     if policy else {}))
            except FileNotFoundError as exc:
                print(f"immunity: {exc}", file=sys.stderr)
                return 2
            except KeyboardInterrupt:
                return 0
    shadow = None
    if policy:
        from .waf import Shadow
        try:
            shadow = Shadow(engine.home, policy)
        except (ValueError, OSError, TypeError):
            print("Unable to start the local WAF worker.", file=sys.stderr)
            return 2
    print(f"Guarding {args.upstream} on {listen[0]}:{listen[1]}  (mode: {engine.config.get('mode', 'enforce')})", flush=True)
    try:
        http_proxy.serve(engine, listen, args.upstream, certfile=args.cert or "", keyfile=args.key or "",
                         **({"waf_shadow": shadow} if shadow is not None else {}))
    except KeyboardInterrupt:
        pass
    finally:
        if shadow is not None:
            shadow.close()
    return 0


def cmd_authz(args: argparse.Namespace) -> int:
    from .adapters import authz
    if args.print_nginx:
        print(authz.NGINX_SNIPPET)
        return 0
    engine = _engine(args)
    if args.proxy:
        engine.config["server"]["authz_proxy"] = args.proxy
    if engine.config["server"]["authz_proxy"] not in ("nginx", "traefik", "envoy"):
        raise SystemExit("Select nginx, traefik or envoy for server.authz_proxy")
    if args.edge and engine.config["server"]["authz_proxy"] != "nginx":
        raise SystemExit("The referral edge requires nginx. Use --engine edge or --engine python directly.")
    if getattr(args, "prepare", None) is not None and _prepare(engine, args.prepare, headers_only=True):
        return 2
    _start_background(engine, args)
    listen = _host_port(args.listen)
    # With --edge this process is the engine an edge in front asks, so it judges.
    if args.engine != "python" and not (args.edge and args.engine == "auto"):
        from . import edge
        if args.engine == "edge" or edge.binary(engine) is not None:
            print(f"Authorization endpoint on {listen[0]}:{listen[1]}, judged by the edge ({edge.binary(engine)}). "
                  "--engine python has this process judge.", flush=True)
            try:
                return edge.judge(engine, listen, alone=bool(args.no_defender))
            except FileNotFoundError as exc:
                print(f"immunity: {exc}", file=sys.stderr)
                return 2
            except KeyboardInterrupt:
                return 0
    server = authz.make_server(engine, listen)
    print(f"Authorization endpoint on {listen[0]}:{listen[1]}")
    if args.edge:
        from . import edge
        companion = edge.Companion(engine)
        companion.start()
        print(f"Edge: policy and passed requests in {companion.directory}")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_edge(args: argparse.Namespace) -> int:
    from . import edge
    engine = _engine(args)
    policy = edge.snapshot(engine)
    out = args.out or (str(engine.home / edge.DIR_NAME / edge.POLICY_NAME) if args.write else "")
    if out:
        edge.write(policy, Path(out))
        edge.owners_key(engine)
        print(f"Wrote {out}: {len(policy['rules'])} rules, {len(policy['blocked'])} blocked, "
              f"{len(policy['suspect'])} under suspicion")
    else:
        _print(policy)
    return 0


def cmd_fleet(args: argparse.Namespace) -> int:
    from . import fleet
    engine = _engine(args)
    if args.action == "status":
        _print(fleet.status(engine))
        return 0
    try:
        token = fleet.token_of(engine)
    except ValueError as exc:
        print(f"immunity: {exc}", file=sys.stderr)
        return 2
    if args.action == "serve":
        host, _, port = (args.listen or "0.0.0.0:9292").rpartition(":")
        server = fleet.make_server(engine, (host or "0.0.0.0", int(port)), token,
                                   certfile=args.certfile or "", keyfile=args.keyfile or "")
        scheme = "https" if args.certfile else "http"
        print(f"Fleet hub '{fleet.node_name(engine)}' on {scheme}://{host or '0.0.0.0'}:{port}. "
              f"On each node: immunity fleet join {scheme}://THIS-MACHINE:{port}")
        if not args.certfile:
            print("No certificate was given: what nodes send can be read on the way. Use --certfile, "
                  "or a network nobody else is on.")
        hub = server.hub  # type: ignore[attr-defined]
        stop = threading.Event()

        def own() -> None:      # what the hub itself decides reaches the nodes without waiting for one to call
            while not stop.wait(2.0):
                try:
                    hub.collect()
                except Exception:
                    pass
        threading.Thread(target=own, daemon=True).start()
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            server.server_close()
        return 0
    if not args.url:
        print("immunity: fleet join needs the hub's address, for example https://hub.internal:9292", file=sys.stderr)
        return 2
    print(f"Node '{fleet.node_name(engine)}' keeps in step with {args.url}. Ctrl+C stops.")
    try:
        fleet.join(engine, args.url, cafile=args.cafile or "", report=print)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    from .adapters import claude_code
    return claude_code.main(home=args.home)


def cmd_install_hooks(args: argparse.Namespace) -> int:
    from .adapters import claude_code
    base = Path.home() if args.scope == "user" else Path.cwd()
    home = Path(args.home or os.environ.get(cfg.HOME_ENV) or base / cfg.DIR_NAME).expanduser().absolute()
    command = claude_code.hook_command(home)
    if not args.write:
        print("Add this to .claude/settings.json (project) or ~/.claude/settings.json (user),")
        print("or run again with --write to merge it for you:\n")
        _print(claude_code.settings_snippet(command))
        return 0
    path = base / ".claude" / "settings.json"
    try:
        if home.is_symlink() or (home / "config.json").is_symlink() or path.is_symlink() or path.parent.is_symlink():
            raise ValueError("untrusted hook path")
        if not (home / "config.json").exists():
            cfg.new_home(home)
        claude_code._home_for({"cwd": base}, home)
        backup = claude_code.install(path, command)
    except (OSError, ValueError, TypeError):
        print("Cannot install hooks. Check the selected home, settings and ownership.", file=sys.stderr)
        return 2
    print(f"Hook added to {path}" + (f" (previous version saved as {backup.name})" if backup else ""))
    return 0


def cmd_mcp_proxy(args: argparse.Namespace) -> int:
    from .adapters import mcp_proxy
    command = [c for c in args.command if c != "--"]
    if not command:
        print("Give the real server command after --", file=sys.stderr)
        return 2
    return mcp_proxy.run_proxy(_engine(args), args.name, command, session=args.session)


def cmd_mcp(args: argparse.Namespace) -> int:
    from .adapters import mcp_proxy
    engine = _engine(args)
    if args.action == "approve":
        ok = mcp_proxy.approve_pin(engine.store, args.server, args.tool)
        print("Approved." if ok else "No such tool is waiting.")
        return 0 if ok else 1
    rows = []
    for pin in engine.store.pins():
        state = "changed, held" if pin["pending_digest"] else ("approved" if pin["approved"] else "held")
        rows.append([pin["server"], pin["tool"], state, pin["digest"][:12], ui.ago(pin["updated"])])
    print(ui.table(rows, ["server", "tool", "state", "digest", "seen"]) if rows else "No tools pinned yet.")
    return 0


def cmd_defender(args: argparse.Namespace) -> int:
    engine = _engine(args)
    defender = _defender(engine)
    if args.action == "status":
        _print(defender.status())
    elif args.action == "once":
        # Recovery can requeue an in-flight item. Own the inbox before setup
        # and give it back immediately when this scheduled process finishes.
        if not defender.inbox.acquire(defender.owner):
            _print({"skipped": "another worker holds the inbox"})
            return 0
        try:
            defender.setup()
            _print(defender.tick(max_items=args.items))
        finally:
            defender.inbox.release(defender.owner)
    else:
        print("Defender running. Ctrl-C to stop.")
        try:
            defender.serve(interval=args.interval)
        except KeyboardInterrupt:
            pass
    return 0


def cmd_survey(args: argparse.Namespace) -> int:
    engine = _engine(args)
    print(f"Reviewing {args.path} ...")
    result = _defender(engine).survey(Path(args.path))
    if getattr(args, "json", False) or "error" in result:
        _print(result)
        return 1 if "error" in result else 0
    print(f"Reviewed by {result['by']}: {result['stack']}")
    print(f"  routes found: {result['routes']}   weak spots: {result['weaknesses']}")
    if result["sensitive_prefixes"]:
        print("  sensitive paths now guarded more strictly: " + ", ".join(result["sensitive_prefixes"]))
    for rule in result["rules"]:
        mark = ui.paint("observing", "green") if rule["accepted"] else ui.paint("not added", "grey")
        print(f"  {mark}  {rule['title']}  ({rule['reason']})")
    return 0


def cmd_contract(args: argparse.Namespace) -> int:
    from . import contract
    engine = _engine(args)
    active, waiting = engine.store.get(contract.ACTIVE), engine.store.get(contract.PENDING)
    if args.action == "show":
        _print({"active": active, "waiting": waiting, "refused": contract.refusals(engine)})
        return 0
    if args.action == "withdraw":
        _print({"withdrawn": contract.withdraw(engine, _outbox(engine))})
        return 0
    if args.file:
        try:
            data = json.loads(Path(args.file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Contract: {exc}", file=sys.stderr)
            return 2
        pages = data.get("contracts") if isinstance(data, dict) else data
        result = contract.request(engine, _outbox(engine), pages, "written by the operator", "operator")
    else:
        result = contract.draft(_defender(engine), Path(args.path))
    _print(result)
    return 0 if result.get("ok") else 1


def cmd_learn(args: argparse.Namespace) -> int:
    from .immune import synthesize
    engine = _engine(args)
    results = [r for surface in ("server", "agent") for r in synthesize.synthesize(engine, surface)]
    _print(results)
    return 0


def cmd_cycle(args: argparse.Namespace) -> int:
    _print(_defender(_engine(args))._handle("cycle", {}))
    return 0


def cmd_web_users(args: argparse.Namespace) -> int:
    from .immune import web_users
    home = Path(args.home) if args.home else cfg.find_home()
    if not (home / "config.json").is_file():
        print("Initialize the web service home first.", file=sys.stderr)
        return 2
    engine = _engine(args)
    try:
        if args.accept:
            result = web_users.accept(engine, *args.accept)
        elif args.forget:
            result = web_users.forget(engine, args.forget)
        else:
            result = web_users.review(engine, args.show)
        _print(result)
        return 0
    except (ValueError, KeyError, TypeError):
        print("Unknown or expired account history, or review evidence changed.", file=sys.stderr)
        return 2


def cmd_observer(args: argparse.Namespace) -> int:
    from .control import observation
    from .immune import library, observer

    home = Path(args.home) if args.home else cfg.find_home()
    if not (home / "config.json").is_file():
        print("Initialize this home first.", file=sys.stderr)
        return 2
    engine = _engine(args)
    try:
        if args.library:
            if args.enable or args.disable:
                result = library.configure(engine, args.enable)
            elif args.refresh:
                result = library.sync(engine, args.refresh)
            elif args.lookup:
                result = library.lookup(engine, args.lookup)
            else:
                result = library.status(engine)
        elif args.enable or args.disable or args.automatic:
            result = observer.configure(engine, args.enable or args.automatic, args.automatic)
        elif args.field_report:
            from .control import history_review
            result = history_review.report(engine.store, engine.clock())
        elif args.cases or args.pending:
            result = observation.cases(engine.store, engine.clock(), open_only=args.pending)
        elif args.label:
            result = observation.label(engine.store, engine.clock(), *args.label)
        elif args.start:
            result = observer.start(engine)
        elif args.freeze:
            result = observer.freeze(engine)
        elif args.request_review:
            result = observer.request_review(engine,_outbox(engine))
        elif args.research:
            from .defender.loop import Defender

            result = Defender(engine).invent(manual=True, sensor=True)
        elif args.brief:
            result = {"instructions": observer.SYSTEM, "data": observer.brief(engine)}
        elif args.submit:
            with Path(args.submit).open("rb") as f:
                raw = f.read(16385)
            if len(raw) > 16384:
                raise ValueError
            result = observer.write(engine, proposal=json.loads(raw))
        elif args.assess:
            result = observer.assess(engine)
        elif args.approve or args.discard or args.withdraw:
            result = observer.change(
                engine,
                args.approve or args.discard or args.withdraw,
                discard=bool(args.discard),
                withdraw=bool(args.withdraw),
            )
        else:
            result = observer.status(engine)
        _print(result)
        return 0
    except (ValueError, OSError, KeyError, TypeError, OverflowError, RecursionError):
        print("Check the central binding, study state, input and approval proof.", file=sys.stderr)
        return 2
    finally:
        engine.store.close()


def cmd_workflow(args: argparse.Namespace) -> int:
    from .immune import meaning, workflows

    home = Path(args.home) if args.home else cfg.find_home()
    if not (home / "config.json").is_file():
        print("Initialize the service home first.", file=sys.stderr)
        return 2
    engine = _engine(args)
    try:
        if (args.knowledge or args.share_symbols or args.tenant) and not args.study:
            raise ValueError
        if args.study:
            facts = meaning.read(args.knowledge, 256) if args.knowledge else []
            data = meaning.dataset(*(meaning.read(p) for p in args.study), facts=facts, share=args.share_symbols)
            if args.tenant:
                data["scope"] = workflows.scope(engine, args.tenant)
            result = {"id": meaning.register(engine, data)}
        elif args.follow or args.unfollow:
            result = workflows.follow(engine, args.follow or args.unfollow, bool(args.follow))
        elif args.collect:
            result = workflows.collect(engine, workflows.scope(engine, args.collect))
        elif args.metrics:
            result = workflows.metrics(engine, args.metrics)
        elif args.forget:
            result = workflows.forget(engine, args.forget)
        elif args.research:
            from .defender.loop import Defender

            result = Defender(engine).invent(manual=True, study_id=args.research, workflow=True)
        elif args.assess:
            result = meaning.evaluate(engine, args.assess)
        elif args.approve:
            result = workflows.activate(engine, *args.approve)
        elif args.withdraw:
            result = workflows.withdraw(engine, args.withdraw)
        elif args.show:
            result = workflows.review(engine, args.show)
        else:
            result = {
                "following": len(engine.store.get("workflow_watch", {})),
                "studies": [
                    dict(r)
                    for r in engine.store._all(
                        "SELECT id,state,created FROM workflow_studies ORDER BY created DESC"
                    )
                ],
            }
        _print(result)
        return 0
    except (KeyError, ValueError, TypeError, OSError, RecursionError, OverflowError):
        print("Check the workflow files, phase, model and approval digest.", file=sys.stderr)
        return 2
    finally:
        engine.store.close()


def cmd_web_profile(args: argparse.Namespace) -> int:
    from .immune import web_install, web_research, web_watch
    home = Path(args.home) if args.home else cfg.find_home()
    if not (home / "config.json").is_file():
        print("Initialize the web service home first.", file=sys.stderr)
        return 2
    engine = _engine(args)
    try:
        if not (args.prepare or args.retrain or args.stage or args.correct) and (args.train or args.calibrate or args.validate or args.study):
            raise ValueError
        if bool(args.retrain or args.stage or args.correct) != bool(args.regression):
            raise ValueError
        if args.stage:
            if args.study:
                raise ValueError
            result = web_watch.stage(engine, args.stage, args.train, args.calibrate, args.validate, args.regression)
        elif args.correct:
            if not args.validate or args.train or args.calibrate or args.study:
                raise ValueError
            result = web_install.prepare(engine,"correction",args.validate,args.correct,regression=args.regression)
        elif args.prepare or args.retrain:
            if not args.validate:
                raise ValueError
            result = web_install.prepare(engine, args.prepare or args.retrain, args.validate, args.train,
                                         args.calibrate, args.study, regression=args.regression)
        elif args.watch or args.stop_watch:
            result = web_watch.configure(engine, args.watch)
        elif args.refresh:
            result = web_watch.refresh(engine)
        elif args.discard:
            result = web_install.discard(engine, args.discard)
        elif args.approve or args.withdraw or args.rollback:
            result = web_install.change(engine, args.approve or args.withdraw or args.rollback,
                                        withdraw=bool(args.withdraw), rollback=bool(args.rollback))
        elif args.show:
            result = web_research.report(engine, args.show)
        else:
            result = web_install.status(engine)
            result["watch"] = web_watch.status(engine)
            result["studies"] = [dict(r) for r in engine.store._all(
                "SELECT id,created,phase FROM web_studies ORDER BY created DESC LIMIT 50")]
        _print(result)
        return int(bool((args.prepare or args.retrain or args.correct) and not result.get("proof")))
    except (KeyError, ValueError, OSError, OverflowError, RecursionError, TypeError):
        print("Web profile unchanged. Check the input files, active profile and approval digest.", file=sys.stderr)
        return 2


def cmd_signals(args: argparse.Namespace) -> int:
    from types import SimpleNamespace
    from .immune import discovery
    from .store import Store

    def read(path):
        with Path(path).open("rb") as handle:
            raw = handle.read(65537)
        discovery.require(len(raw) <= 65536)
        return json.loads(raw)

    try:
        if args.approve or args.withdraw:
            engine = _engine(args)
            _print(discovery.approve(engine, *args.approve) if args.approve else discovery.withdraw(engine, args.withdraw))
            return 0
        if args.propose:
            result = _defender(_engine(args)).invent(manual=True, signals=True)
            _print(result)
            return int(result.get("phase") != "grading")
        home = Path(args.home) if args.home else cfg.find_home()
        if not (home / "immunity.db").is_file() and not args.ingest:
            raise ValueError
        store = Store(home / "immunity.db", read_only=not (args.ingest or args.grade or args.observe))
        try:
            engine = SimpleNamespace(store=store, clock=time.time)
            if args.ingest:
                key = discovery.ingest(engine, read(args.ingest))
                result = {"id": key, "phase": discovery.report(engine, key)["phase"]}
            elif args.grade:
                result = {"phase": discovery.grade(engine, args.grade[0], read(args.grade[1]))}
            elif args.observe:
                result = {"findings": discovery.observe(engine, args.observe[0], read(args.observe[1])),
                          "published": False}
            elif store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='signal_studies'"):
                result = discovery.review(engine, args.review) if args.review else discovery.report(engine, args.show)
            else:
                raise ValueError
            _print(result)
            return 0
        finally:
            store.close()
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        _print({"error": "check the signal study, phase and input schema"})
        return 2


def cmd_benchmarks(args: argparse.Namespace) -> int:
    from .immune import benchmarks
    from .store import Store

    def read(path):
        with Path(path).open("rb") as handle:
            raw = handle.read(65537)
        benchmarks.require(len(raw) <= 65536)
        return json.loads(raw)

    try:
        if args.propose:
            result = _defender(_engine(args)).invent(manual=True, benchmark=True)
            _print(result)
            return int(result.get("state") != "proposed")
        home = Path(args.home) if args.home else cfg.find_home()
        if not (home / "immunity.db").is_file() and not args.ingest:
            raise ValueError
        from types import SimpleNamespace
        store = Store(home / "immunity.db", read_only=not (args.ingest or args.observe))
        try:
            context = SimpleNamespace(store=store, clock=time.time)
            if args.ingest:
                result = benchmarks.ingest(context, read(args.ingest))
            elif args.observe:
                result = benchmarks.observe(context, args.observe[0], read(args.observe[1]))
            elif store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='benchmark_studies'"):
                result = benchmarks.results(context, args.results) if args.results else benchmarks.report(context, args.show)
            else:
                raise ValueError
            _print(result)
            return 0
        finally:
            store.close()
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        _print({"error": "check the local home, study identifier and benchmark schema"})
        return 2


def cmd_hypotheses(args: argparse.Namespace) -> int:
    from types import SimpleNamespace
    from .immune import hypotheses
    from .store import Store
    home = Path(args.home) if args.home else cfg.find_home()
    path = home / "immunity.db"
    if not path.is_file():
        _print({"error": "no local database in this home"})
        return 2
    store = Store(path, read_only=not args.run)
    try:
        if not store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hypotheses'"):
            _print({"error": "run the updated worker once to initialize research memory"})
            return 2
        context = SimpleNamespace(store=store, config=cfg.load(home), clock=time.time)
        result = hypotheses.run(context) if args.run else hypotheses.report(context, args.show, before=args.before)
        _print(result)
        return int("skipped" in result or bool(args.show and not result["hypotheses"]))
    finally:
        store.close()


def cmd_dream(args: argparse.Namespace) -> int:
    from types import SimpleNamespace
    from . import dreaming
    from .store import Store
    home = Path(args.home) if args.home else cfg.find_home()
    path = home / "immunity.db"
    if not path.is_file():
        _print({"error": "no local database in this home"})
        return 2
    # Opening an Engine can expire rules. Inspection and consolidation
    # need neither an enforcement engine nor access to model clients.
    store = Store(path, read_only=not args.run)
    try:
        context = SimpleNamespace(store=store, config=cfg.load(home), clock=time.time)
        if args.months:
            _print({"months": dreaming.months(context)})
        elif args.run or args.preview:
            if not store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_journal'"):
                _print({"error": "run the updated worker once to initialize memory"})
                return 2
            _print(dreaming.run(context, preview=args.preview))
        else:
            _print(dreaming.report(context, topic=args.topic))
    finally:
        store.close()
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    from . import memory
    from .store import Store
    home = Path(args.home) if args.home else cfg.find_home()
    db = home / "immunity.db"
    if not db.is_file():
        _print({"error": "no local database in this home"})
        return 2
    store = Store(db, read_only=True)
    try:
        if not store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_journal'"):
            _print({"error": "start the updated worker once to initialize memory"})
            return 2
        _print(memory.report(store, kind=args.kind, subject=args.subject, before=args.before, limit=args.limit))
    except ValueError as exc:
        _print({"error": str(exc)})
        return 2
    finally:
        store.close()
    return 0


def cmd_outcomes(args: argparse.Namespace) -> int:
    from . import outcomes
    from .feeds import exposure
    engine = _engine(args)
    try:
        if not 1 <= args.days <= 366:
            raise ValueError("use a window from 1 to 366 days")
        added = 0
        if args.labels:
            path = Path(args.labels)
            if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
                raise ValueError("expected a local JSON array of at most 4 MiB")
            added = outcomes.ingest(engine, json.loads(path.read_bytes()))
        report = outcomes.report(engine, args.days, args.source, daily=args.daily)
        if args.continuity:
            end = engine.clock()
            report["continuity"] = outcomes.continuity(engine.store, max(0, end - args.days * outcomes.DAY),
                                                       end, args.source)
        report.update(added=added, exposure=exposure.context(engine)[1],
                      last_exposure_review=engine.store.get("exposure_review"))
        if args.assets:
            report["last_snapshot"] = engine.store.get("asset_exposure")
            report["asset_responses"] = engine.store.get("asset_responses", {})
        _print(report)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        _print({"error": "check the window (1 to 366 days) and the operator labels JSON schema"})
        return 2
    return 0


def cmd_evolve(args: argparse.Namespace) -> int:
    from .immune import evolution

    engine = _engine(args)
    if args.invent:
        result = _defender(engine).invent(manual=True)
        _print(result)
        return 1 if "skipped" in result or not any(
            r.get("result") == "valid" for r in result.get("children", [])) else 0
    if args.lineage:
        from .immune import hyper
        saved = hyper.installed(engine)
        _print({"history": saved.get("history", []), "champion": saved.get("champion"),
                "researcher": saved.get("researcher")})
        return 0
    if args.research:
        _print(engine.store.get("research_last", {}))
        return 0
    if args.last:
        latest = engine.store.get("evolution_last", {})
        _print(engine.store.get(f"evolution_run_{latest.get('generation', 0) % 16}", {}))
        return 0
    try:
        result = evolution.run(engine, outbox=_outbox(engine), preview=args.preview)
    except ValueError as exc:
        _print({"error": str(exc)})
        return 2
    _print(result)
    return 0


def cmd_arena(args: argparse.Namespace) -> int:
    """Run private exercises and manage the installation's defensive lessons."""
    from .defender.gateway import select
    from .immune import arena

    if (args.defenses or args.review_defenses or args.isolated) and args.surface != "server":
        _print({"error": "defense memory applies to the server arena"})
        return 2
    if args.defenses or args.review_defenses:
        from .immune import arena_memory
        engine = _engine(args)
        if args.review_defenses:
            arena_memory.request_reviews(engine, _outbox(engine))
        _print(arena_memory.status(engine))
        return 0
    if (args.remember or args.league_last or args.red_models or args.replica_only) and args.surface != "league":
        _print({"error": "--remember, --red-models, --replica-only and --league-last require --surface league"})
        return 2
    if args.surface == "league":
        from .immune import arena_league
        from .store import Store
        if args.attacker not in ("search", "model") or args.writer != "synth":
            _print({"error": "league uses synthetic workflows. Use evolve --invent for AI research after --remember"})
            return 2
        models = args.red_models or (2 if args.attacker == "model" else 0)
        if models and (args.league_last or args.replica_only):
            _print({"error": "read-only inspection cannot use model routes"})
            return 2
        if not 1 <= args.generations <= arena_league.MAX_ROUNDS:
            _print({"error": f"league requires 1..{arena_league.MAX_ROUNDS} generations"})
            return 2
        home = Path(args.home) if args.home else cfg.find_home()
        database = home / "immunity.db"
        if args.replica_only and not (home / "config.json").is_file():
            _print({"error": "replica inspection requires an initialized local home"})
            return 2
        if args.league_last:
            result = {"skipped": "no saved practice"}
            if database.is_file():
                store = Store(database, read_only=True)
                try:
                    result = store.get(arena_league.KEY + "_last", result)
                finally:
                    store.close()
        elif models:
            from .defender.loop import Defender
            result = Defender(_engine(args)).league(args.seed, args.generations, models, remember=args.remember)
        elif args.remember:
            result = arena_league.practice(_engine(args), args.seed, args.generations)
        else:
            store = Store(database, read_only=True) if database.is_file() else Store(":memory:")
            try:
                engine = Engine(home, store=store)
                if args.replica_only:
                    from .immune import arena_twin
                    target = arena_twin.inspect(engine)
                    result = {"mode": "replica_only", "target": target}
                    if not target["matched"]:
                        result["skipped"] = "replica did not match or policy changed"
                else:
                    result = arena_league.practice(engine, args.seed, args.generations, remember=False)
            finally:
                store.close()
        _print(result) if args.json else print(arena_league.report(result))
        return int("skipped" in result)
    if args.surface == "enterprise":
        from .control.arena import evaluate, report
        result = evaluate(args.seed, args.generations)
        _print(result) if args.json else print(report(result))
        return 0
    if args.surface == "agent":
        result = arena.spar_agent(seed=args.seed)
    elif args.surface == "exfil":
        result = arena.spar_exfil()
    else:
        source = _engine(args)
        settings = source.config["defender"]
        if "gateway" in settings and (args.defender_binary or args.defender_model):
            _print({"error": "use the configured simulation route"})
            return 2
        writer = arena.model_writer(args.defender_binary, args.defender_model, store=source.store) \
            if args.writer == "model" else None
        attacker_provider = None
        if args.attacker == "model":
            provider_name = args.attacker_provider or "atlas"
            model_name = args.attacker_model or ""
            try:
                legacy = None if "gateway" in settings else arena.model_attacker_provider(provider_name, model_name)
                attacker_provider = select(settings, source.store, "arena", name=args.attacker_provider,
                                           model=model_name, legacy=legacy)
            except ValueError as exc:
                _print({"error": str(exc)})
                return 2
            ok, detail = attacker_provider.available()
            if not ok:
                _print({"error": f"attacker provider not available: {detail}"})
                return 2
        result = arena.spar(generations=args.generations, profile=args.profile, seed=args.seed, writer=writer,
                            notice=args.notice, source=source, attacker=args.attacker,
                            source_decoy=args.source_decoy, early=args.early,
                            attacker_provider=attacker_provider, remember=not args.isolated)
        if "defenses" in result:
            from .immune import arena_memory
            result["defenses"]["approvals"] = arena_memory.request_reviews(source, _outbox(source))
    if args.json:
        _print(result)
    else:
        print(arena.format_report(result))
    return 0


def cmd_drill(args: argparse.Namespace) -> int:
    from .immune import drill
    result = drill.run(_engine(args))
    if args.json:
        _print(result)
    else:
        print(drill.format_report(result))
    return 0


def cmd_check_normal(args: argparse.Namespace) -> int:
    import os
    import sqlite3
    from types import SimpleNamespace

    from .defender.gateway import select
    from .defender.providers import AnthropicApi, OpenAICompatible, ProviderError
    from .immune import normal_check

    if args.model and not args.provider:
        _print({"error": "--model requires --provider"})
        return 2
    home = Path(args.home) if args.home else cfg.find_home()
    settings = cfg.load(home)["defender"]
    provider = None
    if "gateway" not in settings and args.provider == "anthropic":
        provider = AnthropicApi({"model": args.model, "max_tokens": 1024, "effort": "low"})
    elif "gateway" not in settings and args.provider == "atlas":
        if not args.model:
            _print({"error": "--provider atlas requires --model"})
            return 2
        key = os.environ.get("ATLASCLOUD_API_KEY")
        if not key:
            _print({"error": "ATLASCLOUD_API_KEY is not set"})
            return 2
        provider = OpenAICompatible(
            {"model": args.model, "max_tokens": 1024, "base_url": "https://api.atlascloud.ai/v1"},
            env={"OPENAI_API_KEY": key},
        )
    try:
        if args.provider:
            provider = select(settings, SimpleNamespace(path=home/"immunity.db"), "normal_check",
                              name=args.provider, model=args.model, legacy=provider)
        report = normal_check.check(home, provider=provider)
    except (OSError, ValueError, sqlite3.Error, ProviderError) as exc:
        _print({"error": str(exc)})
        return 2
    _print({"planner": args.provider or "builtin", **report})
    return 1 if report["matches"] else 0


def cmd_feed(args: argparse.Namespace) -> int:
    from .feeds import osv
    engine = _engine(args)
    packages = osv.inventory(Path(args.path)) if args.path else None
    defender = _defender(engine)
    result = defender.check_feeds(packages=packages, rules=not args.no_rules, immediate=True)
    _print(result)
    return 1 if result["errors"] else 0


def cmd_vaccine(args: argparse.Namespace) -> int:
    from . import vaccine
    engine = _engine(args)
    if args.action == "export":
        info = vaccine.export_pack(engine, Path(args.file), name=args.name or "")
        print(f"Wrote {info['antibodies']} antibodies to {args.file}\nsha256: {info['sha256']}")
        return 0
    if args.action == "revoke":
        info = vaccine.revoke_pack(engine, args.file)
        print(f"Withdrew {len(info['withdrawn'])} rule(s) from pack '{info['pack']}'."
              if info["known"] or info["withdrawn"] else "No pack of that name was imported here.")
        return 0
    info = vaccine.import_pack(engine, Path(args.file), expect_sha256=args.sha256 or "")
    _print(info)
    return 0 if info.get("ok") else 1


def cmd_keep(args: argparse.Namespace) -> int:
    """Requests that must keep working: no learned rule may refuse them."""
    from .immune import lifecycle
    engine = _engine(args)
    if args.action == "add":
        if not args.example:
            print('Give the request, for example: immunity keep add "GET /api/export?scope=mine&fmt=csv"')
            return 1
        text = " ".join(args.example)
        example: Any = json.loads(text) if text.lstrip().startswith("{") else text
        info = lifecycle.keep(engine, args.surface, example, source="operator")
        if info.get("error"):
            print("Not added: " + info["error"])
            return 1
        print(("Added: " if info["added"] else "Already on the list: ") + info["example"])
        for rule_id in info["withdrawn"]:
            print(f"  withdrew {rule_id}: it would have refused this request")
        return 0
    if args.action == "remove":
        done = bool(args.example) and args.example[0].isdigit() and engine.store.drop_keep(int(args.example[0]))
        print("Removed." if done else "Give the number shown by 'immunity keep list'.")
        return 0 if done else 1
    rows = [[k["id"], k["surface"], k["source"], k["origin"] or "-",
             ui.clip(k["example"] if isinstance(k["example"], str) else json.dumps(k["example"]), 90)]
            for k in engine.store.keeps()]
    print(ui.table(rows, ["#", "surface", "from", "rule", "request"]) if rows else
          "Nothing yet. Add requests that must keep working with: immunity keep add \"GET /path?query\"")
    return 0


def cmd_review_buttons(args: argparse.Namespace) -> int:
    from .outbox.interactions import serve

    try:
        serve(_outbox(_engine(args)), args.port)
    except (ValueError, OSError):
        print(
            "Check the button channel, verification keys, Discord buttons extra and loopback port.", file=sys.stderr
        )
        return 2
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    from .outbox import review

    engine = _engine(args)
    outbox = _outbox(engine)
    if outbox is None:
        print("The outbox is not available.")
        return 1
    if args.action == "show":
        item = outbox.get(args.id)
        if item:
            item["discussion"] = review.turns(outbox, args.id)
            if item["status"] == "pending":
                item["review"] = review.overview(outbox, item)
        _print(item or {"error": "unknown approval"})
        return 0 if item else 1
    if args.action in review.QUESTIONS:
        number = review.ask(outbox, args.id, args.action, args.question or "", channel=review.CLI, actor="cli")
        if not number:
            _print({"error": "Check the approval ID, status or question limit."})
            return 1
        review.process(outbox, number, _defender(engine))
        _print(next(r for r in review.turns(outbox, args.id) if r["id"] == number))
        return 0
    if args.action in ("approve", "deny"):
        ok = outbox.decide(args.id, "approved" if args.action == "approve" else "denied", by=args.by, via="cli")
        print("Recorded." if ok else "No such pending request.")
        if ok:
            item = outbox.get(args.id)
            if item and item["kind"] == "waf-enforcement":
                from . import waf_policy
                result = waf_policy.resolve(engine, outbox, item)
                _print(result)
                return int(args.action == "approve" and not result["done"]
                           and (engine.store.get(waf_policy.KEY) or {}).get("approval") != args.id)
            defender = _defender(engine)
            defender.outbox = outbox
            try:
                _print(defender.tick())
            finally:
                # Like "defender once", return only this short-lived process's lease.
                defender.inbox.release(defender.owner)
        return 0 if ok else 1
    rows = [
        [a["id"], a["kind"], ui.clip(a["title"], 60), ui.ago(a.get("created_at", time.time()))]
        for a in outbox.pending()
    ]
    print(ui.table(rows, ["id", "kind", "what", "asked"]) if rows else "Nothing is waiting for approval.")
    return 0


def cmd_canary(args: argparse.Namespace) -> int:
    from .sensors import canary
    engine = _engine(args)
    if args.action == "plant":
        for path in canary.plant(engine, Path(args.directory)):
            print(f"planted {path}")
        engine.bump_rules()
    else:
        changed = canary.check(engine)
        _print(changed)
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    from .dashboard.server import start as start_dashboard
    engine = _engine(args)
    port = start_dashboard(engine, _outbox(engine), port=args.port, block=False)
    print(f"Dashboard: http://127.0.0.1:{port}   Ctrl-C to stop.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    from .ops import update
    engine = _engine(args)
    if args.action == "list":
        _print(update.registered(engine))
        return 0
    result = update.request(engine, _outbox(engine), args.name, reason=args.reason)
    _print(result)
    return 0 if result.get("ok") else 1


def cmd_patch(args: argparse.Namespace) -> int:
    from .ops import patch
    engine = _engine(args)
    if args.action == "list":
        _print(patch.listing(engine))
        return 0
    defender = _defender(engine)
    result = patch.draft(engine, defender.roster, _outbox(engine), Path(args.repo),
                         weakness=None if args.all else args.weakness)
    _print(result)
    return 0 if result.get("ok") else 1


def cmd_spots(args: argparse.Namespace) -> int:
    from . import weak_spots
    engine = _engine(args)
    if args.action in ("dismiss", "reopen"):
        done = weak_spots.dismiss(engine, args.id, back=args.action == "reopen")
        print("Noted." if done else "Give the id of a weak spot shown by 'immunity spots list'.")
        return 0 if done else 1
    spots = [s for s in weak_spots.listing(engine) if args.id in ("", s["id"])]
    if args.action == "repair":
        chosen = [s for s in spots if s["state"] in (*weak_spots.PENDING, "known")]
        if not chosen:
            print("No weak spot to repair.")
            return 1
        result = weak_spots.repair(_defender(engine), chosen)
        if "in_hand" in result:
            print("A repair of this is being drafted already.")
            return 1
        _print(result)
        return 0 if any(result.get(means, {}).get("ok") for means in weak_spots.MEANS) else 1
    if args.action == "show" or args.json:
        _print(spots)
        return 0 if spots else 1
    rows = [[s["id"], s["state"], ui.plain(s["page"], 40), s["kind"], sum(r["passed"] for r in s["requests"]),
             ui.plain(", ".join("%s %s" % (t["means"], t["result"]) for t in s["tried"][-2:]) or "-", 50), ui.plain(s["title"], 60)] for s in spots]
    print(ui.table(rows, ["id", "state", "page", "kind", "got through", "tried", "weakness"]) if rows else
          "Nothing on record. A survey, or a client that shows a weakness, puts one here.")
    limit = weak_spots.daily(engine)
    print("\nRepairs start by themselves%s%s." % (
              ", up to %d a day (patch.daily)" % limit if limit else " (patch.automatic), the next one when you have answered the last",
              "" if weak_spots.source(engine) else ", once you say where the code is: immunity init --source FOLDER") if limit != 0 else
          "\nRepairs start by hand: immunity spots repair [ID]. Set patch.automatic to have them start by themselves.")
    if ((engine.config.get("server") or {}).get("owners") or {}).get("mode", "off") == "off":
        print("Answers with somebody else's records are not looked for, so they are missing here. Set server.owners.mode to observe.")
    return 0


def cmd_experience(args: argparse.Namespace) -> int:
    from . import experience, lessons
    from .defender.providers import ProviderError
    engine = _engine(args)
    book = engine.store.get(experience.PLAYBOOK) or experience.blank()
    try:
        if args.action == "status":
            _print(lessons.status(engine))
        elif args.action == "serve":
            _teach(engine, args)
        elif args.action == "case":
            _one_file(args)
            print(f"sha256 {experience.save(Path(args.files[0]), {'format': experience.FORMAT, **experience.case(engine, args.name or engine.home.parent.name)})}")
            print("The file holds recorded requests of this service. Keep it within your organization.")
        elif args.action == "learn":
            if not args.files:
                raise ValueError("name one or more files written by 'immunity experience case'")
            for path in args.files:
                book = experience.study(_defender(engine).roster, book, experience.load(Path(path), "case"))
                engine.store.put(experience.PLAYBOOK, book)
                last = book["history"][-1]
                print(f"generation {book['generation']}, {last['service']}: " + ("the guide was replaced" if last["adopted"] else "the guide stays") +
                      f". Harmful requests that would get past: {last['before']['left']:.0%} before, {last['after']['left']:.0%} after")
        elif args.action == "save":
            _one_file(args)
            print(f"sha256 {experience.save(Path(args.files[0]), book)}")
        elif args.action == "use":
            _one_file(args)
            engine.store.put(experience.PLAYBOOK, experience.load(Path(args.files[0]), "playbook"))
            print("Taken over. 'immunity experience foresee' writes rules for this service with it.")
        elif args.action == "foresee":
            result = experience.foresee(_defender(engine))
            if "error" in result:
                print(result["error"])
                return 1
            for rule in result["rules"]:
                mark = ui.paint("observing", "green") if rule["accepted"] else ui.paint("not added", "grey")
                print(f"  {mark}  {ui.plain(rule['title'], 120)}  ({ui.plain(rule['reason'], 160)})")
        else:
            print(f"generation {book['generation']}, {len(book['cases'])} case(s) on record\n\n{ui.plain(book['guide'], experience.GUIDE)}")
    except (OSError, ValueError, ProviderError) as exc:
        print(f"{exc}")
        return 1
    return 0


def _teach(engine: Engine, args: argparse.Namespace) -> None:
    from . import fleet, lessons
    if lessons.settings(engine)["hub"]:
        raise ValueError("experience.hub names another guard as the teacher. Leave it empty on the guard that teaches")
    host, port = _host_port(args.listen or "127.0.0.1:9293")
    server = fleet.make_server(engine, (host, port), lessons.token(engine), certfile=args.certfile or "", keyfile=args.keyfile or "", hub=lessons.Teacher(engine))
    scheme = "https" if args.certfile else "http"
    print(f"Teaching on {scheme}://{host}:{port}. On each service: \"experience\": {{\"auto\": true, \"hub\": \"{scheme}://THIS-MACHINE:{port}\"}}")
    print("Cases hold recorded requests." + ("" if args.certfile else " Without --certfile anybody on the way can read them.") +
          " 'immunity defender run' on this guard does the learning.")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def cmd_owners(args: argparse.Namespace) -> int:
    from . import owners
    engine = _engine(args)
    mode, rows = owners.Owners(engine).mode, owners.summary(engine)
    if args.json:
        _print({"mode": mode, "pages": rows})
        return 0
    print(ui.table([[ui.plain(r["page"], 60), ui.plain(r["field"], 40), r["clients who get several"]] for r in rows], ["page", "field that names the owner", "clients who get several"])
          if rows else "No page is known to hand out owned records yet.")
    print({"off": "\nThe proxy reads no answers. Set server.owners.mode to observe to let it learn.",
           "observe": "\nAn answer with somebody else's records is reported and passed on. Set server.owners.mode to enforce to withhold it.",
           "enforce": "\nAn answer with somebody else's records is withheld."}.get(mode, "\nserver.owners.mode is not off, observe or enforce, so the proxy reads no answers."))
    return 0


def _one_file(args: argparse.Namespace) -> None:
    if len(args.files) != 1:
        raise ValueError("name exactly one file")


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run as run_demo
    return run_demo(args.name, fast=not args.slow, live=args.live, owner=_engine(args) if args.live else None)


def build_parser(parser_type=argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser = parser_type(prog="immunity", description="Dynamic Immunity: runtime defense that learns.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--home", help="data directory (default: nearest .immunity, else ~/.immunity)")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    def add(name: str, func: Any, help_text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func)
        return p

    from . import knowledge_cli
    knowledge_cli.register(add("knowledge", knowledge_cli.run, "trace local defense evidence and approved learning"))
    from .control import cli as control
    control.register(add("control", control.run, "cross-domain evidence, policy validation and site enforcement"))
    from .onboarding import cli as onboarding
    onboarding.register(add("onboard", onboarding.run, "discover products, learn and qualify new adapters"))
    from .defender import setup
    setup.register(add("ai", setup.run, "configure models, credentials, roles, data access and budgets"))
    from .control import gap_cli
    gap_cli.register(add("gaps", gap_cli.run, "find confirmed misses across tools and test advisory rules"))
    from .ops import adapt_cli, protect, response_cli, virtual_cli, watch_cli
    protect.register(add("protect", protect.run, "attach local protection and start the authorized worker"))
    watch_cli.register(add("watch", watch_cli.run, "collect bulletin IDs and corroborate automatic response plans"))
    virtual_cli.register(add("virtual", virtual_cli.run, "qualify and monitor temporary protection until verified repair"))
    adapt_cli.register(add("adapt", adapt_cli.run, "learn and approve supplemental alerts with or without source"))
    response_cli.register(add("respond", response_cli.run, "correlate advisories and qualify registered updates"))

    p = add("init", cmd_init, "create the data directory and check what is connected")
    ai = p.add_mutually_exclusive_group()
    ai.add_argument("--ai", action="store_true", help="run the interactive AI setup")
    ai.add_argument("--no-ai", action="store_true", help="disable model calls and keep local learning")
    p.add_argument("--upstream", help="your server's address, to learn which decoy paths it really serves")
    p.add_argument("--mode", choices=["enforce", "observe"])
    p.add_argument("--source", metavar="FOLDER", help="where the code of the application is: its packages are checked for published "
                                                      "vulnerabilities, and a connected model reviews it now and after changes")
    p.add_argument("--survey", metavar="PATH", help="also let the AI defender review your code at PATH")
    p.add_argument("--recommended", action="store_true", help="turn on in an existing installation what a new one starts with")

    p = add("prepare", cmd_prepare, "learn and verify configured examples before accepting traffic")
    p.add_argument("--wait", type=int, default=0, metavar="SECONDS", help="maximum wait for activation")
    p.add_argument("--check-only", action="store_true", help="test current decisions without proposing or promoting")
    p.add_argument("--surface", choices=("server", "agent"), default="server")
    p = add("review-schedule", cmd_review_schedule, "select one event per closed five minutes for local review only")
    p.add_argument("input", type=Path, help="ordered pseudonymous activity records")
    p.add_argument("--flows", action="store_true", help="accept the flow-review format instead")
    p.add_argument("--hourly", action="store_true", help="keep one fixed review and time a second within each closed hour")
    p.add_argument("--warning-feedback", type=Path, help="separate verdicts on future hourly warning tickets")
    p.add_argument("--baseline-warning-feedback", type=Path, help="verdicts on the hourly multiscale baseline warnings")
    p.add_argument("--corroborate", type=Path, help="audit a frozen supplemental hourly policy without replacing alerts")
    p.add_argument("--candidate-feedback", type=Path, help="separate grades for exact supplemental opportunities only")
    p.add_argument("--baseline-corroborate", type=Path, help="compare a prior supplemental policy on the same reviews")
    p.add_argument("--baseline-candidate-feedback", type=Path, help="separate grades bound to the prior policy")
    p.add_argument("--policy", type=Path, help="bounded offline scheduling weights in JSON")
    p.add_argument("--burst-budget", action="store_true", help="spend only the existing event review slots")
    p.add_argument("--feedback", type=Path, help="dated verdicts on scheduled tickets, for reporting only")
    p.add_argument("--compare", choices=("original", "multiscale", "sample"),
                   help="trace displaced selections against a fixed local baseline")
    p.add_argument("--baseline-feedback", type=Path, help="separate dated verdicts on baseline tickets")
    p.add_argument("--show-references", action="store_true", help="show local line numbers and review tickets")
    p.add_argument("--after", type=int, default=0, metavar="LINE", help="show references following this line")
    p = add("order-capture", cmd_order_capture, "prepare an offline ordered observation profile")
    p.add_argument("--parent", type=Path, required=True, help="version two supplemental rules to preserve")
    p = add("learn-corroboration", cmd_learn_corroboration, "refit bounded supplemental rules from local verdicts")
    p.add_argument("--history", nargs=4, type=Path, action="append", required=True,
                   metavar=("EVENTS", "REVIEWS", "WARNINGS", "CANDIDATES"),
                   help="repeat for each independent recording, including separate candidate judgements")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--capture", type=Path, help="empty-stage policy used for candidate tickets")
    source.add_argument("--parent", type=Path, help="use matching v2 or v4 tickets, including v4 extensions for rehearsal, context learning or repair")
    p.add_argument("--plan", type=Path, required=True, help="finite learning plan, including signed repair weights in di.refinement-study.v2")
    p.add_argument("--check-coverage", nargs=3, type=Path, action="append", metavar=("EVENTS", "REVIEWS", "WARNINGS"),
                   help="count reachable choices on separate recordings without candidate labels (preview only)")
    p.add_argument("--flows", action="store_true", help="read the flow-review format for all recordings")
    p = add("flow-learn", cmd_flow_learn, "compare offline proposals using dated reviews from independent recordings")
    p.add_argument("--history", nargs=2, type=Path, required=True, action="append", metavar=("FLOWS", "FEEDBACK"),
                   help="repeat for each independent, closed recording and its selected connection judgements")
    p.add_argument("--programs", type=Path, required=True, help="bounded observation and ranking programs in JSON")
    p.add_argument("--independent-gains", action="store_true",
                   help="require each added signal value to stand on previously missed incidents alone")
    p.add_argument("--check-later", nargs=3, action="append", type=Path, metavar=("FLOWS", "FEEDBACK", "LABELS"),
                   help="measure the frozen proposal and missed windows on a later closed recording")
    p = add("flow-review", cmd_flow_review, "compare frozen research scores on completed local network flows")
    p.add_argument("input", type=Path, nargs="?", help="new complete windows, omit only to revisit a journal")
    p.add_argument("--labels", type=Path, help="separate adjudicated source windows, never used for scoring")
    p.add_argument("--event-review", action="store_true", help="replay one selected connection per closed window")
    p.add_argument("--event-feedback", type=Path, help="dated judgements for exact selected tickets only")
    p.add_argument("--event-policy", type=Path, help="bounded offline event comparison programs in JSON")
    p.add_argument("--audit-additions", action="store_true",
                   help="review new policy alerts separately, show references only outside routine sampling")
    p.add_argument("--audit-feedback", type=Path, help="offline audit responses only, never used for learning")
    p.add_argument("--event-after", type=int, default=0, metavar="LINE",
                   help="with --show-references, list event tickets after this input line")
    p.add_argument("--timeline", action="store_true", help="include first-hit and temporal research comparisons")
    p.add_argument("--queue", action="store_true", help="compare two reviews per completed hour, requires origin_service")
    p.add_argument("--queue-from", type=int, metavar="HOUR", help="use earlier rows only as history, HOUR is Unix seconds divided by 3600")
    p.add_argument("--journal", type=Path, help="private folder for one tenant, retains a rolling 90-day timeline")
    output = p.add_mutually_exclusive_group()
    output.add_argument("--show-references", action="store_true", help="include up to 200 flagged local source aliases")
    output.add_argument("--review-sample", type=int, default=0, metavar="N",
                        help="blind sample of up to 200 unlabelled items, including unflagged ones")
    p = add("incident-review", cmd_incident_review, "compare advisory priorities for already grouped cases")
    p.add_argument("input", type=Path, nargs="?", help="new alerts in completed UTC 15-minute intervals")
    p.add_argument("--reference", type=Path, help="historical alerts for frequency estimates, separate cases")
    p.add_argument("--journal", type=Path, help="private folder dedicated to one organization and ranking profile")
    p.add_argument("--labels", type=Path, help="optional expert top ranks for retrospective evaluation only")
    p.add_argument("--feedback", type=Path, help="dated operator dispositions for a separate guarded comparison")
    p.add_argument("--show-references", action="store_true", help="include local case aliases and top contributions")
    p = add("review-cycle", cmd_review_cycle, "replay a daily review budget with delayed local verdicts")
    p.add_argument("input", type=Path, nargs="?", help="one pseudonymous group per line, ordered by closed UTC day")
    p.add_argument("--profile", required=True, choices=("nad-control", "nad-authored", "guide-control", "guide-authored"))
    p.add_argument("--journal", type=Path, help="private single-scope directory, one profile per journal")
    p.add_argument("--feedback", type=Path, help="dated verdicts for earlier selections only")
    p.add_argument("--show-references", action="store_true", help="show the retained local ticket aliases and scores")
    p = add("workday-review", cmd_workday_review, "compare offline daily reviews across five event types")
    p.add_argument("--compare-load", action="store_true", help="also simulate carrying unused reviews until Sunday")
    p.add_argument("input", type=Path, help="pseudonymous event summaries ordered by closed UTC day")
    p.add_argument("--journal", type=Path, help="private single-scope directory to continue from earlier dates")
    p.add_argument("--show-references", action="store_true", help="include local account aliases and observed changes")
    p = add("access-review", cmd_access_review, "prioritize pseudonymous access summaries offline")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--compare-budget", action="store_true", help="also simulate shifting 30 daily reviews between three closed intervals")
    mode.add_argument("--compare-relations", action="store_true",
                      help="compare a research observer on timed summaries with first and last offsets, without enforcement")
    p.add_argument("--contacts-per-account", type=int, choices=(1, 3),
                   help="show up to three ranked contacts within each chosen account in --compare-relations")
    p.add_argument("--markers", type=Path, help="separate exercise marks for comparison only, requires --compare-budget")
    p.add_argument("input", type=Path)
    p.add_argument("--show-references", action="store_true", help="include the local account aliases in each queue")
    p = add("waf", cmd_waf, "manage Coraza observation, validation and approved HTTP blocking")
    tasks = p.add_subparsers(dest="task", required=True)
    install = tasks.add_parser("install", help="install the web bundle or build a pinned worker with Go")
    install.add_argument("--crs-directory", type=Path, help="use an existing pinned CRS 4.31.0 checkout")
    tasks.add_parser("status", help="show policy, worker health, enforcement and recent disagreements")
    compare = tasks.add_parser("compare", help="replay an operator's JSONL locally, no network or enforcement")
    compare.add_argument("input", type=Path)
    compare.add_argument("--recorded", action="store_true", help="read existing WAF verdicts instead of running Coraza")
    validate = tasks.add_parser("validate", help="check labelled JSONL and request a site-bound approval")
    validate.add_argument("input", type=Path)
    validate.add_argument("--upstream", required=True)
    validate.add_argument("--on-error", choices=("di", "deny"), default="di")
    validate.add_argument("--timeout-ms", type=int, default=100)
    tasks.add_parser("mode", help="persistently suspend WAF enforcement on restart").add_argument(
        "mode", choices=("observe", "off"))
    review = tasks.add_parser("review", help="record an independent human verdict for a disagreement")
    review.add_argument("reference")
    review.add_argument("label", choices=("normal", "restricted", "unknown"))
    p = add("proxy", cmd_proxy, "guard a server by standing in front of it")
    protect.waf_arguments(p)
    p.add_argument("--prepare", type=int, metavar="SECONDS", help="require contract checks before listening")
    p.add_argument("--upstream", required=True, help="for example http://127.0.0.1:8000")
    p.add_argument("--listen", default="0.0.0.0:8080")
    p.add_argument("--cert")
    p.add_argument("--key")
    p.add_argument("--engine", choices=["auto", "edge", "python"], default="auto",
                   help="who is the proxy: immunity-edge, the same in Rust on every core, with this process beside it for "
                        "the rules (edge), or this process (python). auto, the default: the edge if it is installed or "
                        "built and neither side speaks TLS, else this process (docs/edge.md)")
    p.add_argument("--no-defender", action="store_true")
    p.add_argument("--dashboard", type=int, metavar="PORT")

    p = add("authz", cmd_authz, "answer allow/deny for nginx auth_request, Traefik forwardAuth or Envoy ext_authz")
    p.add_argument("--prepare", type=int, metavar="SECONDS", help="require header-only contracts before listening")
    p.add_argument("--listen", default="127.0.0.1:9191")
    p.add_argument("--edge", action="store_true",
                   help="keep edge/policy.json current and take in edge/passed.jsonl, for an edge in front")
    p.add_argument("--engine", choices=["auto", "edge", "python"], default="auto",
                   help="who judges: immunity-edge, the same engine in Rust on every core, with this process beside it "
                        "for the rules (edge), or this process (python). auto, the default: the edge if it is "
                        "installed or built, else this process (docs/edge.md)")
    p.add_argument("--proxy", choices=("nginx", "traefik", "envoy"), help="pin the trusted proxy header contract")
    p.add_argument("--print-nginx", action="store_true", help="print an nginx configuration snippet and exit")
    p.add_argument("--no-defender", action="store_true")
    p.add_argument("--dashboard", type=int, metavar="PORT")

    add("hook", cmd_hook, "Claude Code hook entry point (reads the hook JSON on stdin)")
    p = add("fleet", cmd_fleet, "several machines, one defence: serve (the hub), join URL (a node), status")
    p.add_argument("action", choices=["serve", "join", "status"])
    p.add_argument("url", nargs="?", help="for join: the hub's address")
    p.add_argument("--listen", help="for serve: HOST:PORT (default 0.0.0.0:9292)")
    p.add_argument("--certfile", help="for serve: a certificate, to answer over https")
    p.add_argument("--keyfile", help="for serve: its key, if not in the same file")
    p.add_argument("--cafile", help="for join: the certificate authority that signed the hub's certificate")
    p = add("edge", cmd_edge, "print the policy an edge in front of the engine enforces (see docs/edge.md)")
    p.add_argument("action", choices=["policy"])
    p.add_argument("--out", help="write it to this file instead")
    p.add_argument("--write", action="store_true",
                   help="write it where an edge of this installation reads it; it then follows the rules")

    p = add("install-hooks", cmd_install_hooks, "show or install the Claude Code hook")
    p.add_argument("--write", action="store_true")
    p.add_argument("--scope", choices=["project", "user"], default="project")

    p = add("mcp-proxy", cmd_mcp_proxy, "guard an MCP server: immunity mcp-proxy --name files -- <real command>")
    p.add_argument("--name", required=True)
    p.add_argument("--session")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = add("mcp", cmd_mcp, "list pinned MCP tools or approve a held one")
    p.add_argument("action", choices=["pins", "approve"])
    p.add_argument("server", nargs="?")
    p.add_argument("tool", nargs="?")

    p = add("status", cmd_status, "what the guard is doing right now")
    p.add_argument("--json", action="store_true")
    p = add("incidents", cmd_incidents, "attacks grouped per client; give an id for the full story")
    p.add_argument("id", nargs="?")
    p.add_argument("--limit", type=int, default=20)
    p = add("antibody", cmd_antibody, "learned rules: list, show, retire, false-positive")
    p.add_argument("action", choices=["list", "show", "retire", "false-positive"])
    p.add_argument("id", nargs="?")
    p = add("release", cmd_release, "clear a client's or session's state (operator only)")
    p.add_argument("principal")
    p = add("escalate", cmd_escalate, "tighten a client by hand")
    p.add_argument("principal")
    p.add_argument("--stage", choices=["watch", "quarantine", "blocked"], default="blocked")
    p.add_argument("--minutes", type=float, default=60)
    p.add_argument("--reason", default="operator decision")

    p = add("defender", cmd_defender, "the AI defender: run, once, status")
    p.add_argument("action", choices=["run", "once", "status"])
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--items", type=int, default=5)
    p = add("survey", cmd_survey, "let the AI defender review your own code and configuration")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p = add("contract", cmd_contract, "declare what each page accepts; enforced only after approval")
    p.add_argument("action", choices=["draft", "show", "withdraw"])
    p.add_argument("path", nargs="?", default=".", help="project the AI defender reads for a draft")
    p.add_argument("--file", help="use a contract you wrote instead of a model's draft")
    add("learn", cmd_learn, "propose rules from recent hostile events without a model")
    add("cycle", cmd_cycle, "advance antibodies: promote, reject, expire")
    from .memory import KINDS
    from .dreaming import TOPICS
    p = add("web-users", cmd_web_users, "inspect long-term authenticated account activity")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--show", metavar="REF", help="view masked account history and a proposed change")
    group.add_argument("--accept", nargs=2, metavar=("REF", "PROOF"), help="accept reviewed behavioral changes")
    group.add_argument("--forget", metavar="REF", help="remove this account history")
    from .immune.library import PLAN

    p = add("research-library", cmd_observer, "inspect or enable bounded public research retrieval")
    p.set_defaults(library=True)
    group = p.add_mutually_exclusive_group()
    group.add_argument("--enable", action="store_true", help="allow fixed public topic lookups")
    group.add_argument("--disable", action="store_true", help="stop retrieval and use of this cache")
    group.add_argument("--refresh", choices=tuple(PLAN), help="refresh due documents for a topic")
    group.add_argument("--lookup", choices=tuple(PLAN), help="inspect cached evidence")
    p = add("observer", cmd_observer, "study advisory sensors on operator-reviewed signals in a central home")
    p.set_defaults(library=False)
    group = p.add_mutually_exclusive_group()
    group.add_argument("--enable", action="store_true", help="enable local capture for manual studies")
    group.add_argument("--automatic", action="store_true", help="enable capture, studies and budgeted AI turns")
    group.add_argument("--disable", action="store_true", help="pause recording, scoring and research")
    group.add_argument("--cases", action="store_true", help="inspect recent signed signal summaries")
    group.add_argument("--field-report", action="store_true", help="compare recorded predictions to earlier local labels")
    group.add_argument("--pending", action="store_true", help="show only signals awaiting individual review")
    group.add_argument("--label", nargs=2, metavar=("ID", "VERDICT"), help="record normal or incident")
    group.add_argument("--start", action="store_true", help="reserve fresh disjoint cohorts")
    group.add_argument("--freeze",action="store_true",help="seal a manually directed campaign")
    group.add_argument("--request-review",action="store_true",help="request human approval through the configured outbox")
    group.add_argument("--research", action="store_true", help="run one authorized model turn")
    group.add_argument("--brief", action="store_true", help="export an aggregate research brief")
    group.add_argument("--submit", metavar="JSON", help="test an offline AI proposal")
    group.add_argument("--assess", action="store_true", help="open the independent panel after selection")
    group.add_argument("--approve", metavar="PROOF", help="enable only review scores")
    group.add_argument("--discard", metavar="ID", help="archive the current study")
    group.add_argument("--withdraw",metavar="PROOF",help="deactivate approved scores")
    p = add("workflow", cmd_workflow, "research business sequences and review advisory forecasts")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--study", nargs=3, metavar=("FIT", "DEV", "TEST"), help="queue a symbolic study")
    p.add_argument("--knowledge", metavar="JSONL", help="local symbolic knowledge triples and source names")
    p.add_argument("--tenant", help="bind a study to one application tenant for later approval")
    p.add_argument("--share-symbols", action="store_true", help="permit named terms and matching facts in research")
    group.add_argument("--collect", metavar="TENANT", help="queue completed local workflows once")
    group.add_argument("--metrics", metavar="TENANT", help="daily forecast errors and unknown operations")
    group.add_argument("--forget", metavar="ID", help="discard an inactive study")
    group.add_argument("--follow", metavar="TENANT", help="enable recurring workflow studies for one tenant")
    group.add_argument("--unfollow", metavar="TENANT", help="stop collecting future studies")
    group.add_argument("--research", metavar="ID", help="run one budgeted AI turn")
    group.add_argument("--assess", metavar="ID", help="grade the frozen selection")
    group.add_argument("--show", metavar="ID", help="inspect questions, evidence, model and results")
    group.add_argument("--approve", nargs=2, metavar=("ID", "PROOF"), help="activate advisory predictions only")
    group.add_argument("--withdraw", metavar="ID", help="stop using an approved forecast")

    p = add("web-profile", cmd_web_profile, "fit and verify a web model for a single protected service")
    group = p.add_mutually_exclusive_group()
    from .immune.web_install import KINDS as web_models
    group.add_argument("--prepare", choices=web_models, help="measure a model offline")
    group.add_argument("--retrain", choices=web_models, help="compare against the active profile without replacing it")
    group.add_argument("--rollback", metavar="PROOF", help="restore the preceding approved profile")
    group.add_argument("--watch", metavar="DIRECTORY", help="review new retraining inputs on each Defender cycle")
    group.add_argument("--stage", choices=(*web_models,"correction"), help="copy a training release to the configured watch directory")
    group.add_argument("--correct",metavar="JSONL",help="repair confirmed false positives on the approved model")
    group.add_argument("--stop-watch", action="store_true", help="stop automatic evaluation")
    group.add_argument("--refresh", action="store_true", help="evaluate a new local release now")
    group.add_argument("--discard", metavar="PROOF", help="drop a pending proposal")
    p.add_argument("--regression", action="append", default=[], metavar="JSONL",
                   help="prior validation cohort, repeat in original order")
    group.add_argument("--show", metavar="ID", help="read a representation study")
    group.add_argument("--approve", metavar="PROOF", help="activate the verified profile")
    group.add_argument("--withdraw", metavar="PROOF", help="remove the approved profile")
    p.add_argument("--study", nargs=2, metavar=("ID", "PROGRAM"), help="use a supported new context model")
    p.add_argument("--train", metavar="JSONL", help="trusted examples, labeled for history")
    p.add_argument("--calibrate", metavar="JSONL", help="separate clean examples")
    p.add_argument("--validate", metavar="JSONL", help="labeled independent requests")
    p = add("signals", cmd_signals, "research original detectors without changing live policy")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--ingest", metavar="JSON", help="register an aggregate development card")
    group.add_argument("--propose", action="store_true", help="spend one authorized research call on the queue")
    group.add_argument("--show", metavar="ID", help="show the study and its frozen definitions")
    group.add_argument("--grade", nargs=2, metavar=("ID", "JSON"), help="record development scores")
    group.add_argument("--observe", nargs=2, metavar=("ID", "JSON"), help="record independent measurements")
    group.add_argument("--review", metavar="ID", help="inspect eligible programs and paired evidence")
    group.add_argument("--approve", nargs=3, metavar=("ID", "KEY", "PROOF"), help="approve one reviewed program locally")
    group.add_argument("--withdraw", metavar="KEY", help="remove an operator-approved signal")
    p = add("benchmarks", cmd_benchmarks, "turn aggregate benchmark evidence into a registered research question")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--ingest", metavar="JSON", help="queue a local development scorecard")
    group.add_argument("--propose", action="store_true", help="use one budgeted research turn on the queue")
    group.add_argument("--show", metavar="ID", help="export a proposal for isolated evaluation")
    group.add_argument("--results", metavar="ID", help="check paired outcomes against the registered prediction")
    group.add_argument("--observe", nargs=2, metavar=("ID", "JSON"), help="record paired independent results")
    p = add("hypotheses", cmd_hypotheses, "inspect predictions or run due offline comparisons")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--show", metavar="ID", help="full frozen proposal and paired measurements")
    group.add_argument("--before", type=int, help="continue from next_before in the previous page")
    group.add_argument("--run", action="store_true", help="measure due predictions locally without a model")
    p = add("dream", cmd_dream, "inspect or consolidate local defense experience")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--preview", action="store_true", help="evaluate completed UTC days without saving")
    mode.add_argument("--run", action="store_true", help="commit today's local consolidation once")
    mode.add_argument("--topic", choices=TOPICS, help="inspect the evidence for one topic")
    mode.add_argument("--months", action="store_true", help="show up to five years of monthly counts")
    p = add("memory", cmd_memory, "read collection progress and the local defense history")
    p.add_argument("--kind", choices=KINDS)
    p.add_argument("--subject", help="source or fingerprint from a previous result")
    p.add_argument("--limit", type=int, default=30, help="1 to 200 entries per page")
    p.add_argument("--before", type=int, help="continue before this sequence number")
    p = add("outcomes", cmd_outcomes, "report separately measured service, incident and recovery outcomes")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--source", choices=("operator", "runtime", "replay", "loopback"))
    p.add_argument("--daily", action="store_true", help="include daily UTC buckets")
    p.add_argument("--continuity", action="store_true", help="report observation gaps and bounds for unknown outcomes")
    p.add_argument("--labels", help="ingest an operator-verified local JSON array")
    p.add_argument("--assets", action="store_true", help="include local package coordinates from the last scan")
    p = add("evolve", cmd_evolve, "compare defensive candidates on local evidence and operator contracts")
    view = p.add_mutually_exclusive_group()
    view.add_argument("--preview", action="store_true", help="evaluate candidates without submitting or remembering them")
    view.add_argument("--last", action="store_true", help="show the latest experiment and individual trials")
    view.add_argument("--research", action="store_true", help="show the last offline search comparison and audit")
    view.add_argument("--invent", action="store_true", help="write and audit new code with a research provider")
    view.add_argument("--lineage", action="store_true", help="inspect the model-authored source and publication history")
    p = add("drill", cmd_drill, "self-test: replay past attacks and variants against the guard only")
    p.add_argument("--json", action="store_true")
    p = add("check-normal", cmd_check_normal, "check learned rules for matches on operator-approved HTTP samples")
    p.add_argument("--provider", help="defender for the configured normal_check route, or a profile")
    p.add_argument("--model", help="override the Anthropic model or specify an Atlas Cloud model ID")
    p = add("arena", cmd_arena, "simulation: a model attacker and the defence evolve against each other, in memory")
    p.add_argument("--surface", choices=("server", "agent", "exfil", "enterprise", "league"), default="server")
    practice = p.add_mutually_exclusive_group()
    practice.add_argument("--isolated", action="store_true", help="server: ignore and leave training memory untouched")
    practice.add_argument("--defenses", action="store_true", help="server: inspect saved defensive lessons locally")
    practice.add_argument("--review-defenses", action="store_true",
                          help="server: recheck saved defenses against local examples and request eligible approvals")
    practice.add_argument("--remember", action="store_true", help="league: continue and save a synthetic curriculum")
    practice.add_argument("--replica-only", action="store_true", help="check the current replica without a learner or model")
    practice.add_argument("--league-last", action="store_true", help="league: show the most recent saved trials")
    p.add_argument("--red-models", type=int, choices=(1, 2, 3),
                   help="league: ask this many distinct research profiles for independent synthetic challenges")
    p.add_argument("--attacker", choices=("search", "scanner", "reader", "swarm", "model"), default="search",
                   help="many careless addresses, an agent driving scanners, one that read the source, "
                        "a planner with workers that re-plans within the day, "
                        "or a model that devises new variants each generation")
    p.add_argument("--attacker-provider", default="atlas",
                   help="with --attacker model: the provider for the attacker LLM (atlas, anthropic, openai, google)")
    p.add_argument("--attacker-model", default="",
                   help="with --attacker model: the model ID to use for the attacker")
    p.add_argument("--writer", choices=("synth", "model"), default="synth",
                   help="who writes the defence's rules: the built-in synthesizer, or the connected AI defender")
    p.add_argument("--defender-binary", default="", help="with --writer model: a claude-compatible command to call")
    p.add_argument("--defender-model", default="", help="with --writer model: the model to ask for")
    p.add_argument("--early", action="store_true",
                   help="try learning.contain_while_observing: proven rules refuse strangers while observing")
    p.add_argument("--source-decoy", action="store_true",
                   help="with --attacker reader: a decoy credential lies where the agent reads")
    p.add_argument("--generations", type=int, default=8, help="simulated days")
    p.add_argument("--profile", choices=("strict", "typical", "lenient"), default="typical",
                   help="how many spellings the model application accepts")
    p.add_argument("--notice", type=float, default=0.5, help="share of the campaign the defence gets to see")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--json", action="store_true")
    p = add("feed", cmd_feed, "check OSV and configured nginx, notify and queue eligible updates for approval")
    p.add_argument("path", nargs="?", help="project directory to read dependency files from")
    p.add_argument("--no-rules", action="store_true", help="only report; do not draft temporary rules")
    p = add("vaccine", cmd_vaccine, "share verified antibodies: export FILE, import FILE, revoke PACK-NAME")
    p.add_argument("action", choices=["export", "import", "revoke"])
    p.add_argument("file", help="a file to export to or import from; for revoke, the name of the pack")
    p.add_argument("--name")
    p.add_argument("--sha256", help="refuse the pack unless its hash matches")
    p = add("keep", cmd_keep, "requests that must keep working: list, add REQUEST, remove NUMBER")
    p.add_argument("action", nargs="?", choices=["list", "add", "remove"], default="list")
    p.add_argument("example", nargs="*", help='"GET /path?query", or {"tool": ..., "input": {...}} with --surface agent')
    p.add_argument("--surface", choices=["server", "agent"], default="server")
    p = add("review-buttons", cmd_review_buttons, "loopback receiver for signed Slack and Discord buttons")
    p.add_argument("--port", type=int, default=9191)
    p = add("approvals", cmd_approvals, "review, question or decide a pending request")
    p.add_argument(
        "action",
        nargs="?",
        choices=["list", "show", "approve", "deny", "info", "ask", "analyze", "research"],
        default="list",
    )
    p.add_argument("id", nargs="?")
    p.add_argument("--question", help="follow-up question for an open review")
    p.add_argument("--by", default="operator")
    p = add("canary", cmd_canary, "decoy files: plant DIR, check")
    p.add_argument("action", choices=["plant", "check"])
    p.add_argument("directory", nargs="?", default=".")
    p = add("dashboard", cmd_dashboard, "local web view of incidents, clients, antibodies and approvals")
    p.add_argument("--port", type=int, default=9190)
    p = add("update", cmd_update, "security updates: list registered commands, request NAME (runs after approval)")
    p.add_argument("action", choices=["list", "request"])
    p.add_argument("name", nargs="?", default="")
    p.add_argument("--reason", default="")
    p = add("patch", cmd_patch, "AI-drafted code fixes: list, draft (applied only after approval)")
    p.add_argument("action", choices=["list", "draft"])
    p.add_argument("--repo", default=".")
    p.add_argument("--weakness", type=int, default=0, help="index of the weak spot from the last survey")
    p.add_argument("--all", action="store_true", help="fix every weak spot from the last survey in one change")
    p = add("spots", cmd_spots, "weak spots of the application: what got through, what was tried, what was repaired")
    p.add_argument("action", nargs="?", default="list", choices=["list", "show", "repair", "dismiss", "reopen"])
    p.add_argument("id", nargs="?", default="", help="one weak spot; without it, all of them")
    p.add_argument("--json", action="store_true")
    p = add("experience", cmd_experience, "carry what other services went through over to this one, before its first attack")
    p.add_argument("action", nargs="?", default="show", choices=["show", "status", "case", "learn", "save", "use", "foresee", "serve"])
    p.add_argument("files", nargs="*", metavar="FILE", help="a case or a playbook")
    p.add_argument("--name", default="", help="what to call this service in its case")
    p.add_argument("--listen", default="", metavar="HOST:PORT", help="for serve: where the other services reach this guard (default 127.0.0.1:9293)")
    p.add_argument("--certfile", default="")
    p.add_argument("--keyfile", default="")
    p = add("owners", cmd_owners, "pages whose answers hold records of one owner, learned from the answers")
    p.add_argument("--json", action="store_true")
    p = add("demo", cmd_demo, "watch it work on a built-in sandbox: server, agent, cve, dashboard, all")
    p.add_argument("name", nargs="?", default="server", choices=["server", "agent", "cve", "dashboard", "all"])
    p.add_argument("--slow", action="store_true", help="pause between steps, for presenting")
    p.add_argument("--live", action="store_true", help="use the connected AI model instead of the scripted one")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra:
        # argparse cannot take "keep add --surface agent <request>": the request comes after an option.
        if args.command == "keep" and not any(part.startswith("--") for part in extra):
            args.example = list(args.example) + extra
        else:
            parser.error("unrecognized arguments: " + " ".join(extra))
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    from .operator import agent_session, read_only
    if agent_session() and args.func != cmd_hook and not read_only(args):
        print("This operation requires an operator session outside the guarded agent.", file=sys.stderr)
        return 2
    try:
        from .defender.providers import ProviderError
        return int(args.func(args) or 0)
    except ProviderError as exc:
        _print({"error": str(exc)})
        return 2
    finally:
        # Close what the command opened. An open SQLite file stays locked on Windows.
        while _OPENED:
            try:
                _OPENED.pop().store.close()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
