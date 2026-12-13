"""Guided and scripted first runs share the same checks, outputs and consent boundaries."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from ..control import gates, service
from ..control.model import digest, require
from ..defender import authors
from ..demo.onboarding import SPEC, paired, panel, product_spec
from . import adapter, discovery, kit, learning, plugins, setup, workflow


def options(parser):
    parser.add_argument("directory", nargs="?", help="new private configuration directory")
    parser.add_argument("--tenant")
    parser.add_argument("--system")
    parser.add_argument("--training")
    parser.add_argument("--intent", help="explicit spec, trust and nodes for six separate role templates")
    parser.add_argument("--openapi")
    parser.add_argument("--plugin", help="bundled plugin ID or local manifest path")
    parser.add_argument("--sha256", help="reviewed canonical manifest digest")
    parser.add_argument("--source", help="audit GET operation ID for paired examples")
    parser.add_argument("--provider", choices=("local", "defender", *authors.NAMES))
    parser.add_argument("--fallback", action="append", choices=authors.NAMES, default=[])
    parser.add_argument("--reviewer", choices=authors.NAMES)
    parser.add_argument("--reviewer-model")
    parser.add_argument("--model")
    parser.add_argument("--calls-per-day", type=int, default=4)
    parser.add_argument("--research", action="store_true", help="opt into periodic author calls")
    parser.add_argument("--example", action="store_true", help="local synthetic observation data only")
    parser.add_argument("--register", action="store_true", help="test and schedule the design job now")
    parser.add_argument("--non-interactive", action="store_true", help="never prompt")


def providers(engine, probe=None, model=None):
    defaults = (engine.config.get("defender") or {}).get("models") or {}
    models = {k: v for k, v in defaults.items() if k in authors.NAMES}
    if probe and model:
        models[probe] = model
    available = authors.inventory(models)
    if not probe:
        return {"providers": available, "model_calls": 0}
    route = authors.adapter_route({"provider": probe, "models": models}, engine.store, engine.clock())
    try:
        answer, count = adapter.fit(SPEC, panel("probe"), route, attempts=1)
        return {"provider": answer["author"], "state": "verified", "model_calls": count}
    except workflow.FAILURES:
        return {"provider": probe, "state": "check_failed", "model_calls": len(route.attempts)}


def _ask(question, default=""):
    print(f"{question} [{default}] " if default else f"{question} ", file=sys.stderr, end="", flush=True)
    line = sys.stdin.readline()
    require(line, "setup cancelled")
    return line.strip() or default


def _save(path, obj):
    gates.atomic_write(path, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode())


def summary(report):
    """Keep the interactive path readable. Redirected output stays machine-readable."""
    lines = [f"System  {report['system']}  ({report['mode']})",
             f"Input   {report['samples']} reviewed records, {report['source_hint']} format",
             "Scope   " + ", ".join(report["targets"]),
             f"Author  {report['author']}   Second decoder  {report['reviewer'] or 'off'}",
             f"Config  {report['registration']}"]
    if not report["configured"]:
        lines.append("One or more selected authors appear unavailable. Check 'immunity onboard providers'.")
    if report.get("kit"):
        lines.append(f"Client  {Path(report['registration']).parent / 'sdk' / 'product.py'}")
    if "trial" in report:
        trial = report["trial"]
        lines.append(f"Design  {trial['stage']}   Calls this trial  {trial.get('model_calls', 0)}")
        if "holdout" in trial:
            grade = trial["holdout"]
            lines.append(f"Arena   {grade['correct']} of {grade['rows']} held-out cases passed")
        lines.append("Design job registered. Start Defender in this home to keep learning.")
    elif report.get("error"):
        lines.append(f"Stopped  {report['error']}. {report['retry']}.")
    lines.append("No live policy activated.")
    return "\n".join(lines)


def paired_contract(spec, rows, source):
    doc = spec["openapi"]
    operations = {}
    for row in rows:
        key = row["request"]["operation"]
        require(operations.setdefault(key, row["target"]) == row["target"], "ambiguous operation target")
    if not source:
        found = [v["get"]["operationId"] for v in doc["paths"].values()
                 if isinstance(v.get("get"), dict) and v["get"].get("operationId")
                 and v["get"]["operationId"] not in operations]
        require(len(found) == 1, "choose the audit operation with --source")
        source = found[0]
    return {"operations": operations, "source": source}


def run(engine, outbox, args):
    interactive = not args.non_interactive and sys.stdin.isatty()
    if interactive:
        print("Dynamic Immunity | No keys needed here. Existing credentials stay with the provider.", file=sys.stderr)
    require(not args.example or not any((args.intent, args.training, args.openapi, args.source, args.sha256)),
            "example data cannot provision a deployment")
    require(not args.plugin or not any((args.openapi, args.source, args.intent)))
    require(not args.sha256 or args.plugin)
    intent = service.read(args.intent) if args.intent else None
    if args.example:
        if args.plugin:
            from ..demo import extensions
            require(args.plugin in (*plugins.NATIVES, "sample-vault"), "choose a bundled demo")
            spec = dict(extensions.specification(args.plugin), mode="observe")
            rows = extensions.examples(args.plugin, "example")
        else:
            spec = dict(product_spec(), mode="observe")
            rows = paired("example")
        training = "training.json"
    else:
        if intent is not None:
            require(not args.tenant and not args.system and not args.reviewer and not args.openapi and not args.source,
                    "supply the full trusted spec in the intent")
            spec = intent["spec"]
        else:
            spec = {"tenant": args.tenant or (_ask("Organization ID") if interactive else None),
                    "system": args.system or (_ask("System ID") if interactive else None), "mode": "observe"}
        location = args.training or (_ask("Path to reviewed training JSON") if interactive else None)
        require(location, "provide --training or --example")
        training = str(Path(location).resolve(strict=True))
        rows = service.read(training)
        require(isinstance(rows, list) and 0 < len(rows) <= discovery.LIMIT)
        if intent is None:
            spec["targets"] = sorted({row["target"] for row in rows})
            path = args.openapi or (_ask("Local OpenAPI JSON or plugin ID (optional)")
                                    if interactive and not args.plugin else None)
            plugin = args.plugin or (path if path in plugins.NATIVES else None)
            if plugin:
                spec["plugin"] = plugins.pin(plugin, args.sha256)
                path = None
            if path:
                spec["openapi"] = service.read(path)
            if not plugin and ("request" in rows[0] or args.source):
                require(path, "paired examples need a local OpenAPI document")
                spec["integration"] = paired_contract(spec, rows, args.source)
    require(type(args.calls_per_day) is int and 1 <= args.calls_per_day <= 16)
    selected = args.provider
    if interactive and not selected:
        choices = providers(engine)["providers"]
        print("Installed or configured, inference untested: " +
              ", ".join(p["name"] for p in choices if p["state"] == "unchecked"), file=sys.stderr)
        selected = _ask("Author (local, defender or provider name)", "local")
    selected = selected or "local"
    require(selected in ("local", "defender", *authors.NAMES))
    require(not args.fallback or selected in authors.NAMES, "fallback requires an explicit model provider")
    if intent is None:
        reviewer = args.reviewer
        if interactive and not reviewer:
            reviewer = _ask("Optional second provider for independent decoding")
        if reviewer:
            spec["reviewer"] = reviewer
    profile = discovery.capabilities(spec)
    ordered = discovery.samples(rows, profile)
    train, _ = learning.split(ordered)
    identified = discovery.identify(spec, train)
    discovered = discovery.discover([r["event"] for r in train], spec.get("openapi"))
    config = {"provider": selected, "spec": spec, "training": training, "calls_per_day": args.calls_per_day,
              "fallback": args.fallback, "research": args.research}
    if args.model:
        config["model"] = args.model
    if args.reviewer_model:
        require("reviewer" in spec, "choose a reviewer first")
        config["models"] = {spec["reviewer"]: args.reviewer_model}
    if interactive and not args.model and selected in ("openai", "google"):
        choice = _ask("Model ID (empty uses the provider environment)")
        if choice:
            config["model"] = choice
    route = authors.adapter_route(config, engine.store, engine.clock(), engine.config.get("defender"))
    reviewer = (authors.adapter_route(config, engine.store, engine.clock(), engine.config.get("defender"),
                                      reviewer=spec["reviewer"]) if "reviewer" in spec else None)
    directory = Path(args.directory) if args.directory else engine.home / "onboard" / digest(
        [profile["tenant"], profile["system"]])[:16]
    require(not directory.exists(), "directory exists, inspect or register its designer.json instead")
    review = {"stage": "prepared", "mode": profile["mode"], "system": profile["system"], "author": selected,
              "plugin": profile.get("interface", {}).get("plugin"),
              "format": identified["format"], "targets": profile["targets"], "samples": len(rows),
              "source_hint": discovered["source_type"], "api_methods": discovered["declared_methods"],
              "reviewer": spec.get("reviewer"),
              "configured": all(r is None or any(authors.ready(p) for p in r.providers) for r in (route, reviewer)),
              "registration": str(directory / "designer.json"), "active": False}
    if interactive:
        print(summary(review), file=sys.stderr)
        require(_ask("Save these private settings?", "no").lower() in ("yes", "y"), "setup cancelled")
    if intent is not None:
        templates = setup.templates(intent)
        templates["designer"].update(config)
        templates["validator"]["training"] = "training.json"
    else:
        templates = {"designer": config}
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    for role, cfg in templates.items():
        _save(directory / (role + ".json"), cfg)
    _save(directory / "spec.json", spec)
    if args.example:
        _save(directory / training, rows)
        if "plugin" in spec:
            _save(directory / "plugin.json", spec["plugin"]["manifest"])
    if "interface" in profile:
        review["kit"] = kit.generate(spec, directory / "sdk")
    if args.register or (interactive and _ask("Run the design trial and schedule it? Models may incur charges.",
                                              "no").lower() in ("yes", "y")):
        try:
            review["trial"] = workflow.register(engine, directory / "designer.json", outbox)
            review["stage"] = "registered"
        except workflow.FAILURES as exc:
            review.update(stage="review_required", error=type(exc).__name__, scheduled=False,
                          retry="Correct designer.json and run onboard register with that file")
    return review
