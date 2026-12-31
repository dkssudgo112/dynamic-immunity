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
    parser.add_argument("--provider", help="local, defender, or an approved author")
    parser.add_argument("--fallback", action="append", default=[])
    parser.add_argument("--reviewer")
    parser.add_argument("--reviewer-model")
    parser.add_argument("--model")
    parser.add_argument("--calls-per-day", type=int, help="a ceiling on calls per UTC day (none by default)")
    parser.add_argument("--research", action="store_true", help="opt into periodic author calls")
    parser.add_argument("--example", action="store_true", help="local synthetic observation data only")
    parser.add_argument("--register", action="store_true", help="test and schedule the design job now")
    parser.add_argument("--non-interactive", action="store_true", help="never prompt")


def providers(engine, probe=None, model=None):
    settings = engine.config.get("defender") or {}
    if "gateway" in settings:
        from ..defender.setup import probe_profile, status
        require(not model, "choose models in the AI profile")
        return probe_profile(engine, probe) if probe else status(engine)
    if settings.get("providers") == []:
        require(not probe, "AI disabled")
        return {"providers": [], "model_calls": 0}
    defaults = (engine.config.get("defender") or {}).get("models") or {}
    models = {k: v for k, v in defaults.items() if k in authors.NAMES}
    if probe and model:
        models[probe] = model
    available = authors.inventory(models)
    if not probe:
        return {"providers": available, "model_calls": 0}
    route = authors.adapter_route({"provider": probe, "models": models}, engine.store, engine.clock(), settings)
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


def start(args):
    """Interactive routing only. Each branch uses the same code as its unattended command."""
    print("Dynamic Immunity | Choose a first connection. Keep passwords and private keys out of this wizard.\n"
          "  1  Design a product adapter from reviewed examples\n"
          "  2  Prepare a new OpenTelemetry Collector and receiver\n"
          "  3  Add selected pipelines from an existing Collector\n"
          "  4  Draft profiles from an approved management directory\n"
          "  5  Pin a Restic repository for observation\n"
          "  6  Check an inventory or a directory of audit exports once\n"
          "  7  Prepare a Windows, Linux and macOS audit receiver and host profile\n"
          "  8  Connect a PostgreSQL or MySQL catalog with a read-only account\n"
          "  9  Prepare protected views for direct database clients\n"
          " 10  Enroll local QEMU virtual machines through libvirt\n"
          " 11  Enroll Apache Guacamole desktops from a JDBC directory\n"
          " 12  Protect HTTP and TCP services behind an Envoy gateway\n"
          " 13  Protect long-lived or server-first TCP sessions with continuous access checks\n"
          " 14  Compare a reference inventory and enroll approved audit exports", file=sys.stderr)
    kind = _ask("Connection", "1")
    require(kind in {str(n) for n in range(1, 15)}, "unknown connection type")
    if kind == "1":
        return "wizard"
    if kind not in ("4", "9"):
        args.tenant = _ask("Organization ID")
    if kind == "14":
        from .scope import prompt
        prompt(args, _ask)
        warning = "Create an inactive reference scope without reading products or calling a model?"
        task = "coverage-config"
    elif kind == "13":
        from .stream_access import prompt
        prompt(args, _ask)
        warning = "Prepare an inactive directory and session policy without starting any listener?"
        task = "stream-config"
    elif kind == "12":
        from .mesh import prompt
        prompt(args, _ask)
        warning = "Write an inactive inventory, signing template and filters without connecting to the services?"
        task = "mesh-config"
    elif kind == "11":
        from .guacamole import prompt
        prompt(args, _ask)
        warning = "Write a private draft without connecting, installing an extension or modifying access?"
        task = "guacamole-config"
    elif kind == "10":
        from .virtualization import prompt
        prompt(args, _ask)
        warning = "Write inactive libvirt settings without connecting or changing policy?"
        task = "libvirt-config"
    elif kind == "9":
        from .sql_views import prompt
        prompt(args, _ask)
        warning = "Draft SQL and worker files for DBA review without connecting, granting access or issuing keys?"
        task = "database-views"
    elif kind == "8":
        from .databases import PORTS
        args.group = _ask("Group ID", "dbs")
        args.output = _ask("New private inventory JSON file")
        args.driver = _ask("Driver (postgresql or mysql)", "postgresql")
        require(args.driver in PORTS)
        args.host = _ask("Approved database server host")
        args.port = int(_ask("Port", str(PORTS[args.driver])))
        args.catalog = _ask("Database for catalog reads")
        args.prefix = _ask("Literal database name prefix")
        args.ca = _ask("Server CA file beside the inventory", "server-ca.pem")
        args.username_env = _ask("Reader username environment variable name", "DI_PRODUCT_DB_USER")
        args.key_env = _ask("Reader password environment variable name", "DI_PRODUCT_DB_PASSWORD")
        args.max_age, args.channel, args.zone, args.map = 120, None, None, []
        args.activity, args.notify_above = False, 0
        if _ask("Use an existing trusted di_directory and di_events projection?", "no").lower() in ("yes", "y"):
            args.zone = _ask("Trust zone")
            args.channel = _ask("Dedicated channel")
            args.map = _ask("Reviewed space-separated mappings EVENT=database.FACT").split()
            require(args.map)
        elif _ask("Include read-only aggregate activity counters?", "no").lower() in ("yes", "y"):
            args.activity = True
            args.notify_above = int(_ask("Minimum operations per second for surge notices (0 disables)", "0"))
        warning = "Write this inactive inventory without opening the database?"
        task = "database-config"
    elif kind == "7":
        args.group = _ask("Group ID", "hosts")
        args.directory = _ask("New private output directory")
        args.endpoint = _ask("Observer HTTPS origin including port")
        args.listen = _ask("Observer bind IPv4 address", "127.0.0.1")
        args.dns_suffix = _ask("Dedicated DNS suffix for client certificates")
        args.peer = _ask("Optional exact client DNS names separated by spaces").split()
        args.inputs = _ask("Optional file of reviewed channel selectors") or None
        args.windows = _ask("Windows event channels, space-separated ALIAS=CHANNEL").split()
        args.linux = _ask("Linux journal units, space-separated ALIAS=UNIT.service").split()
        args.macos = _ask("macOS log subsystems, space-separated ALIAS=SUBSYSTEM").split()
        args.max_age, args.member_limit = 120, 512
        warning = "Write the shared audit profile and inactive receiver settings?"
        task = "host-config"
    elif kind == "6":
        args.inventory = _ask("Authorized inventory or export directory")
        args.scope, args.peer = None, []
        args.interval, args.reviewed, args.require_gates, args.provider = None, None, False, "local"
        warning = "Run this inventory once, including its configured reads, designs, delivery and notifications?"
        task = "connect"
    elif kind == "4":
        args.inventory = _ask("Local inventory file with approved directory grants")
        args.output = _ask("New private draft path beside that file")
        warning = "Query the configured directories and save observation profiles?"
        task = "fleet-draft"
    elif kind == "5":
        args.group = _ask("Group ID", "backups")
        args.source = _ask("Local repository source JSON with environment variable names")
        args.output = _ask("New private inventory path beside that file")
        args.tag = _ask("Authorized snapshot tag")
        args.max_age = int(_ask("Maximum backup age in seconds", "86400"))
        warning = "Read the repository ID using the configured grant and save a draft?"
        task = "restic-draft"
    else:
        from .collector import COMPONENT, _base, _config
        from .telemetry import SIGNALS
        args.group = _ask("Group ID", "apps")
        args.directory = _ask("New private output directory")
        args.endpoint = _ask("Observer HTTPS origin including port")
        args.listen = _ask("Observer bind IPv4 address", "127.0.0.1")
        args.peer = _ask("Authorized client certificate DNS name")
        args.instances = _ask("Require an instance ID for every source?", "no").lower() in ("yes", "y")
        args.max_age, args.retire_after, args.member_limit = 300, 0, 512
        args.error_limit, args.required = 0, []
        args.http_port, args.grpc_port, args.host = None, None, None
        args.redis, args.nginx, args.attach, args.pipeline, args.all_pipelines = [], [], None, [], False
        if kind == "3":
            args.attach = _ask("Existing local Collector YAML or JSON file")
            config = _config(_base(args.attach)[0])
            pipelines = config["service"]["pipelines"]
            require(isinstance(pipelines, dict) and 0 < len(pipelines) <= 256)
            choices = [k for k in pipelines if COMPONENT.fullmatch(k) and k.split("/")[0] in SIGNALS]
            require(choices, "no supported pipelines")
            print("Selectable pipelines  " + ", ".join(choices), file=sys.stderr)
            args.pipeline = _ask("Names allowed to send to the observer, separated by spaces").split()
            require(args.pipeline and set(args.pipeline) <= set(choices), "unknown or empty pipeline selection")
        else:
            args.host = _ask("Optional host alias to collect local CPU and memory metrics") or None
            args.nginx = _ask("Optional local nginx metrics sources, space-separated ALIAS=PORT").split()
            args.redis = _ask("Optional local Redis sources, space-separated ALIAS=PORT").split()
        print("After deployment, selected telemetry will travel to the observer over mutual TLS. "
              "Review data minimization and certificate files first.", file=sys.stderr)
        warning = "Write inactive settings? No processes or listeners will be started."
        task = "telemetry-config"
    require(_ask(warning, "no").lower() in ("yes", "y"), "setup cancelled")
    return task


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
    require(args.calls_per_day is None or args.calls_per_day >= 1)
    selected = args.provider
    if interactive and not selected:
        choices = providers(engine)["providers"]
        print("Installed or configured, inference untested: " +
              ", ".join(p["name"] for p in choices if p["state"] == "unchecked"), file=sys.stderr)
        selected = _ask("Author (local, defender or provider name)", "local")
    selected = selected or "local"
    names = engine.config.get("defender", {}).get("gateway", {}).get("profiles", authors.NAMES)
    require(selected in ("local", "defender", *names))
    require(not args.fallback or selected in names, "fallback requires an explicit model provider")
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
    config = {"provider": selected, "spec": spec, "training": training, **({"calls_per_day": args.calls_per_day} if args.calls_per_day else {}),
              "fallback": args.fallback, "research": args.research}
    if args.model:
        config["model"] = args.model
    if args.reviewer_model:
        require("reviewer" in spec, "choose a reviewer first")
        config["models"] = {spec["reviewer"]: args.reviewer_model}
    if interactive and not args.model and selected in ("openai", "google") and "gateway" not in engine.config["defender"]:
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
