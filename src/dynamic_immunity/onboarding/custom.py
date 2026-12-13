"""Turn an operator-reviewed projection into a live, observation-only inventory for an unfamiliar product."""
from __future__ import annotations

import re
import tempfile
from collections import Counter
from pathlib import Path

from ..control import adapters, service
from ..control.model import OPERATIONS, digest, exact, name, require
from . import discovery, fleet, oauth, sources

COLUMNS = ("event", "actor", "time")


def register(add):
    fields = add("fields", "inspect field paths and types without printing event values")
    build = add("adapter", "prepare a new observation-only adapter from explicit fields", "tenant", "system", "directory")
    verify = add("adapter-test", "replay another local sample without contacting the product", "inventory", "sample")
    verify.add_argument("--envelope", help="override the list pointer for this offline sample")
    for cmd in (fields, build):
        inp = cmd.add_mutually_exclusive_group(required=True)
        inp.add_argument("--sample", help="local JSON, JSONL, NDJSON or CSV, never copied into the live input")
        inp.add_argument("--read", action="store_true", help="explicitly read the approved GET endpoint once")
        cmd.add_argument("--envelope", help="path to a list in a JSON object")
        cmd.add_argument("--url", help="operator-approved fixed audit URL")
        cmd.add_argument("--key-env", help="name of a dedicated DI_PRODUCT_ bearer token variable")
        cmd.add_argument("--openapi", help="local OpenAPI 3 JSON to check the selected GET path against")
        cmd.add_argument("--operation", help="operationId of the audit GET in the supplied document")
    build.add_argument("--file", help="live export filename in the new directory, defaults to audit.jsonl")
    build.add_argument("--domain", choices=sorted(OPERATIONS), default="service")
    build.add_argument("--max-age", type=int, default=300)
    for field in COLUMNS:
        build.add_argument("--"+field, required=True, help="reviewed field path")
    build.add_argument("--milliseconds", action="store_true", help="integer epoch milliseconds instead of seconds")


def _sample(filename, envelope):
    path = Path(filename)
    require(not path.is_symlink() and path.is_file() and path.suffix.lower() in sources.SUFFIXES,
            "choose a local JSON, JSONL, NDJSON or CSV sample")
    require(path.stat().st_size <= sources.LIMIT, "sample too large")
    config = {"file": path.name}
    if envelope:
        config["envelope"] = envelope
    rows, cursor, rejected = sources.read(path.parent.resolve(), config, "", "", {})
    require(rows and not rejected and (not cursor or cursor["offset"] == path.stat().st_size),
            "supply 1 to 512 complete sample records and terminate each JSONL line")
    return rows


def _check_api(path, document, operation):
    """Match a declared read, without trusting servers, external references or parameters in a spec."""
    require(bool(document) == bool(operation), "supply both --openapi and --operation")
    if not document:
        return
    api = service.read(document)
    require(str(api.get("openapi", "")).startswith("3.") and isinstance(api.get("paths"), dict))
    matches = [(route, options, verb, item) for route, options in api["paths"].items()
               for verb, item in options.items() if isinstance(item, dict) and item.get("operationId") == operation]
    require(len(matches) == 1, "choose one audit operation")
    route, options, verb, item = matches[0]
    require(verb == "get" and route == path and "{" not in route and "requestBody" not in item,
            "expected a fixed GET matching the approved URL")
    for obj in (options, item):
        require("$ref" not in obj and all("$ref" not in p and not p.get("required") for p in obj.get("parameters", [])),
                "use a reviewed collector for parameterized requests")


def _input(args):
    source = {}
    if args.envelope:
        discovery.pointer(args.envelope)
        source["envelope"] = args.envelope
    if args.url:
        require(not getattr(args, "file", None), "choose an audit file or URL")
        source["url"] = args.url
        if args.key_env is not None:
            require(oauth.KEY.fullmatch(args.key_env), "provide a dedicated DI_PRODUCT_ variable name")
            source["key_env"] = args.key_env
        _, path = sources.api_endpoint(source)
        require(re.fullmatch(r"/[A-Za-z0-9/._~-]*", path) and not {"..", "."}.intersection(path.split("/")),
                "choose a fixed audit path")
        _check_api(path, args.openapi, args.operation)
    else:
        require(not (args.read or args.key_env or args.openapi or args.operation), "provide the approved --url")
        if args.task == "adapter":
            filename = args.file or ("audit.json" if args.envelope else "audit.jsonl")
            require(re.fullmatch(r"[a-z][a-z0-9_-]{0,63}\.(jsonl?|ndjson|csv)", filename)
                    and filename != "inventory.json" and (not args.envelope or filename.endswith(".json")),
                    "use a separate simple audit filename, JSON for envelopes")
            source["file"] = filename
    if args.read:
        rows, _, rejected = sources.read(None, source, "", "", {})
        require(rows and not rejected, "no complete events to map")
    else:
        rows = _sample(args.sample, args.envelope)
    return rows, source


def _shape(rows):
    types = {}
    for row in rows:
        for path, value in discovery.flatten(row).items():
            if discovery.PRIVATE.search(path):
                continue
            discovery.pointer(path)
            types.setdefault(path, Counter())[type(value).__name__] += 1
            require(len(types) <= 256, "select a smaller set of fields")
    return {"stage": "inspected", "records": len(rows), "types": dict(sorted(types.items()))}


def validate(mapping):
    exact(mapping, (*COLUMNS, "milliseconds", "types"))
    exact(mapping["types"], COLUMNS)
    require(type(mapping["milliseconds"]) is bool and len({mapping[k] for k in COLUMNS}) == 3,
            "select three different fields")
    for key in COLUMNS:
        discovery.pointer(mapping[key])
        require(not discovery.PRIVATE.search(mapping[key]), "choose non-sensitive fields")
        require(mapping["types"][key] in ("str", "int"), "use strings or integers")


def project(mapping, rows):
    """All selected values must agree with the reviewed shape. No dynamic expressions or policy decisions."""
    validate(mapping)
    projected = []
    for row in rows:
        raw = {k: discovery.get(row, mapping[k]) for k in COLUMNS}
        for k, value in raw.items():
            require(type(value).__name__ == mapping["types"][k] and str(value).strip()
                    and str(value).strip() == str(value) and len(str(value)) <= 256 and str(value).isprintable(),
                    "missing, malformed or changed field")
        require(not mapping["milliseconds"] or str(raw["time"]).isdecimal(), "expected epoch milliseconds")
        raw["time"] = adapters._time(raw["time"], mapping["milliseconds"])
        require(0 < raw["time"] < 2**40, "check timestamp and units")
        projected.append(raw)
    return projected


def _replay(asset, rows):
    projected = project(asset["projection"], rows)
    return {"stage": "replayed", "mode": "observe", "records": len(projected),
            "operation_types": len({r["event"] for r in projected}), "adapter": digest(asset), "active": False}


def run(args):
    if args.task == "adapter-test":
        cfg = service.read(args.inventory)
        exact(cfg, ("tenant", "systems"))
        asset, = cfg["systems"]
        exact(asset, ("id", "domain", "source", "projection", "max_age"))
        envelope = args.envelope if args.envelope is not None else asset["source"].get("envelope")
        return _replay(asset, _sample(args.sample, envelope))
    rows, source = _input(args)
    if args.task == "fields":
        return _shape(rows)
    require(10 <= args.max_age <= 31536000, "invalid max age")
    mapping = {key: getattr(args, key) for key in COLUMNS}
    mapping["types"] = {key: type(discovery.get(rows[0], mapping[key])).__name__ for key in COLUMNS}
    mapping["milliseconds"] = args.milliseconds
    asset = {"id": name(args.system), "domain": args.domain, "projection": mapping, "source": source,
             "max_age": args.max_age}
    result = _replay(asset, rows)
    cfg = {"tenant": name(args.tenant), "systems": [asset]}
    directory = Path(args.directory)
    require(not directory.exists() and not directory.is_symlink(), "choose a new private adapter directory")
    directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
        bundle = Path(tmp)/"bundle"
        bundle.mkdir(mode=0o700)
        fleet._write(bundle/"inventory.json", cfg)
        bundle.rename(directory)
    return dict(result, stage="prepared", input="get" if args.url else "file",
                read_once=args.read, api_path_checked=bool(args.openapi))
