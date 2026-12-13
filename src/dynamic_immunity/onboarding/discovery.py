"""Local discovery from registered contracts and labelled records. Never query an endpoint."""
from __future__ import annotations

import csv
import re

from ..control import adapters
from ..control.model import IMMUTABLE, RECOVERY, TARGETS, canonical, digest, exact, name, require
from ..defender import authors

# Only scalar categorical observations enter the model vocabulary. Paths are local.
FIELD = re.compile(r"[A-Za-z_][a-zA-Z_0-9.-]{0,63}|0|[1-9][0-9]?")
PRIVATE = re.compile(r"password|secret|token|cookie|credential|authorization|signature$|api.?key|payload|"
                     r"message|note|session|email|phone|headers?|raw|command.?line|description|query|body|sql|"
                     r"outcome|verdict|label|decision|result|expected|incident", re.IGNORECASE)
METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
LIMIT = 512
MAX_COLUMNS = 12
MAX_VALUES = 8
UNSAFE = (ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError, OSError, csv.Error)


def contract(spec):
    """The operator, never the model or OpenAPI document, grants a veto scope."""
    require(isinstance(spec, dict) and set(spec) <= {
        "tenant", "system", "mode", "targets", "fields", "openapi", "format", "actor", "time",
        "reviewer", "integration", "plugin",
    }, "invalid registration fields")
    tenant, system = name(spec["tenant"]), name(spec["system"])
    mode = spec.get("mode", "observe")
    require(mode in ("observe", "gate"), "invalid operation mode")
    targets = spec["targets"]
    require(isinstance(targets, list) and 1 <= len(targets) <= 16 and
            all(t in TARGETS and t not in IMMUTABLE + RECOVERY for t in targets)
            and len(set(targets)) == len(targets), "invalid target scope")
    domains = {t.split(".")[0] for t in targets}
    if "reviewer" in spec:
        require(spec["reviewer"] != "local" and authors.attribution(spec["reviewer"]))
    require(len(domains) == 1, "register one domain per source")
    require(not spec.get("format") or spec["format"] in adapters.FORMATS, "unsupported format hint")
    for key in ("actor", "time"):
        if key in spec:
            pointer(spec[key])
    if "fields" in spec:
        fields = spec["fields"]
        require(isinstance(fields, list) and 1 <= len(fields) <= MAX_COLUMNS)
        for field in fields:
            pointer(field)
            require(not PRIVATE.search(field), "sensitive or outcome fields cannot be predictors")
        require(len(set(fields)) == len(fields))
    extras = {"reviewer": spec["reviewer"]} if "reviewer" in spec else {}
    if "plugin" in spec:
        from .plugins import plan as plugin_plan
        require(not {"integration", "openapi"}.intersection(spec), "one signed transport per system")
        extras["interface"] = plugin_plan(spec)
    if "integration" in spec:
        from .bridge import plan
        extras["interface"] = plan(spec)
    return {**extras, "system": system, "tenant": tenant, "mode": mode, "targets": sorted(targets),
            "domain": domains.pop(), "contract": digest(spec)}


def capabilities(spec):
    """Summarize operations from local OpenAPI 3 documents. Ignore servers and all references."""
    profile = contract(spec)
    operations = {}
    if "openapi" in spec:
        doc = spec["openapi"]
        require(isinstance(doc, dict) and str(doc.get("openapi", "")).startswith("3.")
                and isinstance(doc.get("paths"), dict) and len(doc["paths"]) <= 512,
                "expected a bounded local OpenAPI 3 document")
        for endpoint in doc["paths"].values():
            require(isinstance(endpoint, dict))
            for method in METHODS:
                if method in endpoint and isinstance(endpoint[method], dict):
                    operations[method] = operations.get(method, 0) + 1
    return {**profile, "declared_operations": operations, "audit": True,
            "veto_targets": profile["targets"] if profile["mode"] == "gate" else []}


def pointer(path):
    require(type(path) is str and path.startswith("/") and len(path) <= 220, "invalid path")
    parts = path[1:].split("/")
    require(1 <= len(parts) <= 8 and all(FIELD.fullmatch(p) and not p.startswith("__") for p in parts),
            "invalid path segments")
    return parts


def get(record, path):
    current = record
    for part in pointer(path):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdecimal() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def flatten(record):
    found = {}
    def visit(value, parts):
        if len(parts) > 8:
            return
        require(len(found) <= 256, "wide record, select a smaller projection")
        if isinstance(value, (dict, list)):
            items = value.items() if isinstance(value, dict) else enumerate(value[:32])
            for k, v in items:
                part = str(k)
                if FIELD.fullmatch(part) and not part.startswith("__"):
                    visit(v, parts + [part])
        elif type(value) in (str, int, bool, float):
            path = "/" + "/".join(parts)
            if len(path) <= 220:
                found[path] = value
    visit(record, [])
    return found


def check_record(record):
    require(isinstance(record, dict) and 0 < len(canonical(record)) <= 65536, "invalid source record")
    return record


def samples(rows, profile):
    require(isinstance(rows, list) and 1 <= len(rows) <= LIMIT, "expected 1 to 512 reviewed samples")
    seen = set()
    for item in rows:
        required = ("id", "actor", "time", "target", "label", "event")
        exact(item, (*required, "request") if "interface" in profile else required)
        if "interface" in profile:
            from .bridge import pair
            pair(item, profile["interface"])
        require(all(isinstance(item[k], str) and item[k].isprintable() and item[k].strip() == item[k]
                    and 1 <= len(item[k]) <= 128 for k in ("actor", "id")))
        require(item["label"] in ("normal", "incident") and item["target"] in profile["targets"])
        require(type(item["time"]) is int and 0 < item["time"] < 2**40)
        check_record(item["event"])
        require(item["id"] not in seen, "repeated sample id")
        seen.add(item["id"])
    return sorted(rows, key=lambda v: (v["time"], v["id"]))


def _built_in(profile, samples, hint):
    fits = []
    for kind, (domain, *_) in adapters.FORMATS.items():
        if (domain and profile["domain"] != domain) or (hint and kind != hint):
            continue
        try:
            decisions = {}
            for item in samples:
                marker, at, ids = adapters.extract({"format": kind}, item["event"])
                require(str(ids["actor"]) == item["actor"] and ids["actor"] is not None)
                require(adapters._time(at, kind in adapters.MILLISECONDS) == item["time"])
                require(decisions.setdefault(digest(marker), item["target"]) == item["target"])
        except UNSAFE:
            continue
        fits.append(kind)
    if hint:
        require(fits, "requested adapter failed the sample contract")
    # Prefer vendor fields to a generic envelope. Ambiguity is not proof of product identity.
    if "postgresql" in fits and "pgaudit" in fits:
        fits.remove("postgresql")
    specific = [k for k in fits if k not in ("json", "ocsf")]
    if len(specific) == 1:
        return specific[0]
    if len(fits) == 1:
        return fits[0]
    return None


def _identity(keys, fields, rows, spec):
    actors, clocks = [], []
    for path in sorted(keys):
        if PRIVATE.search(path):
            continue
        if all(type(f[path]) in (str, int) and str(f[path]) == r["actor"] for f, r in zip(fields, rows)):
            actors.append(path)
        for milliseconds in (False, True):
            try:
                if all(adapters._time(f[path], milliseconds) == r["time"] for f, r in zip(fields, rows)):
                    clocks.append([path, milliseconds])
                    break
            except UNSAFE:
                continue
    if "actor" in spec:
        actors = [k for k in actors if k == spec["actor"]]
    if "time" in spec:
        clocks = [v for v in clocks if v[0] == spec["time"]]
    require(len(actors) == 1 and len(clocks) == 1 and actors[0] != clocks[0][0],
            "cannot identify unique actor and time, provide trusted field paths")
    return actors[0], clocks[0]


def schema(spec, rows):
    profile = capabilities(spec)
    rows = samples(rows, profile)
    fields = [flatten(r["event"]) for r in rows]
    keys = set.intersection(*(set(obj) for obj in fields))
    known = _built_in(profile, rows, spec.get("format"))
    if known and not (spec.get("actor") or spec.get("time")):
        actor, at = "", ["", False]
    else:
        known = None
        actor, at = _identity(keys, fields, rows, spec)
    options = sorted(keys) if "fields" not in spec else spec["fields"]
    columns = []
    for path in options:
        if path not in keys or PRIVATE.search(path) or path in (actor, at[0]):
            continue
        values = [f[path] for f in fields]
        if (not all(type(x) in (int, str, bool) and 1 <= len(str(x)) <= 96 for x in values)
                or any(str(x) == r["actor"] or str(x) == str(r["time"]) for x, r in zip(values, rows))):
            continue
        vocabulary = sorted({digest(x) for x in values})
        if 1 <= len(vocabulary) <= MAX_VALUES:
            columns.append({"path": path, "values": vocabulary})
    if "fields" in spec:
        require(len(columns) == len(options), "one or more approved fields missing, sensitive or high-cardinality")
    require(len(columns) <= MAX_COLUMNS, "select up to 12 categorical features with fields")
    require(known or columns, "no eligible operation fields")
    return {"format": known or "generated", "actor": actor, "time": at, "columns": columns}


def built_in(record, kind):
    value = adapters.extract({"format": kind}, record)
    require(value is not None, "unmapped product event")
    marker, at, ids = value
    require(ids["actor"] is not None)
    return str(ids["actor"]), adapters._time(at, kind in adapters.MILLISECONDS), digest(marker)


def vector(mapping, record):
    check_record(record)
    fields = []
    for col in mapping["columns"]:
        value = get(record, col["path"])
        fingerprint = digest(value)
        values = col["values"]
        fields.append(values.index(fingerprint) + 1 if fingerprint in values else 0)
    return fields


def identify(spec, rows):
    profile = capabilities(spec)
    mapping = schema(spec, rows)
    return {**profile, "samples": len(rows), "format": mapping["format"],
            "observed_targets": sorted({r["target"] for r in rows}), "predictors": len(mapping["columns"])}


def discover(records, openapi=None):
    """Read-only pre-registration. Signature hints do not confer privilege or establish an incident."""
    require(isinstance(records, list) and 1 <= len(records) <= LIMIT)
    events = [check_record(r) for r in records]
    fits = []
    for kind, (domain, *_) in adapters.FORMATS.items():
        try:
            for record in events:
                marker, at, identities = adapters.extract({"format": kind}, record)
                require(type(marker) in (str, int) and any(v not in (None, "") for v in identities.values()))
                require(adapters._time(at, kind in adapters.MILLISECONDS) > 0)
        except UNSAFE:
            continue
        fits.append(kind)
    # A CloudTrail envelope by itself carries no authority to change IAM or a backup vault.
    if "cloudtrail" in fits and any(k in fits for k in ("aws-iam", "aws-backup", "aws-drs")):
        fits.remove("cloudtrail")
    if "postgresql" in fits and "pgaudit" in fits:
        fits.remove("postgresql")
    specific = [k for k in fits if k not in ("json", "ocsf")] or fits
    kind = specific[0] if len(specific) == 1 else "custom" if not specific else "ambiguous"
    domain = (adapters.FORMATS[kind][0] if kind in adapters.FORMATS else "") or "service"
    methods, operations = {}, set()
    if openapi is not None:
        require(isinstance(openapi, dict) and str(openapi.get("openapi", "")).startswith("3.")
                and isinstance(openapi.get("paths"), dict) and len(openapi["paths"]) <= 512)
        for item in openapi["paths"].values():
            require(isinstance(item, dict))
            for verb in METHODS:
                if isinstance(item.get(verb), dict):
                    methods[verb] = methods.get(verb, 0) + 1
                    operation = item[verb].get("operationId", "")
                    if domain == "service":
                        if isinstance(operation, str) and re.search("export|download", operation, re.IGNORECASE):
                            operations.add("service.export")
                        elif verb in ("get", "head"):
                            operations.add("service.read")
                        elif verb in ("post", "patch", "put"):
                            operations.add("service.write")
    return {"source_type": kind, "domain_hint": domain, "matching_formats": fits, "declared_methods": methods,
            "possible_targets": sorted(operations), "records": len(events), "veto_targets": [],
            "needs_reviewed_examples": True}
