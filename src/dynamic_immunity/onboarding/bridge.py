"""Compile a local OpenAPI contract and learn projections from paired requests and audit records."""
from __future__ import annotations

import ast
import re
from functools import lru_cache

from ..control.model import canonical, digest, exact, parse, require
from ..defender import authors
from ..immune.program import Program
from . import discovery as d
from . import oauth, parameters

OP = re.compile(r"[A-Za-z][a-zA-Z0-9_]{0,47}")
LIMIT = 24
INSTRUCTIONS = """Write a data-only Python function that projects numeric request fields into audit fields.
Each example is a pair of input and required output arrays. Indices start at zero.
Find the input column corresponding to each output across ALL examples. Preserve output order.
Only return a JSON object with one string key "code". Its value must be exactly one function
def project(fields): returning a list of direct fields[integer] selections, no constants or other statements.
For example if requested outputs always equal the third and first input, return [fields[2], fields[0]]."""


def _auth(doc, endpoint):
    security = endpoint.get("security", doc.get("security"))
    require(isinstance(security, list) and len(security) == 1 and isinstance(security[0], dict)
            and len(security[0]) == 1, "each endpoint needs one explicit authentication scheme")
    label, scopes = next(iter(security[0].items()))
    scheme = doc["components"]["securitySchemes"][label]
    if scheme.get("type") == "oauth2":
        return {"header": "Authorization", "oauth": oauth.scheme(label, scopes, scheme)}
    require(scopes == [])
    if scheme.get("type") == "http" and scheme.get("scheme", "").lower() == "bearer":
        return {"header": "Authorization"}
    require(scheme.get("type") == "apiKey" and scheme.get("in") == "header"
            and scheme.get("name", "").lower() in ("x-api-key", "api-key", "x-auth-token"),
            "use HTTP bearer or a supported API key header")
    return {"header": scheme["name"]}


def _schema(doc, schema):
    if "$ref" in schema:
        ref = schema["$ref"]
        require(re.fullmatch(r"#/components/schemas/[a-zA-Z0-9_-]{1,80}", ref), "only local schemas")
        schema = doc["components"]["schemas"][ref.split("/")[-1]]
    require(isinstance(schema, dict) and "$ref" not in schema)
    return schema


def _envelope(doc, source):
    responses = source["responses"]
    schema = _schema(doc, responses["200"]["content"]["application/json"]["schema"])
    if schema.get("type") == "array":
        return ""
    require(schema.get("type") == "object")
    fields = [k for k, v in schema["properties"].items()
              if OP.fullmatch(k) and _schema(doc, v).get("type") == "array"]
    require(len(fields) == 1, "ambiguous audit response envelope")
    return fields[0]


def plan(spec):
    """Use allowlisted operations only. No server, external reference, default credential or arbitrary URL."""
    section, doc = spec["integration"], spec["openapi"]
    require(isinstance(doc, dict) and str(doc.get("openapi", "")).startswith("3.")
            and 0 < len(doc["paths"]) <= 512)
    require(isinstance(section, dict) and set(section) <= {"operations", "source", "fields", "pagination"})
    targets, source = section["operations"], section["source"]
    require(isinstance(targets, dict) and 1 <= len(targets) <= 16 and set(targets.values()) == set(spec["targets"]))
    require(source not in targets and all(OP.fullmatch(k) for k in [*targets, source]), "invalid operation IDs")
    require(len({k.lower() for k in [*targets, source]}) == len(targets) + 1)
    fields = section.get("fields", {})
    require(isinstance(fields, dict) and len(fields) <= d.MAX_COLUMNS)
    for a, b in fields.items():
        d.pointer(a)
        d.pointer(b)
        require(not d.PRIVATE.search(a) and not d.PRIVATE.search(b))
    operations = {}
    collector = None
    for path, item in doc["paths"].items():
        require(isinstance(item, dict))
        for method in d.METHODS:
            definition = item.get(method)
            if not isinstance(definition, dict):
                continue
            op = definition.get("operationId")
            if op not in targets and op != source:
                continue
            require(method in ("get", "post", "put", "patch") and "$ref" not in item and "$ref" not in definition)
            params = parameters.compile_route(path, item, definition)
            endpoint = {"path": path, "method": method.upper(), **_auth(doc, definition)}
            if params:
                endpoint["parameters"] = params
            if op == source:
                require(collector is None and method == "get" and "requestBody" not in definition)
                collector = dict(endpoint, envelope=_envelope(doc, definition), operation=op)
            else:
                require(op not in operations, "ambiguous product operation")
                if method == "get":
                    require("requestBody" not in definition)
                else:
                    body = definition["requestBody"]["content"]["application/json"]["schema"]
                    require(_schema(doc, body)["type"] == "object", "expected a JSON object body")
                operations[op] = dict(endpoint, target=targets[op])
    require(collector and set(operations) == set(targets), "missing operation ID or collection endpoint")
    if "pagination" in section:
        collector["pagination"] = parameters.paging(section["pagination"], collector)
    return {"collector": collector, "operations": operations, "fields": fields}


def pair(row, interface):
    request = row["request"]
    exact(request, ("operation", "body"))
    action = interface["operations"][request["operation"]]
    require(action["target"] == row["target"], "untrusted operation binding")
    require(isinstance(request["body"], dict) and len(canonical(request["body"])) <= 4096)
    parameters.render(action, request["body"])


def _needed(policy, target):
    used = 0
    for rule in policy["rules"][target]:
        used |= int(rule["mask"], 16)
    return [i for i in range(len(policy["mapping"]["columns"]))
            if (used >> (i * d.MAX_VALUES)) & ((1 << d.MAX_VALUES) - 1)]


def _evidence(rows, columns, needed, hints):
    inputs = [d.flatten(row["request"]["body"]) for row in rows]
    paths = []
    for path in sorted(set.intersection(*(set(row) for row in inputs))):
        if d.PRIVATE.search(path):
            continue
        values = [r[path] for r in inputs]
        if all(type(v) in (str, int, bool) and str(v) != r["actor"] and str(v) != str(r["time"])
               for v, r in zip(values, rows)) and len({digest(v) for v in values}) <= d.MAX_VALUES:
            paths.append(path)
    require(0 < len(paths) <= LIMIT, "supply paired requests with bounded categorical inputs")
    x = [[digest(item[p]) for p in paths] for item in inputs]
    outputs = [columns[i]["path"] for i in needed]
    y = [[digest(d.get(row["event"], path)) for path in outputs] for row in rows]
    selectors = []
    for column, path in enumerate(outputs):
        eligible = [i for i, p in enumerate(paths) if hints.get(path, p) == p
                    and all(left[i] == right[column] for left, right in zip(x, y))]
        require(len(eligible) == 1, "ambiguous request field, supply a reviewed field binding")
        selectors.append(eligible[0])
    require(len(set(selectors)) == len(selectors))
    ids = {value: i for i, value in enumerate(sorted({v for row in x for v in row}), 1)}
    examples = sorted({(tuple(ids[v] for v in a), tuple(ids[v] for v in b)) for a, b in zip(x, y)})
    require(len(examples) <= 128)
    return paths, selectors, examples


@lru_cache(maxsize=128)
def _program(code):
    require(isinstance(code, str) and len(code) <= 1024)
    program = Program(code, "project")
    # Only projections. Every submitted index must also be independently inferred from training data.
    require(len(program.body) == 1 and isinstance(program.body[0], ast.Return))
    output = program.body[0].value
    require(isinstance(output, ast.List) and all(
        isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == "fields" and
        isinstance(n.slice, ast.Constant) and type(n.slice.value) is int and 0 <= n.slice.value < LIMIT
        for n in output.elts))
    return program


def _code(indices):
    return "def project(fields):\n    return [" + ", ".join(f"fields[{i}]" for i in indices) + "]"


def _author(provider, examples, selectors):
    for attempt in range(2):
        if attempt and isinstance(provider, authors.Route):
            provider.retry()
        data = provider.complete(INSTRUCTIONS, canonical({"examples": examples}).decode(), role="adapter", timeout=60)
        try:
            body = parse(data.encode(), 4096)
            exact(body, ("code",))
            program = _program(body["code"])
            if program.run(list(range(LIMIT)), fuel=256).value == selectors:
                code = ast.unparse(ast.parse(body["code"]))
                require(code == _code(selectors))
                return code, provider.name
        except (ValueError, IndexError, TypeError, SyntaxError, AttributeError):
            continue
    raise ValueError("incorrect request projection")


def fit(policy, rows, provider=None, prior=None):
    binding = policy["interface"]
    mapping = policy["mapping"]
    result = {}
    for op, action in binding["operations"].items():
        selected = [r for r in rows if r["request"]["operation"] == op]
        require(len({r["actor"] for r in selected if r["label"] == "normal"}) >= 2,
                "need two distinct normal principals per API operation")
        needed = _needed(policy, action["target"])
        if not needed:
            continue
        paths, indices, table = _evidence(selected, mapping["columns"], needed, binding["fields"])
        projection = {"paths": paths, "code": _code(indices), "outputs": needed}
        previous = (prior or {}).get("projection", {}).get(op, {})
        if all(previous.get(k) == v for k, v in projection.items()):
            author = previous["author"]
        elif provider:
            projection["code"], author = _author(provider, table, indices)
        else:
            author = "local"
        result[op] = dict(projection, author=author)
    return result


def validate(policy):
    projections = policy["projection"]
    required = {k for k, v in policy["interface"]["operations"].items() if policy["rules"][v["target"]]}
    exact(projections, required)
    for op, projection in projections.items():
        exact(projection, ("paths", "outputs", "code", "author"))
        require(projection["author"] in ("local", *authors.NAMES))
        paths = projection["paths"]
        require(0 < len(paths) <= LIMIT and sorted(set(paths)) == paths)
        for path in paths:
            d.pointer(path)
            require(not d.PRIVATE.search(path))
        target = policy["interface"]["operations"][op]["target"]
        require(projection["outputs"] == _needed(policy, target))
        selected = _program(projection["code"]).run(list(range(len(paths))), fuel=256).value
        require(len(set(selected)) == len(selected) == len(projection["outputs"]))
        require(projection["code"] == _code(selected))


def request_vector(policy, op, body):
    """Transform only the selected product fields. Unknown rule inputs must never silently pass."""
    require(isinstance(body, dict) and len(canonical(body)) <= 4096)
    action = policy["interface"]["operations"][op]
    parameters.render(action, body)
    columns = policy["mapping"]["columns"]
    vector = [0] * len(columns)
    projection = policy["projection"].get(op)
    if projection:
        fields = projection["paths"]
        order = _program(projection["code"]).run(list(range(len(fields))), fuel=256).value
        for i, pos in zip(projection["outputs"], order):
            token = digest(d.get(body, fields[pos]))
            require(token in columns[i]["values"], "missing or unknown request field")
            vector[i] = columns[i]["values"].index(token) + 1
    return vector


def replay(policy, row, decoded):
    op = row["request"]["operation"]
    pair(row, policy["interface"])
    vector = request_vector(policy, op, row["request"]["body"])
    for index in _needed(policy, row["target"]):
        require(vector[index] == decoded[index], "operation context disagrees with the audit record")
