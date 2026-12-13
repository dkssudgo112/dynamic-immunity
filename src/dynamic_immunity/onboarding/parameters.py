"""Signed, scalar OpenAPI path and query parameters. No URL, header or server interpolation."""
from __future__ import annotations

import re
from urllib.parse import quote, urlencode

from ..control.model import exact, require

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,47}")
PART = re.compile(r"[A-Za-z0-9_~.-]+")
PRIVATE = re.compile("bearer|token|password|secret|auth|api.?key|credential|cookie|signature", re.IGNORECASE)


def compile_route(path, item, definition):
    require(isinstance(path, str) and path.startswith("/") and len(path) <= 200)
    parts = path[1:].removesuffix("/").split("/")
    placeholders = []
    for part in parts:
        if part.startswith("{") and part.endswith("}") and NAME.fullmatch(part[1:-1]):
            placeholders.append(part[1:-1])
        else:
            require(PART.fullmatch(part) and part not in (".", ".."), "invalid static route segment")
    require(len(placeholders) == len(set(placeholders)))
    params = {}
    for source in (item, definition):
        declared = source.get("parameters", [])
        require(isinstance(declared, list) and len(declared) <= 16)
        for entry in declared:
            where, key, schema = entry["in"], entry["name"], entry["schema"]
            require(where in ("path", "query") and NAME.fullmatch(key) and not PRIVATE.search(key),
                    "unsupported or sensitive parameter")
            require(set(entry) <= {"in", "name", "required", "description", "schema", "style", "explode",
                                   "example", "examples", "deprecated", "allowReserved"}
                    and entry.get("allowReserved", False) is False
                    and entry.get("style", "simple" if where == "path" else "form") ==
                    ("simple" if where == "path" else "form"))
            required = entry.get("required", False)
            require(type(required) is bool and (where == "query" or required))
            require(key not in params and schema["type"] in ("integer", "string", "boolean")
                    and set(schema) <= {"type", "enum", "minimum", "maximum", "minLength", "maxLength",
                                         "title", "description", "example", "default", "format"})
            rule = {k: schema[k] for k in ("type", "enum", "minimum", "maximum", "minLength", "maxLength")
                    if k in schema}
            if "enum" in rule:
                require(isinstance(rule["enum"], list) and 1 <= len(rule["enum"]) <= 64
                        and all(type(v) in (str, bool, int) and len(str(v)) <= 128 for v in rule["enum"]))
            for k in ("minimum", "maximum", "minLength", "maxLength"):
                if k in rule:
                    require(type(rule[k]) is int)
            params[key] = dict(rule, where=where, required=required)
    require({key for key, rule in params.items() if rule["where"] == "path"} == set(placeholders),
            "unbound path parameter")
    return params


def _scalar(value, rule):
    kind = rule["type"]
    require(type(value) is {"integer": int, "string": str, "boolean": bool}[kind], "incorrect parameter type")
    if "enum" in rule:
        require(any(type(v) is type(value) and value == v for v in rule["enum"]))
    if kind == "boolean":
        return "true" if value else "false"
    if kind == "integer":
        require(-(2**63) <= value < 2**63 and rule.get("minimum", value) <= value <= rule.get("maximum", value))
    else:
        require(1 <= len(value) <= 512 and rule.get("minLength", 0) <= len(value) <= rule.get("maxLength", 512)
                and value.isprintable() and value.strip() == value)
    return str(value)


def render(endpoint, request):
    """The guard and SDK validate the same frozen object before the SDK prepares transport bytes."""
    require(isinstance(request, dict))
    if endpoint["method"] == "FRAME":
        from .wire import encode
        encode(endpoint["fields"], request, "big")
    if not endpoint.get("parameters"):
        require(endpoint["method"] != "GET" or request == {}, "GET has no body")
        return endpoint["path"], request
    get = endpoint["method"] == "GET"
    exact(request, ("path", "params") if get else ("path", "params", "data"))
    require(isinstance(request.get("data", {}), dict))
    path, query = endpoint["path"], {}
    for loc, group in (("path", "path"), ("query", "params")):
        given = request[group]
        allowed = {k: v for k, v in endpoint["parameters"].items() if v["where"] == loc}
        require(isinstance(given, dict) and set(given) <= set(allowed))
        for key, rule in allowed.items():
            if key not in given:
                require(not rule["required"], "missing parameter")
                continue
            value = _scalar(given[key], rule)
            if loc == "path":
                require(re.fullmatch(r"[a-zA-Z0-9_~.-]{1,128}", value) and value not in (".", ".."),
                        "expected a single path segment")
                path = path.replace("{" + key + "}", value)
            else:
                query[key] = value
    if query:
        path += "?" + urlencode(sorted(query.items()), quote_via=quote)
    require(len(path) <= 2048)
    return path, request.get("data", {})


def paging(page, collector):
    exact(page, ("cursor", "next", "max_pages"))
    selector = page["cursor"]
    rule = collector["parameters"][selector]
    require(collector.get("envelope") and rule["where"] == "query" and rule["type"] == "string"
            and not rule["required"] and NAME.fullmatch(page["next"]) and not PRIVATE.search(page["next"])
            and type(page["max_pages"]) is int and 1 <= page["max_pages"] <= 32)
    return dict(page)
