"""Inert synthetic accounting workflows. There is no production data, external URL or credential here."""
from __future__ import annotations

SPEC = {"tenant": "lab", "system": "ledger", "mode": "gate",
        "targets": ["service.read", "service.export", "service.write"],
        "openapi": {"openapi": "3.1.0", "info": {"title": "Ledger", "version": "1"},
                    "paths": {"/reports": {"get": {"operationId": "read"}, "post": {"operationId": "write"}},
                              "/exports": {"post": {"operationId": "export"}}}}}


def record(actor, at, operation, broad=False, manual=False, bulk=False, expired=False):
    # This product has no existing adapter. The operation depends on a pair of columns.
    return {"trace": [{"member": actor, "at_ms": at * 1000}],
            "task": {"book": "extract" if operation == "export" else "ledger",
                     "verb": "fetch" if operation == "read" else "submit"},
            "scope": "wide" if broad else "own", "pathway": "manual" if manual else "approved",
            "volume": "many" if bulk else "one", "period": "closed" if expired else "open",
            "note": "arbitrary filler", "secret": "synthetic-only"}


def panel(tag, generation=1, start=1_700_000_000, copies=4, *, schema_change=False):
    """Each row has a separate principal. The same motifs reappear under different identities."""
    rows = panel(tag, 1, start, copies) if generation == 2 else []
    for turn in range(copies):
        for operation, broad, manual, bulk, expired in (
            ("read", 1, 1, 1, 1), ("write", 1, 1, 1, 1),
            ("read", 0, 0, 0, 0), ("write", 0, 0, 0, 0),
            ("read", 0, 1, 0, 0), ("write", 1, 0, 0, 0),
            ("export", 0, 0, 0, 0), ("export", 0, 1, 0, 0), ("export", 1, 0, 0, 0),
            ("export", 0, 0, 1, 0), ("export", 0, 0, 0, 1), ("export", 1, 1, 0, 0),
            ("export", 1, 1, 0, 1), ("export", 1, 1, 1, 0),
            ("export", 0, 0, 1, 1), ("export", 1, 0, 1, 1), ("export", 0, 1, 1, 1),
        ):
            if (generation == 2) != bool(bulk and expired and operation == "export"):
                continue
            index = len(rows)
            actor = f"member-{tag}-{index}"
            at = start + index
            bad = operation == "export" and (broad and manual or bulk and expired)
            rows.append({"id": f"{tag}-{index}", "time": at, "actor": actor, "target": "service." + operation,
                         "label": "incident" if bad else "normal",
                         "event": record(actor, at, operation, broad, manual, bulk, expired)})
    if generation == 2 and schema_change:
        # The v2 product keeps its original operation and adds a new code for scheduled exports.
        for i in range(copies):
            for broad, manual in ((0, 0), (1, 0), (0, 1), (1, 1)):
                index = len(rows)
                actor, at = f"member-{tag}-{index}", start + index
                event = record(actor, at, "export", broad, manual)
                event["task"]["book"] = "batch"
                rows.append({"id": f"{tag}-{index}", "time": at, "actor": actor, "target": "service.export",
                             "label": "incident" if broad and manual else "normal", "event": event})
    return rows

# Separate product-side names show why an event decoder alone cannot authorize an API request.
ACTIONS = {"service.read": "readLedger", "service.write": "writeEntry", "service.export": "exportReport"}


def product_spec():
    scheme = {"securitySchemes": {"reader": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                                  "service": {"type": "http", "scheme": "bearer"}}}
    payload = {"content": {"application/json": {"schema": {"type": "object"}}}}
    records = {"type": "object", "properties": {"entries": {"type": "array", "items": {"type": "object"}}}}
    paths = {"/api/changes": {"get": {"operationId": "auditEvents", "security": [{"reader": []}],
                                      "responses": {"200": {"content": {"application/json": {"schema": records}}}}}}}
    for target, op in ACTIONS.items():
        endpoint = {"operationId": op, "responses": {"200": {"description": "Success"}}}
        if target != "service.read":
            endpoint["requestBody"] = payload
        paths["/api/" + op] = {"get" if target == "service.read" else "post": endpoint}
    doc = {**SPEC["openapi"], "paths": paths, "security": [{"service": []}], "components": scheme}
    return {**SPEC, "openapi": doc,
            "integration": {"source": "auditEvents", "operations": {op: t for t, op in ACTIONS.items()}}}


def paired(tag, generation=1, **kwargs):
    rows = panel(tag, generation, **kwargs)
    for r in rows:
        e = r["event"]
        body = {}
        if r["target"] == "service.export":
            body = {"report": {"range": e["scope"], "approval": e["pathway"]},
                    "size": e["volume"], "window": e["period"]}
        r["request"] = {"operation": ACTIONS[r["target"]], "body": body}
    return rows
