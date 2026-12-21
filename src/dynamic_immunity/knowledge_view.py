"""Read-only, bounded projections for operators. Never replay data or contact a provider."""
from __future__ import annotations

import json
import sqlite3

from . import knowledge as kg
from .control.model import HEX, require
from .onboarding import coverage

KINDS = ("incident", "assessment", "signature", "event", "evidence", "pattern", "rule", "snapshot", "service",
         "software", "artifact", "advisory", "patch", "update", "defense", "batch", "test", "approval", "review",
         "outcome", "transfer", "learner", "experiment", "study", "step", "relationship", "task", "exercise", "asset", "coverage", "exposure")
ROOTS = ("incident", "defense", "patch", "update", "rule", "exercise", "experiment", "study", "asset")


def ready(store):
    return bool(store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='knowledge_nodes'"))


def _node(row):
    data = dict(row)
    data["details"] = json.loads(data["details"])
    return data


def recent(store, now, kind=None, limit=20):
    require(1 <= limit <= 100 and (kind is None or kind in KINDS))
    kinds = [kind] if kind else ROOTS
    rows = store._all("SELECT * FROM knowledge_nodes WHERE expires>? AND updated<=? AND kind IN ("
                      + ",".join("?" for _ in kinds) + ") ORDER BY updated DESC,id LIMIT ?", (now, now, *kinds, limit))
    return [_node(r) for r in rows]


def trace(store, now, key, depth=3, limit=64):
    """Bidirectional adjacency walk. Pin the initial scope on every lookup."""
    require(isinstance(key, str) and HEX.fullmatch(key) and 1 <= depth <= 6 and 2 <= limit <= 200)
    root = store._all("SELECT * FROM knowledge_nodes WHERE id=? AND expires>? AND updated<=?", (key, now, now))
    if not root:
        return {"root": key, "nodes": [], "edges": [], "truncated": False}
    scope = root[0]["scope"]
    nodes, links = {key: _node(root[0])}, {}
    frontier = [key]
    truncated = False
    for _ in range(depth):
        next_ids = []
        for at in frontier:
            for col, other in (("src", "dst"), ("dst", "src")):
                rows = store._all(
                    f"SELECT n.*,e.relation,e.src,e.dst FROM knowledge_edges e JOIN knowledge_nodes n "
                    f"ON e.{other}=n.id AND e.scope=n.scope WHERE e.scope=? AND e.{col}=? AND "
                    "e.expires>? AND n.expires>? AND e.updated<=? AND n.updated<=? "
                    "ORDER BY e.updated DESC,n.id,e.relation LIMIT ?", (scope, at, now, now, now, now, limit+1))
                for row in rows:
                    item = dict(row)
                    edge = {k: item.pop(k) for k in ("src", "relation", "dst")}
                    if item["id"] not in nodes:
                        if len(nodes) >= limit:
                            truncated = True
                            continue
                        nodes[item["id"]] = _node(item)
                        # Shared revisions and patterns can have thousands of unrelated incidents.
                        # A deliberate click on that node can expand it as the new root.
                        if item["kind"] not in ("learner", "signature", "pattern", "service"):
                            next_ids.append(item["id"])
                    if len(links) < limit*3:
                        links[tuple(edge.values())] = edge
                    else:
                        truncated = True
        frontier = next_ids
        if not frontier or len(nodes) >= limit:
            truncated |= len(nodes) >= limit
            break
    return dict(root=key, nodes=list(nodes.values()), edges=list(links.values()), truncated=truncated)


def protection(engine):
    """Never upgrade an observation to enforcement. Respect live inventory expiry."""
    snapshot = coverage.public_summary(engine)
    if snapshot is None:
        return {"stage": "unconfigured", "assets": [], "next": "register_assets"}
    if snapshot["stage"] == "expired":
        return dict(snapshot, assets=[], next="refresh_observer")
    try:
        detail = coverage.status(engine)
    except (ValueError, KeyError, TypeError):
        return dict(stage="unverified", assets=[], next="refresh_observer")
    summary = detail["summary"]
    assets = []
    for asset in detail["assets"][:100]:
        paths = asset["paths"]
        times = [t for path in paths for t in path["confirmed"].values()]
        assets.append(dict(id=kg.ref(kg.fp(["inventory", summary["scope"]]), "asset", asset["ref"]),
                           stage=asset["stage"], next=asset.get("next", "monitor"), last=max(times, default=None),
                           required=sum(len(p["required"]) for p in paths),
                           confirmed=sum(len(p["confirmed"]) for p in paths)))
    latest = coverage.public_summary(engine)
    if not latest or latest["stage"] == "expired" or latest != snapshot or summary["stage"] != latest["stage"]:
        return dict(stage="unverified", assets=[], next="refresh_observer")
    return dict(latest, assets=assets, omitted=len(detail["assets"])-len(assets))


def overview(engine):
    try:
        if not kg.enabled(engine) or not ready(engine.store):
            return dict(stage="disabled", recent=[], protection=protection(engine))
        return dict(stage="incomplete" if engine.store.get("knowledge_incomplete") is not None else "ready",
                    history_gap=engine.store.get("knowledge_history_gap"),
                    recent=recent(engine.store, engine.clock(), limit=12), protection=protection(engine))
    except (sqlite3.Error, ValueError, KeyError, TypeError):
        return dict(stage="unavailable", recent=[], protection=dict(stage="unverified", assets=[]))
