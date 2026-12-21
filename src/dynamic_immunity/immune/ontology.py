"""Tenant-local, evidence-bearing workflow relationships with independent temporal checks."""

from __future__ import annotations

from collections import Counter

from .. import memory


def _count(rows):
    totals, edges = Counter(), Counter()
    for row in rows:
        items = set(row["steps"])
        totals.update(items)
        edges.update({(a, "followed_by", b) for a, b in zip(row["steps"], row["steps"][1:])})
        edges.update((a, "predicts", row["goal"]) for a in items)
    return totals, edges


def infer(data, prior=()):
    """One vote per case. Discover on fit. A later development slice may contradict the relationship."""
    support, counts = _count(data["fit"])
    checked, observed = _count(data["dev"])
    known = {(r["subject"], r["relation"], r["object"]) for r in prior}
    pool = [key for key, n in counts.items() if n >= 8 and n * 3 >= support[key[0]] * 2]
    pool = sorted(set(pool) | known, key=lambda k: (k not in known, -counts[k], k))[:128]
    result = []
    for key in pool:
        source, relation, target = key
        train = [counts[key], support[source]]
        dev = [observed[key], checked[source]]
        state = "insufficient"
        if support[source] >= 8 and checked[source] >= 5:
            if 3 * train[0] >= 2 * train[1] and 3 * dev[0] >= 2 * dev[1]:
                state = "supported"
            elif 3 * dev[0] <= dev[1] or 3 * train[0] <= train[1]:
                state = "contradicted"
            else:
                state = "uncertain"
        result.append(
            {
                "subject": source,
                "relation": relation,
                "object": target,
                "fit": train,
                "dev": dev,
                "prior": key in known,
                "status": state,
            }
        )
    return result


def recalled(engine, data):
    if not data.get("scope"):
        return []
    row = engine.store.get("workflow_graph_" + data["scope"])
    if not row or engine.clock() - row["at"] > 180 * 86400:
        return []
    return [r for r in row["edges"] if r["status"] == "supported"]


def remember(engine, key, data, history):
    if "scope" not in data or "graph" not in history:
        return
    name = "workflow_graph_" + data["scope"]
    current = engine.store.get(name, {})
    created = engine.store._all("SELECT created FROM workflow_studies WHERE id=?", (key,))[0]["created"]
    if current.get("created", -1) > created:
        return
    edges = history["graph"]
    engine.store.put(name, {"created": created, "at": engine.clock(), "study": key, "edges": edges})
    from .. import knowledge
    knowledge.record(engine, knowledge.workflow, data["scope"], key, edges)
    memory.record(engine, "signal", key, "workflow-relations", **Counter(r["status"] for r in edges))


def public(edges, names, labels, limit=18):
    """Never share raw symbols from a prior study, including those missing from today's vocabulary."""
    out = []
    for row in sorted(edges, key=lambda r: (r["status"] != "contradicted", not r["prior"], -r["fit"][0])):
        left = names.get(row["subject"])
        right = (labels if row["relation"] == "predicts" else names).get(row["object"])
        if left and right and row["status"] in ("supported", "contradicted"):
            out.append([left, row["relation"], right, row["status"], row["fit"], row["dev"]])
            if len(out) >= limit:
                break
    return out
