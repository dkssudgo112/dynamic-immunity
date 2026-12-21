"""Closed, exact-match preventive policies. The author never receives the independent panel."""
from __future__ import annotations

from collections import Counter, defaultdict
from itertools import combinations

from ..control.model import IMMUTABLE, RECOVERY, TARGETS, canonical, digest, exact, parse, require
from ..defender.authors import attribution
from ..feeds.response import read_pin

WEB = "web.request"
TOOL = "agent.tool"
MCP = "mcp.call"
FIELDS = {WEB: ("path_clean", "args", "method"), TOOL: ("tool", "source", "labels"),
          MCP: ("mcp_server", "mcp_tool", "source")}
OPERATIONS = frozenset(t for t in TARGETS if t not in IMMUTABLE + RECOVERY
                       and t.partition(".")[0] not in ("web", "agent", "mcp"))
MAX_GROUPS = 8
SYSTEM = """Choose one narrow temporary protection from aggregate training evidence. Each choice
contains one or more alternative exact conjunctions bound to one service and operation.
Prefer specific conditions with independent support. Avoid previous failures. Preserve normal
workflows and protect every positive example. Do not add fields, commands or text. Return only a
JSON object with the integer choice index, for example {"choice":0}."""


def fields(target):
    require(target in FIELDS or target in OPERATIONS, "unsupported virtual patch target")
    return FIELDS.get(target, ("resource", "qualifier"))


def _value(value):
    require(type(value) is str and value.strip() == value and 0 < len(value) <= 256 and value.isprintable(),
            "expected a short public selector")
    return value.casefold()


def panel(pin, binding):
    data = parse(read_pin(pin, 1024 * 1024), 1024 * 1024)
    exact(data, ("binding", "cases"))
    require(data["binding"] == binding, "wrong service, version, advisory or operation")
    rows, target = data["cases"], binding["target"]
    require(type(rows) is list and 4 <= len(rows) <= 512, "missing or oversized evaluation")
    allowed = fields(target)
    for row in rows:
        exact(row, ("id", "subject", "expect", "fields"))
        for key in ("id", "subject"):
            row[key] = _value(row[key])
        require(row["expect"] in ("protect", "allow"))
        exact(row["fields"], allowed)
        values = row["fields"] = {k: _value(v) for k, v in row["fields"].items()}
        if target == WEB:
            require(values["path_clean"].startswith("/") and "=" in values["args"]
                    and values["args"].partition("=")[0], "invalid HTTP projection")
    for key in ("id", "subject"):
        require(len({r[key] for r in rows}) == len(rows), "reused evaluation identity")
    require(all(sum(r["expect"] == label for r in rows) >= 2 for label in ("protect", "allow")),
            "two distinct subjects required per outcome")
    return rows


def _parts(selector):
    if "any" not in selector:
        return [selector]
    exact(selector, ("any",))
    parts = selector["any"]
    require(type(parts) is list and 2 <= len(parts) <= MAX_GROUPS and
            all(type(p) is dict and 2 <= len(p) <= 3 and "any" not in p for p in parts))
    return parts


def _matches(selector, values):
    for field, wanted in selector.items():
        actual = values.get(field)
        options = actual if isinstance(actual, (list, tuple)) else (actual,)
        if not any(isinstance(item, str) and item.casefold() == wanted for item in options):
            return False
    return True


def matches(selector, values):
    return any(_matches(part, values) for part in _parts(selector))


def _assess(rows, selector, anchor):
    positive = [r for r in rows if r["expect"] == "protect"]
    normal = [r for r in rows if r["expect"] == "allow"]
    parts = _parts(selector)
    controls = Counter(r["fields"][anchor] for r in normal)
    # Count each event once. Only subjects uniquely protected by a clause justify that clause.
    hits = [[i for i, part in enumerate(parts) if _matches(part, row["fields"])] for row in positive]
    result = dict(protected=sum(bool(h) for h in hits), positive=len(positive),
                  false_positives=sum(matches(selector, r["fields"]) for r in normal), normal=len(normal),
                  same_resource=sum(controls[k] for k in {part[anchor] for part in parts}))
    if len(parts) > 1:
        unique = Counter(h[0] for h in hits if len(h) == 1)
        result["groups"] = [dict(unique=unique[i], same_resource=controls[part[anchor]])
                            for i, part in enumerate(parts)]
    return result


def _clean(report):
    return (report["protected"] == report["positive"] and not report["false_positives"]
            and report["same_resource"] >= 1
            and all(g["unique"] >= 2 and g["same_resource"] for g in report.get("groups", ())))


def _layouts(target):
    # A resource alone is never sufficient. Require a named argument for HTTP and both MCP names.
    names = fields(target)
    for size in range(2, len(names) + 1):
        for keys in combinations(names, size):
            if names[0] in keys and (target not in (WEB, MCP) or names[1] in keys):
                yield keys


def _choices(rows, target):
    """Prefer the original single rule. Otherwise try a bounded cover per field preference.

    Inspired by coverage-checked admission (GenWebSec, §5.2). Use only the pinned training
    projection. No Cartesian products of values, free-form model predicates or holdout search.
    """
    anchor = fields(target)[0]
    positives = [r["fields"] for r in rows if r["expect"] == "protect"]
    normal = [r["fields"] for r in rows if r["expect"] == "allow"]
    controls = {r[anchor] for r in normal}
    layouts = list(_layouts(target))
    singles, pool = [], []
    for keys in layouts:
        def projection(row):
            return tuple(row[k] for k in keys)

        unsafe = {projection(r) for r in normal}
        buckets = defaultdict(set)
        for i, row in enumerate(positives):
            buckets[projection(row)].add(i)
        for values, covered in buckets.items():
            if len(covered) < 2 or values in unsafe or values[0] not in controls:
                continue
            part = dict(zip(keys, values))
            if len(covered) == len(positives):
                singles.append((part, _assess(rows, part, anchor)))
            else:
                pool.append((part, covered))
    if singles:
        return singles

    choices = []
    for preferred in layouts:
        remaining = set(range(len(positives)))
        parts = []
        while remaining and len(parts) < MAX_GROUPS:
            # Never reuse evidence across training groups. Break ties independently of row order.
            eligible = ((part, covered) for part, covered in pool if covered <= remaining)
            best = min(eligible, default=None, key=lambda pair: (
                tuple(pair[0]) != preferred, -len(pair[1]), len(pair[0]), canonical(pair[0])))
            if not best:
                break
            parts.append(best[0])
            remaining.difference_update(best[1])
        if remaining:
            continue
        selector = {"any": sorted(parts, key=canonical)}
        score = _assess(rows, selector, anchor)
        if _clean(score) and (selector, score) not in choices:
            choices.append((selector, score))
    return sorted(choices, key=lambda item: len(item[0]["any"]))


def excluded(history):
    return {signature for h in history if h["state"] in ("false_positive", "unhealthy", "rejected")
            for signature in h["excluded"]}


def failed_scope(selector):
    """A broader conjunction still matches everything the failed selector matched."""
    return [digest({k: part[k] for k in subset}) for part in _parts(selector)
            for size in range(2, len(part) + 1) for subset in combinations(part, size)]


def _choice(raw, count):
    reply = parse(raw.encode(), 1024)
    exact(reply, ("choice",))
    index = reply["choice"]
    require(type(index) is int and 0 <= index < count, "unrecognized model choice")
    return index


def propose(plan, binding, context, history, author=None):
    rows = panel(plan["training"], binding)
    veto = excluded(history)
    baseline = _choices(rows, plan["target"])
    options = [(r, grade) for r, grade in baseline if all(digest(p) not in veto for p in _parts(r))]
    require(options, "no safe candidate after normal controls and prior failures")
    index, by = 0, "local"
    if author is not None:
        prompt = dict(context, previous=[h["state"] for h in history[-8:]], choices=[
            dict(choice=i, fields=[sorted(p) for p in _parts(rule)] if "any" in rule else sorted(rule),
                 training=report) for i, (rule, report) in enumerate(options)])
        raw = author.complete(SYSTEM, canonical(prompt).decode("ascii"), role="research", timeout=90,
                              accept=lambda value: _choice(value, len(options)))
        index, by = _choice(raw, len(options)), author.name
        require(by != "local" and attribution(by), "unrecognized model choice")
    return dict(selector=options[index][0], author=by, baseline=baseline[0][0])


def conflicts(engine, target, selector, *, deployed=False):
    if target not in FIELDS:
        return False
    from .verify import _view, example_view
    surface = "server" if target == WEB else "agent"
    for item in engine.store.keeps(surface):
        if deployed and item["source"] != "operator":
            continue
        built = example_view(surface, item["example"], engine.config["agent"])
        if built and matches(selector, built[1]):
            return True
    # A client cannot take an already deployed rule down by planting a traffic sample.
    return not deployed and any(matches(selector, _view(payload))
                                for payload, _, trusted in engine.store.corpus_rows(surface) if trusted)


def check_panels(plan, binding):
    train = panel(plan["training"], binding)
    holdout = panel(plan["validation"], binding)
    for k in ("id", "subject"):
        require({r[k] for r in train}.isdisjoint(r[k] for r in holdout), "independent panel overlaps training")
    return train, holdout


def verify(engine, plan, binding, proposal):
    train, holdout = check_panels(plan, binding)
    choices = _choices(train, plan["target"])
    rule = proposal["selector"]
    require(choices and rule in [item[0] for item in choices] and proposal["baseline"] == choices[0][0],
            "candidate differs from training")
    anchor = fields(plan["target"])[0]
    test = _assess(holdout, rule, anchor)
    conflict = conflicts(engine, plan["target"], rule)
    return dict(training=_assess(train, rule, anchor), validation=test, normal_conflict=conflict,
                local=_assess(holdout, proposal["baseline"], anchor), passed=_clean(test) and not conflict)


def from_feed(engine, plan, context, history):
    """Admit only exact, service-qualified subsets of the legacy advisory grammar."""
    binding = context["binding"]
    target = plan["target"]
    require(target in FIELDS, "feed drafts require a web or agent target")
    expected = dict(id=binding["advisory"], package=context["package"],
                    ecosystem=context["ecosystem"], version=binding["version"])
    surface = "server" if target == WEB else "agent"
    options = _choices(panel(plan["training"], binding), target)
    veto = excluded(history)
    for row in engine.store.antibodies(states=("observing",)):
        if (row["origin"] != "cve" or row["surface"] != surface or row["expires"] <= engine.clock()
                or engine.store.get("advisory-draft:" + row["id"]) != expected):
            continue
        rule = row["rule"]
        match = rule.get("match", {})
        if rule.get("action") != "deny" or set(match) != {"all"} or rule.get("disputed_by"):
            continue
        selector = {}
        for leaf in match["all"]:
            if (set(leaf) != {"field", "op", "value"} or leaf["op"] != "eq"
                    or leaf["field"] not in fields(target) or leaf["field"] in selector):
                break
            selector[leaf["field"]] = _value(leaf["value"])
        else:
            if selector in [r for r, _ in options] and digest(selector) not in veto:
                return dict(selector=selector, author="feed", draft=row["id"], baseline=options[0][0])
    raise ValueError("no eligible advisory draft")
