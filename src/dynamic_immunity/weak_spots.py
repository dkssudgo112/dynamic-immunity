"""Weak spots: what the application gives away, how that is known, and what was done about it.

A learned rule knows the requests it was written from. The flaw behind them stays in the code, and the next client
spells the request another way. So a weakness that showed itself is kept here, with the requests that showed it, until
it is gone:

    known       found by reading the source; nobody has tried it yet
    suspected   somebody tried it and was refused; whether the code would have held is not known
    open        requests got through, and at least one of them would get through again
    guarded     the guard refuses all of them now; the code is as it was
    waiting     a person has a repair in front of them
    repaired    the repair is merged
    cleared     whoever read the code found nothing wrong there
    dismissed   the operator says that this is what the page is for

``repair`` starts without being asked once a client has shown a weakness, and always ends in a question to a person: a
fix of the code first, else a contract for the page. A means that failed is not tried again before something new got
through. A repaired page that gives way again opens its spot again, and the next author reads why the first fix failed.
"""
from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlencode

from .events import Event, http_event, route_of, upgrade_view
from .immune.unnoticed import answer_size, arrived, respelled
from .immune.verify import capability

KINDS = {
    "query": "input becomes part of a database query",
    "command": "input becomes part of a command line",
    "file": "input names a file that the page should not open",
    "address": "input makes the server fetch an address it should not",
    "code": "input is evaluated as code or as a template",
    "markup": "input is shown to other people as markup or script",
    "owner": "a client reaches a record that belongs to somebody else",
    "role": "a client gets rights that it does not have",
    "combination": "choices that are harmless one by one open too much together",
    "other": "none of these",
}
CWE = {"query": (89, 90, 564, 643, 943), "command": (77, 78, 88), "file": (22, 23, 35, 36, 73, 98, 434), "address": (601, 918),
       "code": (94, 95, 96, 502, 917, 1336), "markup": (79, 80, 116), "owner": (284, 285, 359, 639, 862, 863),
       "role": (250, 266, 269, 287, 306, 915), "combination": (840, 841)}
PENDING = ("open", "guarded", "suspected")      # what ``repair`` works on, most urgent first
KEPT, TRIES, AT_ONCE = 12, 3, 8
MEANS = ("patch", "contract")
AGAIN = 21600.0         # the same work is not started again within this time
STALE, BROKE = "could not be merged any more", "did not hold"


# ── the record ────────────────────────────────────────────
def listing(engine: Any, states: Iterable[str] | None = None) -> list[dict[str, Any]]:
    return [s for s in engine.store.weak_spots() if states is None or s["state"] in states]


def counts(engine: Any) -> dict[str, int]:
    return dict(Counter(s["state"] for s in listing(engine)))


def _find(engine: Any, page: str, kind: str) -> dict[str, Any]:
    for spot in engine.store.weak_spots():
        if (spot["page"], spot["kind"]) == (page, kind):
            return spot
    return {"id": "weak_" + uuid.uuid4().hex[:8], "page": page, "kind": kind, "state": "", "created": engine.clock(),
            "title": "", "why": "", "requests": [], "tried": [], "returned": 0}


def _describe(spot: dict[str, Any], **said: Any) -> None:
    """Later descriptions fill gaps. They do not replace what the first one said."""
    for key, value in said.items():
        if value and not spot.get(key):
            spot[key] = value if isinstance(value, int) else str(value)[:600]


def _shape(request: dict[str, Any]) -> str:
    view = request["view"]
    return json.dumps([view.get("method"), view.get("target"), view.get("body"), request["respelled"]])


def report(engine: Any, rows: list[dict[str, Any]], *, kind: str, title: str, why: str, by: str) -> list[dict[str, Any]]:
    """Keep a weakness that recorded requests showed, one spot for each page they went to.

    The pages come from the requests, so nobody can name one that was never asked for.
    """
    pages: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        view = json.loads(row["payload"]).get("view", {})
        if row["surface"] == "server" and capability(view):
            pages.setdefault(capability(view), []).append({
                "event": row["id"], "ts": row["ts"], "view": view, "respelled": respelled(row), "answer": answer_size(row),
                "passed": arrived(row)})
    out = []
    with engine.store.atomic():
        for page, requests in pages.items():
            spot = _find(engine, page, kind if kind in KINDS else "other")
            _describe(spot, title=title, why=why, by=by)
            seen = {_shape(r): r for r in spot["requests"]}
            fresh = [r for r in requests if _shape(r) not in seen or (r["passed"] and r["ts"] > seen[_shape(r)]["ts"])]
            seen.update((_shape(r), r) for r in fresh)
            # What got through says most, and the newest of it says what still does.
            spot["requests"] = sorted(sorted(seen.values(), key=lambda r: (r["passed"], r["ts"]))[-KEPT:], key=lambda r: r["ts"])
            if spot["state"] == "repaired":
                if any(r["passed"] and r["ts"] > spot["repaired"] for r in fresh):
                    spot["returned"] += 1
                    spot["tried"][-1]["result"] = BROKE
                    spot["state"] = judge(engine, spot)
            elif spot["state"] not in ("waiting", "dismissed") and (fresh or not spot["state"]):
                if spot["state"] != "cleared" or any(r["passed"] for r in fresh):
                    spot["state"] = judge(engine, spot)
            engine.store.save_weak_spot(spot, engine.clock())
            out.append(spot)
    return out


def _page(weakness: dict[str, Any]) -> str:
    """The page a reviewer of the source means: as named, else the one its rule is tied to, else the file."""
    def tied(condition: Any) -> str:
        if not isinstance(condition, dict):
            return ""
        if condition.get("field") in ("route", "path_clean", "path") and condition.get("op") == "eq":
            return str(condition.get("value", ""))
        return next(filter(None, map(tied, condition["all"])), "") if isinstance(condition.get("all"), list) else ""
    named, rule = re.search(r"/[^\s?#]*", str(weakness.get("page") or "")), weakness.get("rule")
    page = named[0].lower() if named else tied(rule.get("match")) if isinstance(rule, dict) else ""
    return route_of(page) if page else "file:" + str(weakness.get("file", "?"))[:200]


def _kind(weakness: dict[str, Any]) -> str:
    number = re.search(r"\d+", str(weakness.get("cwe") or ""))
    return next((kind for kind, numbers in CWE.items() if number and int(number[0]) in numbers), "other")


def learn(engine: Any, weaknesses: list[dict[str, Any]], by: str) -> None:
    """Add what a review of the source found. A spot that is on record already keeps its state and its history."""
    with engine.store.atomic():
        for weakness in weaknesses:
            spot = _find(engine, _page(weakness), _kind(weakness))
            _describe(spot, by=by, **{k: weakness.get(k) for k in ("title", "why", "file", "line", "fix", "cwe", "severity")})
            spot["state"] = spot["state"] or "known"
            engine.store.save_weak_spot(spot, engine.clock())
            weakness["spot"] = spot["id"]


def dismiss(engine: Any, identifier: str, back: bool = False) -> bool:
    """The operator's word that a page is meant to do this, or that it is not after all."""
    for spot in listing(engine):
        if spot["id"] == identifier:
            spot["state"] = judge(engine, spot) if back else "dismissed"
            engine.store.save_weak_spot(spot, engine.clock())
            return True
    return False


# ── does it still give way? ───────────────────────────────
def refused(engine: Any, request: dict[str, Any]) -> bool:
    """Whether the guard would stop a recorded request today, from a client it knows nothing about. Nothing is sent."""
    view = upgrade_view(dict(request["view"]))
    if engine.evaluate(Event("server", "http.request", ["ip:0.0.0.0", "fp:replay"], view, dry_run=True)).blocked:
        return True
    pages = engine._contracts if engine.config.get("mode", "enforce") != "observe" else None
    item = pages.routes.get(view.get("route", "")) if pages else None
    if item is None:
        return False
    # A contract reads what was really sent. On record is the decoded, lower-case text, so a parameter that was spelled
    # differently gets a different spelling here too.
    names, args = {n.lower(): n for n in item["params"]}, []
    for name, _, value in (str(a).partition("=") for a in view.get("args") or []):
        if name in request["respelled"]:
            value = value.swapcase() if value.swapcase() != value else value + " "
        args.append((names.get(name, name), value, name in view.get("param_names", [])))
    query, form = ([(n, v) for n, v, asked in args if asked is which] for which in (True, False))
    kind = view.get("content_type", "") if view.get("body") else ""
    body = "" if not kind else json.dumps(dict(form)) if "json" in kind else urlencode(form)
    again = http_event(view.get("method", "GET"), quote(view.get("path", "/")) + ("?" + urlencode(query) if query else ""),
                       {"content-type": kind} if kind else {}, body, "0.0.0.0", dry_run=True)
    return bool(pages.judge(again)[0])


def judge(engine: Any, spot: dict[str, Any]) -> str:
    """The state of a spot that nobody has repaired, from what its requests would meet now."""
    through = [r for r in spot["requests"] if r["passed"]]
    for request in through:
        request["refused_now"] = refused(engine, request)
    return "open" if any(not r["refused_now"] for r in through) else "guarded" if through else "suspected" if spot["requests"] else "known"


def review(engine: Any) -> None:
    """Judge the unrepaired spots again after the rules changed."""
    version = engine.store.get("rules_version", 0)
    if engine.store.get("weak_spots_judged") == version:
        return
    for spot in listing(engine, ("open", "guarded")):
        state = judge(engine, spot)
        if state != spot["state"]:
            spot["state"] = state
            engine.store.save_weak_spot(spot, engine.clock())
    engine.store.put("weak_spots_judged", version)


def here(engine: Any, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What is on record about the pages of some requests, for whoever investigates them."""
    pages, now = {capability(json.loads(row["payload"]).get("view", {})) for row in rows}, engine.clock()
    return [{"page": s["page"], "kind": s["kind"], "title": s["title"], "state": s["state"],
             **({"repaired_minutes_ago": round((now - s["repaired"]) / 60)} if s["state"] == "repaired" else {}),
             **({"tried": ["%s: %s" % (t["means"], t["result"]) for t in s["tried"]]} if s["tried"] else {})}
            for s in listing(engine) if s["page"] in pages][:12]


# ── repair ────────────────────────────────────────────────
def left(spot: dict[str, Any]) -> list[str]:
    """The means that can still be tried. A new request that got through gives a means that failed another chance."""
    newest = max((r["ts"] for r in spot["requests"] if r["passed"]), default=0.0)

    def spent(means: str) -> bool:
        tried = [t for t in spot["tried"] if t["means"] == means]
        return len(tried) >= TRIES or any(t["ts"] >= newest and t["result"] != STALE for t in tried)
    # A contract says what a page accepts. Whose record a number belongs to is not something it can say.
    limits = newest and spot["kind"] != "owner" and spot["page"].startswith("/")
    return [m for m in MEANS if not spent(m) and (m == "patch" or limits)]


def due(engine: Any) -> list[dict[str, Any]]:
    """Spots that a client showed and that nobody has in hand, most urgent first."""
    return sorted((s for s in listing(engine, PENDING) if left(s)), key=lambda s: (PENDING.index(s["state"]), s["created"]))


def job(engine: Any) -> str:
    """An id for the work that is due, or an empty string. It changes with the evidence, and after a while without."""
    work = sorted((s["id"], len(s["tried"]), max((r["ts"] for r in s["requests"]), default=0)) for s in due(engine))
    return "repair:%s:%d" % (uuid.uuid5(uuid.NAMESPACE_OID, json.dumps(work)).hex[:16], engine.clock() // AGAIN) if work else ""


def source(engine: Any) -> Path | None:
    """Where the operator said the code is: ``patch.source``, else what was surveyed last."""
    named = (engine.config.get("patch") or {}).get("source") or (engine.store.get("self_profile") or {}).get("root")
    return Path(named) if named and Path(named).is_dir() else None


def _room(defender: Any) -> bool:
    store, day = defender.engine.store, int(defender.engine.clock() // 86400)
    used = store.get("weak_spot_repairs", {})
    done = used.get("n", 0) if used.get("day") == day else 0
    if done >= int((defender.engine.config.get("patch") or {}).get("daily", 4)) or not defender._spend():
        return False
    store.put("weak_spot_repairs", {"day": day, "n": done + 1})
    return True


def _note(engine: Any, spots: list[dict[str, Any]], means: str, result: str, approval: str | None = None) -> None:
    for spot in spots:
        spot["tried"].append({"means": means, "ts": engine.clock(), "result": result[:300], "approval": approval})
        spot["state"] = "waiting" if approval else spot["state"]
        engine.store.save_weak_spot(spot, engine.clock())


def asked(engine: Any, identifiers: list[Any], approval: str) -> None:
    """A person drafted a fix for these spots by hand and is asked about it now."""
    _note(engine, [s for s in listing(engine) if s["id"] in identifiers], "patch", "waiting", approval)


def _tell(defender: Any, spots: list[dict[str, Any]], what: str) -> None:
    """One message for each thing that an operator has to know about a spot."""
    fresh = [s for s in spots if s.get("told") != what]
    if fresh and defender.outbox is not None:
        defender.outbox.notify("weak-spot", "%d weak spot(s) need a person" % len(fresh), what, severity="warning",
                               untrusted="\n".join("%s %s (%s): %s" % (s["id"], s["page"], s["state"], s["title"]) for s in fresh)[:1500])
    for spot in fresh:
        spot["told"] = what
        defender.engine.store.save_weak_spot(spot, defender.engine.clock())


def repair(defender: Any, spots: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Draft the strongest repair that is left and ask a person. Without ``spots``, for whatever is due."""
    engine, chosen = defender.engine, spots is not None
    spots = (due(engine) if spots is None else spots)[:AT_ONCE]
    if not spots:
        return {"due": 0}
    folder, out = source(engine), {"spots": [s["id"] for s in spots]}
    if folder is None:
        _tell(defender, spots, "The guard does not know where the code of this application is, so it cannot draft a repair. "
                               "Name it with 'immunity survey <path>'.")
        return dict(out, error="no source")
    for means, draft in (("patch", _patch), ("contract", _contract)):
        rest = [s for s in spots if s["state"] in (*PENDING, "known") and (means in left(s) or chosen and means == "patch")]
        if not rest:
            continue
        if not _room(defender):
            return dict(out, error="no repair left for today")
        out[means] = draft(defender, rest, folder)
        if out[means].get("retry"):
            return out      # a model that cannot be reached says nothing about the means
    stuck = [s for s in spots if s["state"] in PENDING and not left(s)]
    if stuck:
        _tell(defender, stuck, "No repair could be drafted, or it was declined. Somebody has to look at the code.")
    return out


def _patch(defender: Any, spots: list[dict[str, Any]], folder: Path) -> dict[str, Any]:
    from .ops import patch
    engine = defender.engine
    result = patch.draft(engine, defender.roster, defender.outbox, folder, spots=spots)
    sound = {s["id"]: result["sound"][n] for n, s in enumerate(spots) if n in result.get("sound", {})}
    for spot in (s for s in spots if s["id"] in sound):
        merged = [t for t in spot["tried"] if t["result"] == BROKE]
        spot["state"] = "repaired" if merged else "cleared"
        if merged:      # so it was not the repair that failed
            merged[-1]["result"] = "merged"
            spot["returned"] -= 1
            _tell(defender, [spot], "Requests got through although the code in the repository withstands them. Is the merged fix in service?")
        _note(engine, [spot], "patch", "no weakness in the code: " + sound[spot["id"]])
    rest = [s for s in spots if s["id"] not in sound]
    if result["ok"]:
        _note(engine, rest, "patch", "waiting" if result["approval"] else "drafted", result["approval"])
    elif not result.get("retry"):
        _note(engine, rest, "patch", result["error"])
    return {k: result[k] for k in ("ok", "patch", "tests", "proof", "rounds", "approval", "error", "retry") if k in result}


def _contract(defender: Any, spots: list[dict[str, Any]], folder: Path) -> dict[str, Any]:
    from . import contract
    engine = defender.engine
    before = (engine.store.get(contract.PENDING) or {}).get("approval")
    result = contract.draft(defender, folder, pages=sorted({s["page"] for s in spots}), reasons=brief(defender.roster, spots, "survey"))
    if result.get("ok"):
        for spot in listing(engine, ("waiting",)):      # the new question covers what the one it replaces was about
            if before and spot["tried"][-1]["approval"] == before:
                spot["tried"][-1]["approval"] = result["approval"]
                engine.store.save_weak_spot(spot, engine.clock())
        _note(engine, spots, "contract", "waiting", result["approval"])
    elif not result.get("retry"):
        _note(engine, spots, "contract", str(result.get("error") or result.get("problems")))
    return {k: result[k] for k in ("ok", "approval", "rounds", "error", "problems", "retry") if k in result}


def brief(roster: Any, spots: list[dict[str, Any]], role: str) -> str:
    """The spots as whoever repairs them reads them. Recorded requests go only to models that may see events."""
    from .defender.tools import wrap
    shown, parts = all(roster.gateway.sees(p.name, "events") for p in roster.for_role(role)), []
    for number, spot in enumerate(spots, 1):
        lines = ["Weak spot %d:" % number] + ["  %s: %s" % (label, spot[key]) for label, key in (
            ("title", "title"), ("page", "page"), ("file", "file"), ("around line", "line"), ("category", "cwe"),
            ("what could go wrong", "why"), ("suggested fix", "fix")) if spot.get(key)]
        if spot.get("kind", "other") != "other":
            lines.append("  kind: " + KINDS[spot["kind"]])
        broke = bool(spot.get("returned"))
        if broke:
            lines.append("  An earlier fix for this is in the code already, and it did not hold.")
        for request in spot.get("requests", [])[-6:] if shown else []:
            view = request["view"]
            said = "was turned down before it did anything, so what the code would do is not known" if not request["passed"] else \
                "got through after that fix" if broke and request["ts"] > spot["repaired"] else "got through"
            text = "%s %s %s" % (view.get("method", ""), view.get("target", ""), view.get("body") or "")
            lines.append("  a request that %s: %s%s%s" % (
                said, wrap(text.strip(), 400), ", answer of %d bytes" % request["answer"] if request["answer"] else "",
                ", sent in another spelling: " + wrap(", ".join(request["respelled"]), 100) if request["respelled"] else ""))
        parts.append("\n".join(lines))
    return "\n\n".join(parts) + "\n"


def decided(engine: Any, resolved: dict[str, Any], result: dict[str, Any]) -> None:
    """Carry a person's answer, or the lack of one, over to the spots that the repair was for."""
    for spot in listing(engine, ("waiting",)):
        last, now = spot["tried"][-1], engine.clock()
        if not resolved.get("id") or last["approval"] != resolved["id"]:
            continue
        last["ts"] = now
        if result.get("done") and last["means"] == "patch":
            last["result"] = "merged"
            spot.update(state="repaired", repaired=now)
        else:
            decision = str(resolved.get("decision"))
            last["result"] = "in force" if result.get("done") else decision if decision != "approved" else \
                "was taken back because the deployment failed" if result.get("reverted") else STALE
            spot["state"] = judge(engine, spot)
        engine.store.save_weak_spot(spot, now)
