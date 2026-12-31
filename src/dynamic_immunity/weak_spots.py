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

``repair`` drafts a fix of the code, else a contract for the page, and asks a person about it. The operator starts it, or
the worker does. With ``patch.automatic`` a draft begins at once for what got through. For the rest one question is open at a
time: the next draft begins when a person has answered. ``patch.daily`` limits how many may begin in a day. A means that failed is not tried
again before something new got through. A repaired page that gives way again opens its spot again, and the next author
reads why the first fix failed.
"""
from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlencode

from .events import Event, http_event, more, route_of, unusual_headers, upgrade_view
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
FEW = 4                 # what a review found is fixed in portions that a person can read
SEVERITY = ("critical", "high", "medium", "low")
MEANS = ("patch", "contract")
AGAIN = 21600.0         # the same work is not started again within this time, nor a spot taken from whoever has it in hand
STALE, BROKE = "could not be merged any more", "did not hold"


# ── the record ────────────────────────────────────────────
def listing(engine: Any, states: Iterable[str] | None = None) -> list[dict[str, Any]]:
    return [s for s in engine.store.weak_spots() if states is None or s["state"] in states]


def counts(engine: Any) -> dict[str, int]:
    return dict(Counter(s["state"] for s in listing(engine)))


def _change(engine: Any, spots: list[dict[str, Any]], change: Callable[[dict[str, Any]], Any]) -> None:
    """Change spots as they are on record by now, and the caller's copies with them.

    A draft takes a while. Meanwhile clients show more, and the operator may have dismissed the spot."""
    with engine.store.atomic():
        here = {s["id"]: s for s in engine.store.weak_spots(changing=True)}
        for spot in (s for s in spots if s["id"] in here):
            now = here[spot["id"]]
            change(now)
            engine.store.save_weak_spot(now, engine.clock())
            spot.clear()
            spot.update(now)


def _find(engine: Any, page: str, kind: str) -> dict[str, Any]:
    for spot in engine.store.weak_spots(changing=True):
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
    return json.dumps([view.get("method"), view.get("target"), view.get("body"), request["respelled"], *([chosen] if (chosen := unusual_headers(view)) else []), *([view["lines"]] if view.get("lines") else [])])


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
    out, met = [], _met(engine, [r for requests in pages.values() for r in requests])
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
                    next(t for t in reversed(spot["tried"]) if t["result"] == "merged")["result"] = BROKE
                    spot["state"] = _state(spot, met)
            elif spot["state"] not in ("waiting", "dismissed") and (fresh or not spot["state"]):
                if spot["state"] != "cleared" or any(r["passed"] for r in fresh):
                    spot["state"] = _state(spot, met)
            engine.store.save_weak_spot(spot, engine.clock())
            out.append(spot)
    return out


def crossed(engine: Any, event: Any, why: str, answer: int, *, kind: str = "owner", title: str = "records of others in the answer", passed: bool = True,
            withheld: bool = False) -> None:
    """Keep that a page gave a client what is not for it. The guard knows who the client is, so nobody has to guess (``owners``)."""
    from .events import stored_view
    page = capability(event.view)
    if not page:
        return
    request = {"event": event.id, "ts": event.ts, "view": stored_view(event.view), "respelled": list(event.respelled), "answer": answer, "passed": passed, "withheld": withheld}
    with engine.store.atomic():
        spot = _find(engine, page, kind)
        _describe(spot, title=title, why=why, by="owners")
        if _shape(request) not in {_shape(r) for r in spot["requests"]}:
            spot["requests"] = (spot["requests"] + [request])[-KEPT:]
        if spot["state"] == "repaired" and passed and request["ts"] > spot["repaired"]:
            spot["returned"] += 1
            next(t for t in reversed(spot["tried"]) if t["result"] == "merged")["result"] = BROKE
            spot["state"] = "open"
        elif spot["state"] not in ("waiting", "dismissed", "repaired"):
            through = [r for r in spot["requests"] if r["passed"]]
            spot["state"] = "suspected" if not through else "guarded" if all(r.get("withheld") or r.get("refused_now") for r in through) else "open"
        engine.store.save_weak_spot(spot, engine.clock())


def _page(weakness: dict[str, Any]) -> str:
    """The page a reviewer of the source means: as named, else the one its rule is tied to, else the file."""
    def tied(condition: Any) -> str:
        if not isinstance(condition, dict):
            return ""
        if condition.get("field") in ("route", "path_clean", "path") and condition.get("op") == "eq":
            return str(condition.get("value", ""))
        return next(filter(None, map(tied, condition["all"])), "") if isinstance(condition.get("all"), list) else ""
    # Source code writes a page with a number in it as /orders/<int:id>, /orders/{id} or /orders/:id.
    named = re.search(r"/[^\s?#]*", re.sub(r"<[^<>/]*>|\{[^{}/]*\}|(?<=/):\w+", "1", str(weakness.get("page") or "")))
    rule = weakness.get("rule")
    page = named[0].lower() if named else tied(rule.get("match")) if isinstance(rule, dict) else ""
    return route_of(page) if page else "file:" + str(weakness.get("file", "?"))[:200]


def _kind(weakness: dict[str, Any]) -> str:
    number = re.search(r"\d+", str(weakness.get("cwe") or ""))
    return next((kind for kind, numbers in CWE.items() if number and int(number[0]) in numbers), "other")


def learn(engine: Any, weaknesses: list[dict[str, Any]], by: str) -> list[str]:
    """Add what a review of the source found. A spot that is on record already keeps its state and its history. Returns the new ones."""
    new = []
    with engine.store.atomic():
        for weakness in weaknesses:
            spot = _find(engine, _page(weakness), _kind(weakness))
            if weakness.get("title") and not spot["title"]:
                spot["read"] = True     # described by whoever read the code, not by whoever read a client's requests
            _describe(spot, by=by, **{k: weakness.get(k) for k in ("title", "why", "file", "line", "fix", "cwe", "severity")})
            if not spot["state"]:
                spot["state"] = "known"
                new.append(spot["id"])
            engine.store.save_weak_spot(spot, engine.clock())
            weakness["spot"] = spot["id"]
    return new


def on_record(engine: Any) -> list[dict[str, Any]]:
    """What a reviewer of the source has said already, for the next one. A repaired spot is left out: it may be back."""
    return [s for s in listing(engine) if s.get("read") and s["state"] != "repaired"]


def dismiss(engine: Any, identifier: str, back: bool = False) -> bool:
    """The operator's word that a page is meant to do this, or that it is not after all."""
    spots = [s for s in listing(engine) if s["id"] == identifier]
    met = _met(engine, [r for s in spots for r in s["requests"]]) if back else {}
    _change(engine, spots, lambda s: s.update(state=_state(s, met) if back else "dismissed"))
    return bool(spots)


# ── does it still give way? ───────────────────────────────
def refused(engine: Any, request: dict[str, Any]) -> bool:
    """Whether the guard would stop a recorded request today, from a client it knows nothing about. Nothing is sent."""
    if request.get("withheld") and ((engine.config.get("server") or {}).get("owners") or {}).get("mode") == "enforce":
        return True         # the application answered, and the check for owners kept the answer back
    view = upgrade_view(dict(request["view"]))
    view.update(_respelled=request["respelled"], _more=more(view.get("args") or (), str(view.get("body") or "")))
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


def _met(engine: Any, requests: list[dict[str, Any]]) -> dict[str, bool]:
    """What the requests that got through would meet now.

    Ask before a transaction, never within one. A judgement may have to wait for the engine, and whoever has the engine
    may be waiting for the store: the proxy judges requests in the process that this worker runs in."""
    return {_shape(r): refused(engine, r) for r in requests if r["passed"]}


def _state(spot: dict[str, Any], met: dict[str, bool]) -> str:
    """The state of a spot that nobody has repaired."""
    through = [r for r in spot["requests"] if r["passed"]]
    for request in through:
        request["refused_now"] = met.get(_shape(request), request.get("refused_now", False))
    return "open" if any(not r["refused_now"] for r in through) else "guarded" if through else "suspected" if spot["requests"] else "known"


def review(engine: Any) -> None:
    """Judge the unrepaired spots again after the rules changed."""
    version = engine.store.get("rules_version", 0)
    if engine.store.get("weak_spots_judged") == version:
        return
    for spot in listing(engine, ("open", "guarded")):
        before, met = spot["state"], _met(engine, spot["requests"])
        if _state(spot, met) != before:
            _change(engine, [spot], lambda s: s["state"] in ("open", "guarded") and s.update(state=_state(s, met)))
    engine.store.put("weak_spots_judged", version)


def here(engine: Any, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What is on record about the pages of some requests, for whoever investigates them."""
    from .defender.tools import wrap
    pages, now = {capability(json.loads(row["payload"]).get("view", {})) for row in rows}, engine.clock()
    return [{"page": wrap(s["page"], 200), "kind": s["kind"], "title": wrap(s["title"], 200), "state": s["state"],
             **({"repaired_minutes_ago": round((now - s["repaired"]) / 60)} if s["state"] == "repaired" else {}),
             **({"tried": [wrap("%s: %s" % (t["means"], t["result"]), 300) for t in s["tried"]]} if s["tried"] else {})}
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


def _urgency(spot: dict[str, Any]) -> tuple[int, float]:
    return (PENDING.index(spot["state"]) if spot["state"] in PENDING else len(PENDING)), spot["created"]


def _in_hand(engine: Any, spot: dict[str, Any]) -> bool:
    """Whether somebody drafts a repair of this spot at the moment. After ``AGAIN`` that draft is given up for lost."""
    return "drafting" in spot and spot["drafting"] > engine.clock() - AGAIN


def automatic(engine: Any) -> bool:
    """Whether repairs start by themselves, for what clients have shown and for what a review of the code found."""
    return (engine.config.get("patch") or {}).get("automatic") is True


def due(engine: Any) -> list[dict[str, Any]]:
    """Spots that a client showed and that nobody has in hand, most urgent first.

    With ``automatic``, only those that something got through. If there are none, a few of the others: what somebody tried
    and was refused, then what a review of the code found, one draft at a time. Two drafts on the same code get in each
    other's way, a person has to read both, and an attacker could have drafts written by trying pages that hold."""
    if not automatic(engine):
        return sorted((s for s in listing(engine, PENDING) if left(s) and not _in_hand(engine, s)), key=_urgency)
    shown = sorted((s for s in listing(engine, ("open", "guarded")) if left(s) and not _in_hand(engine, s)), key=_urgency)
    if shown or listing(engine, ("waiting",)):
        return shown
    rest = [s for s in listing(engine, ("suspected", "known")) if left(s)]
    if any(_in_hand(engine, s) for s in rest):
        return []
    return sorted(rest, key=lambda s: (s["state"] == "known", SEVERITY.index(s["severity"]) if s.get("severity") in SEVERITY else 2, s["created"]))[:FEW]


def daily(engine: Any) -> int | None:
    """How many repairs a day may start by themselves. None means that no number is set: with ``automatic`` they start as
    the evidence, the person's answers and the budget allow (``Defender.spare``). Without either, none starts: every draft
    costs calls to a model, and hands what a client sent to an author who writes code."""
    said = (engine.config.get("patch") or {}).get("daily")
    if said is None and automatic(engine):
        return None
    return said if type(said) is int and said > 0 else 0


def tested_first(engine: Any) -> bool:
    """Whether the project's tests run on a draft that nobody asked for before somebody has approved it."""
    return (engine.config.get("patch") or {}).get("test_before_approval", True) is not False


def job(engine: Any) -> str:
    """An id for the work that is due, or an empty string. It changes with the evidence, and after a while without."""
    work = sorted((s["id"], len(s["tried"]), max((r["ts"] for r in s["requests"]), default=0)) for s in due(engine))
    return "repair:%s:%d" % (uuid.uuid5(uuid.NAMESPACE_OID, json.dumps(work)).hex[:16], engine.clock() // AGAIN) if work else ""


def source(engine: Any) -> Path | None:
    """Where the operator said the code is: ``patch.source``, else what was surveyed last."""
    named = (engine.config.get("patch") or {}).get("source") or (engine.store.get("self_profile") or {}).get("root")
    return Path(named) if named and Path(named).is_dir() else None


def _room(defender: Any, chosen: bool) -> bool:
    """Whether the day has room for one more draft. What the operator asks for by hand is not counted."""
    store, day = defender.engine.store, int(defender.engine.clock() // 86400)
    used = store.get("weak_spot_repairs", {})
    done = used.get("n", 0) if used.get("day") == day else 0
    limit = daily(defender.engine)
    if not chosen and (limit is not None and done >= limit or automatic(defender.engine) and not defender.spare("patch")) or not defender._spend():
        return False
    if not chosen:
        store.put("weak_spot_repairs", {"day": day, "n": done + 1})
    return True


def _note(engine: Any, spots: list[dict[str, Any]], means: str, result: str, approval: str | None = None) -> None:
    def tried(spot: dict[str, Any]) -> None:
        # The author read what was known when the draft began. What came in since then gives the means another chance.
        spot["tried"].append({"means": means, "ts": spot.get("drafting", engine.clock()), "result": result[:300], "approval": approval})
        if approval and spot["state"] != "dismissed":
            spot["state"] = "waiting"
    _change(engine, spots, tried)


def asked(engine: Any, identifiers: list[Any], approval: str) -> None:
    """A person drafted a fix for these spots by hand and is asked about it now."""
    _note(engine, [s for s in listing(engine) if s["id"] in identifiers], "patch", "waiting", approval)


def _tell(defender: Any, spots: list[dict[str, Any]], what: str) -> None:
    """One message for each thing that an operator has to know about a spot."""
    fresh = [s for s in spots if s.get("told") != what]
    if fresh and defender.outbox is not None:
        defender.outbox.notify("weak-spot", "%d weak spot(s) need a person" % len(fresh), what, severity="warning",
                               untrusted="\n".join("%s %s (%s): %s" % (s["id"], s["page"], s["state"], s["title"]) for s in fresh)[:1500])
        _change(defender.engine, fresh, lambda s: s.update(told=what))


def announce(defender: Any) -> None:
    """Repairs do not start by themselves here, so say once that requests got through."""
    _tell(defender, [s for s in due(defender.engine) if s["state"] == "open" and "told" not in s],
          "Requests got through. 'immunity spots show' lists them, and 'immunity spots repair' has a fix drafted." +
          ("" if source(defender.engine) else " The guard has to know where the code is first: 'immunity init --source FOLDER'."))


def _able(defender: Any, folder: Path) -> str:
    """What is missing for a draft that starts from the code alone. An empty string if nothing is."""
    from .ops.patch import _git
    if defender.roster.patcher() is None:
        return "no coding-agent CLI (claude or codex) may edit a copy of the code"
    return "" if _git(folder, "rev-parse", "--show-toplevel")[0] == 0 else "the code is in no git repository that this account may use"


def repair(defender: Any, spots: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Draft the strongest repair that is left and ask a person. Without ``spots``, for whatever is due."""
    engine, chosen = defender.engine, spots is not None
    folder, wanted = source(engine), {s["id"] for s in spots or ()}
    if not chosen and folder and (first := due(engine)) and not any(r["passed"] for r in first[0]["requests"]) and (missing := _able(defender, folder)):
        # Not counted as a try, so that it starts as soon as somebody provides what is missing.
        _tell(defender, first, f"No fix can be drafted for this: {missing}. 'immunity spots show' tells more.")
        return {"due": len(first), "error": missing}
    with engine.store.atomic():     # the worker and the operator do not both pay for a draft of the same spot
        here = engine.store.weak_spots(changing=True)
        spots = sorted((s for s in here if s["id"] in wanted and not _in_hand(engine, s)), key=_urgency) if chosen else due(engine)
        spots = spots[:AT_ONCE]
        for spot in spots if folder else ():
            spot["drafting"] = engine.clock()
            engine.store.save_weak_spot(spot, engine.clock())
    if not spots:
        return {"due": 0, **({"in_hand": sorted(wanted)} if wanted else {})}
    if folder is None:
        _tell(defender, spots, "The guard does not know where the code of this application is, so it cannot draft a repair. "
                               "Name it with 'immunity survey <path>'.")
        return {"spots": [s["id"] for s in spots], "error": "no source"}
    try:
        return _repair(defender, spots, folder, chosen)
    finally:
        _change(engine, spots, lambda s: s.pop("drafting", None))


def _repair(defender: Any, spots: list[dict[str, Any]], folder: Path, chosen: bool) -> dict[str, Any]:
    from . import contract
    engine, out = defender.engine, {"spots": [s["id"] for s in spots]}
    for means, draft in (("patch", _patch), ("contract", _contract)):
        # Where nothing is left, the operator may still ask for another fix.
        rest = [s for s in spots if s["state"] in (*PENDING, "known") and means in (left(s) or ["patch"] * chosen)]
        if not rest:
            continue
        if means == "contract" and not contract.examples(engine):
            # The checks would refuse the draft, so do not pay for it.
            _tell(defender, rest, "A contract could limit the input of these pages, but there is no ordinary request to check it with. "
                                  "Add some with 'immunity keep'.")
            return dict(out, error="no ordinary request is on record")
        if not _room(defender, chosen):
            return dict(out, error="no repair left for today")
        _change(engine, rest, lambda s: s.update(drafting=engine.clock()))
        out[means] = draft(defender, rest, folder, chosen)
        if out[means].get("retry"):
            return out      # a model that cannot be reached says nothing about the means
    stuck = [s for s in spots if s["state"] in PENDING and not left(s)]
    if stuck:
        _tell(defender, stuck, "No repair could be drafted, or it was declined. Somebody has to look at the code.")
    return out


def _patch(defender: Any, spots: list[dict[str, Any]], folder: Path, chosen: bool) -> dict[str, Any]:
    from .ops import patch
    engine = defender.engine
    result = patch.draft(engine, defender.roster, defender.outbox, folder, spots=spots, test=chosen or tested_first(engine))
    sound = {s["id"]: result["sound"][n] for n, s in enumerate(spots) if n in result.get("sound", {})}
    unsolved = {s["id"]: result["unsolved"][n] for n, s in enumerate(spots) if n in result.get("unsolved", {}) and s["id"] not in sound}
    fine, rest = [s for s in spots if s["id"] in sound], [s for s in spots if s["id"] not in sound and s["id"] not in unsolved]
    beyond = [s for s in spots if s["id"] in unsolved]
    for spot in beyond:
        _note(engine, [spot], "patch", "not fixed: " + unsolved[spot["id"]])
    _tell(defender, beyond, "The author of a fix could not close this in the code alone. 'immunity spots show' tells why.")

    def withstands(spot: dict[str, Any]) -> None:
        merged = [t for t in spot["tried"] if t["result"] == BROKE]
        if merged:      # so it was not the repair that failed
            merged[-1]["result"] = "merged"
            spot["returned"] -= 1
        spot["state"] = spot["state"] if spot["state"] == "dismissed" else "repaired" if merged else "cleared"
    _change(engine, fine, withstands)
    for spot in fine:
        _note(engine, [spot], "patch", "no weakness in the code: " + sound[spot["id"]])
    _tell(defender, [s for s in fine if s["state"] == "repaired"],
          "Requests got through although the code in the repository withstands them. Is the merged fix in service?")
    # One author says so, who has read what the client wrote. That is not enough to forget about it in silence.
    _tell(defender, [s for s in fine if s["state"] == "cleared" and any(r["passed"] for r in s["requests"])],
          "Requests got through, and the author of a fix found nothing wrong in the code. 'immunity spots show' tells why. "
          "'immunity spots reopen ID' puts a spot back on the list.")
    if result["ok"]:
        _note(engine, rest, "patch", "waiting" if result["approval"] else "drafted", result["approval"])
    elif not result.get("retry"):
        _note(engine, rest, "patch", result["error"])
    return {k: result[k] for k in ("ok", "patch", "tests", "proof", "rounds", "approval", "error", "retry") if k in result}


def _contract(defender: Any, spots: list[dict[str, Any]], folder: Path, chosen: bool) -> dict[str, Any]:
    from . import contract
    engine = defender.engine
    result = contract.draft(defender, folder, pages=sorted({s["page"] for s in spots}), reasons=brief(defender.roster, spots, "survey"))
    if result.get("ok"):
        _note(engine, spots, "contract", "waiting", result["approval"])
    elif not result.get("retry"):
        _note(engine, spots, "contract", str(result.get("error") or result.get("problems")))
    return {k: result[k] for k in ("ok", "approval", "rounds", "error", "problems", "retry") if k in result}


def brief(roster: Any, spots: list[dict[str, Any]], role: str) -> str:
    """The spots as whoever repairs them reads them. Recorded requests go only to models that may see events, and so does
    what a model said about them."""
    from .defender.tools import wrap
    shown, parts = all(roster.gateway.sees(p.name, "events") for p in roster.for_role(role)), []
    for number, spot in enumerate(spots, 1):
        read = "requests" not in spot or spot.get("read", False)
        lines = ["Weak spot %d:" % number]
        for label, key in (("title", "title"), ("page", "page"), ("file", "file"), ("around line", "line"), ("category", "cwe"),
                           ("what could go wrong", "why"), ("suggested fix", "fix")):
            if spot.get(key) and (read or shown or key not in ("title", "why")):
                lines.append("  %s: %s" % (label, spot[key] if read or key not in ("title", "why") else wrap(spot[key])))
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
                (", sent in another spelling: " + wrap(", ".join(request["respelled"]), 100) if request["respelled"] else "") +
                (", with line breaks in: " + wrap(", ".join(map(str, view["lines"])), 100) if view.get("lines") else "")))
        parts.append("\n".join(lines))
    return "\n\n".join(parts) + "\n"


def decided(engine: Any, resolved: dict[str, Any], result: dict[str, Any]) -> None:
    """Carry a person's answer, or the lack of one, over to the spots that the repair was for."""
    from . import contract
    spots = [s for s in listing(engine, ("waiting",)) if resolved.get("id") and s["tried"][-1]["approval"] == resolved["id"]]
    if not spots:
        return
    decision, met = str(resolved.get("decision")), _met(engine, [r for s in spots for r in s["requests"]])
    # A newer proposal has taken the place of the one that these spots waited for.
    newer = (engine.store.get(contract.PENDING) or {}).get("approval") if decision == "withdrawn" else None

    def carry(spot: dict[str, Any]) -> None:
        last = spot["tried"][-1]
        if spot["state"] != "waiting" or last["approval"] != resolved["id"]:
            return
        if newer and last["means"] == "contract":
            last["approval"] = newer
            return
        if result.get("again"):         # the checkout was in the way, and the same fix is before the person once more
            last["approval"] = result["again"]
            return
        last["ts"] = engine.clock()
        if result.get("done") and last["means"] == "patch":
            last["result"] = "merged"
            spot.update(state="repaired", repaired=engine.clock())
        else:
            last["result"] = "in force" if result.get("done") else decision if decision != "approved" else \
                "was taken back because the deployment failed" if result.get("reverted") else \
                "failed the project's tests" if result.get("tests_failed") else STALE
            spot["state"] = _state(spot, met)
    _change(engine, spots, carry)
