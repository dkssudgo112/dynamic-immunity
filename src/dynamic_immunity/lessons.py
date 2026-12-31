"""Experience that travels by itself: from the service that was attacked to the guide, and from the guide to every other service.

    a service      its worker makes a case as soon as an attack was investigated and is over, and once more when the rules it led to have
                   proved right. It sends the case to the teacher, takes the guide in return and writes rules with it. A new service does
                   so after its first ordinary day, before anybody attacks it. Whoever investigates an attack there reads the guide too
    the teacher    one guard that the operator chose. Its worker rewrites the guide from the cases and hands out the better one. It also
                   reads the guide again when memory dreaming, on its own records or those of a service, keeps finding the same gap

    service A ── case ──>  teacher  ── guide ──> service B
    service B ── case ──>           ── guide ──> service A

``immunity experience`` does the same steps by hand. With ``experience.auto`` the worker does them. ``experience.hub`` is the address of
the teacher; without it a guard teaches itself. The exchange uses the signed transport of the fleet with a secret of its own
(``IMMUNITY_EXPERIENCE_TOKEN``), because a fleet's secret can have a client blocked everywhere.

A case holds recorded requests and goes to the teacher only. Services get the guide, never the cases of others. A service whose guard
was taken over can send false cases. They cannot make a rule anywhere: a guide takes over only if it does no worse on every case on
record, and whatever it leads to observes first, has to leave ordinary use alone and is reviewed by a second model.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from . import dreaming, experience, notify, weak_spots, work
from .defender import prompts
from .rules import lint

STATE, QUEUE, FOCUS = "experience_state", "experience_queue", "experience_focus"
TOKEN_ENV = "IMMUNITY_EXPERIENCE_TOKEN"
DAY = 86400.0
MARGIN = 3600.0             # after the observation period, so that the rules an attack led to are in force and in the case
QUIET = 600.0               # after the last request of an attack, so that one attack is one case
AGAIN = 7 * DAY             # until the guide is read again for the same gap
READY = 20                  # different ordinary requests that a guard needs before it writes rules. One page keeps up to experience.EACH
CALM = 3600.0               # for which a guide has to stay the same before rules are written from it again
REST = 3600.0               # after a model could not be reached
REFRESH = 7 * DAY           # new pages alone bring new rules once a week
WAITING, HARMS, WIDTH = 24, 40, 20_000      # cases that wait for a lesson, weaknesses in one case, characters of one request
DEFAULTS = {"auto": False, "hub": "", "service": "", "cafile": "", "lessons_per_day": None}


def settings(engine: Any) -> dict[str, Any]:
    return {**DEFAULTS, **(engine.config.get("experience") or {})}


def name(engine: Any) -> str:
    from .fleet import node_name
    return str(settings(engine)["service"] or node_name(engine))[:80]


def token(engine: Any) -> str:
    value = os.environ.get(TOKEN_ENV) or str(settings(engine).get("token") or "")
    if len(value) < 32:
        raise ValueError(f"the services need a shared secret of at least 32 characters: set {TOKEN_ENV} or experience.token, the same on all of them")
    return value


def seal(guide: str) -> str:
    return hashlib.sha256(guide.encode("utf-8")).hexdigest()[:16]


# ── cases ─────────────────────────────────────────────────
def newest(engine: Any, stopped: bool = False) -> float:
    """When a client last got something through that is on record, or was last stopped by nothing but what this guard learned."""
    return max((r["ts"] for _, requests, kind in experience.shown(engine) if kind is stopped for r in requests), default=0.0)


def proven(engine: Any) -> list[str]:
    return sorted(a["id"] for a in engine.store.antibodies(states=("active",)) if a["origin"] in ("learned", "defender"))


def tried(engine: Any) -> dict[str, set[str]]:
    """What nothing but learned rules stopped, by page. Each attempt counts once, however often it was made."""
    out: dict[str, set[str]] = {}
    for spot, requests, stopped in experience.shown(engine):
        if stopped:
            out.setdefault(work.trait(spot["page"]), set()).update(work.trait(weak_spots._shape(r)) for r in requests)
    return out


def untold(engine: Any, state: dict[str, Any]) -> bool:
    """Whether the attempts that were stopped are news: a page where there were none, or as many new ones as were told before.
    Whoever goes on with small changes shall not keep the models busy."""
    heard = state.get("heard") or {}
    return any(len(those - set(heard.get(page, ()))) >= max(1, len(heard.get(page, ()))) for page, those in tried(engine).items())


def settled(engine: Any, state: dict[str, Any]) -> bool:
    """Whether there is something to tell and the guard has finished working on it: an attack that is over, or that the rules it led to
    have proved right since it was told."""
    now, told = engine.clock(), float(state.get("told", 0))
    last, early = newest(engine), newest(engine, True)
    new = last > told and now - last >= QUIET or now - early >= QUIET and untold(engine, state)
    again = bool(state.get("told_at")) and not state.get("proved") and now - max(told, float(state.get("told_early", 0))) >= float(
        engine.config["learning"]["observe_seconds"]) + MARGIN and proven(engine) != state.get("rules", [])
    regrowth = int((engine.config.get("defender") or {}).get("regrowth_events", 10))
    return (new or again) and not any(work.unread(incident, regrowth) for incident in engine.store.incidents(limit=50, pending=True))


def accept(sent: Any) -> dict[str, Any] | None:
    """A case from another machine, with nothing in it but what a case may hold. None if it is none."""
    def view(one: Any) -> dict[str, Any] | None:
        if not isinstance(one, dict) or not str(one.get("route", "")).startswith("/") or len(json.dumps(one)) > WIDTH:
            return None
        out = {k: v for k, v in one.items() if k in experience.FIELDS and isinstance(v, (str, int, list, dict))}
        out["args"] = [str(a) for a in out.get("args") or [] if isinstance(a, str)]
        out["headers"] = {str(k): str(v) for k, v in (out.get("headers") or {}).items()} if isinstance(out.get("headers"), dict) else {}
        return out
    if not isinstance(sent, dict) or not isinstance(sent.get("service"), str) or not sent["service"].strip():
        return None
    harm = []
    for one in sent.get("harm") if isinstance(sent.get("harm"), list) else []:
        requests = [{"view": seen, "respelled": [str(x) for x in r.get("respelled") or []][:20], "answer": r["answer"] if type(r.get("answer")) is int else None,
                     "withheld": r.get("withheld") is True}
                    for r in (one.get("requests") if isinstance(one, dict) and isinstance(one.get("requests"), list) else [])[:weak_spots.KEPT]
                    if isinstance(r, dict) and (seen := view(r.get("view")))]
        if requests:
            harm.append({"page": str(one.get("page", ""))[:200], "kind": one["kind"] if one.get("kind") in weak_spots.KINDS else "other",
                         "title": str(one.get("title", ""))[:600], "why": str(one.get("why", ""))[:600], "requests": requests,
                         **({"stopped": True} if one.get("stopped") is True else {})})
    ordinary = [seen for one in (sent.get("ordinary") if isinstance(sent.get("ordinary"), list) else [])[:600] if (seen := view(one))]
    rules = [{"title": str(r.get("title", ""))[:200], "match": r["match"]} for r in (sent.get("rules") if isinstance(sent.get("rules"), list) else [])[:40]
             if isinstance(r, dict) and isinstance(r.get("match"), dict)
             and not lint({"id": "case", "title": "from a case", "surface": "server", "origin": "defender", "match": r["match"]}, allow_regex=True)]
    return {"service": sent["service"].strip()[:80], "ordinary": ordinary, "harm": harm[:HARMS], "rules": rules} if harm and ordinary else None


def enqueue(engine: Any, one: dict[str, Any]) -> None:
    """A case waits for its lesson. A newer one of the same service takes the place of the older. One that says what is on record
    for the service already has nothing to teach."""
    learned = next((c for c in (engine.store.get(experience.PLAYBOOK) or {}).get("cases") or [] if c["service"] == one["service"]), None)
    if learned and all(work.trait(learned.get(part)) == work.trait(one.get(part)) for part in ("harm", "rules")):
        return
    with engine.store.atomic():
        engine.store._run("UPDATE kv SET value = value WHERE key = ?", (QUEUE,))
        waiting = [c for c in engine.store.get(QUEUE, []) if c["service"] != one["service"]]
        engine.store.put(QUEUE, [*waiting, one][-WAITING:])


# ── between machines ──────────────────────────────────────
class Teacher:
    """What the teacher answers. It fits behind the server of the fleet (``fleet.make_server(..., hub=Teacher(engine))``)."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine

    def handle(self, node: str, message: dict[str, Any]) -> dict[str, Any]:
        reply: dict[str, Any] = {"ok": True, "taken": False, "guide": None}
        if message.get("case") is not None:
            one = accept(message["case"])
            if one is None:
                return {"ok": False, "error": "this is no case"}
            enqueue(self.engine, one)
            reply["taken"] = True
            known = self.engine.store.get("experience_services", {})
            known[one["service"]] = {"node": node, "at": self.engine.clock(), "weaknesses": len(one["harm"])}
            self.engine.store.put("experience_services", dict(list(known.items())[-500:]))
        if (topic := message.get("focus")) in prompts.GUIDE_FOCUS:
            seen = {n: one for n, one in self.engine.store.get(FOCUS, {}).items() if n != node}
            self.engine.store.put(FOCUS, dict(list({**seen, node: {"topic": topic, "at": self.engine.clock()}}.items())[-500:]))
        book = self.engine.store.get(experience.PLAYBOOK)
        if book and seal(book["guide"]) != message.get("have"):
            reply["guide"] = {"text": book["guide"], "generation": book["generation"]}
        return reply


def exchange(engine: Any, state: dict[str, Any], send: Any = None) -> bool:
    """Send the case that waits and take the guide if it is another. Returns whether the guide changed."""
    from .fleet import http_sender
    cfg, book = settings(engine), engine.store.get(experience.PLAYBOOK) or experience.blank()
    send = send or http_sender(cfg["hub"], token(engine), name(engine), cafile=cfg["cafile"], timeout=30.0)
    reply = send(json.dumps({"node": name(engine), "have": seal(book["guide"]), "case": state.get("case"),
                             "focus": dreaming.advice(engine).get("topic")}, ensure_ascii=False).encode("utf-8"))
    if not isinstance(reply, dict) or not reply.get("ok"):
        raise ValueError(f"the teacher refused the exchange: {str(reply)[:200]}")
    if reply.get("taken"):
        state["case"] = None
    guide = reply.get("guide")
    if not isinstance(guide, dict) or not isinstance(guide.get("text"), str) or not 0 < len(guide["text"]) <= experience.GUIDE:
        return False
    engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": guide["text"], "generation": int(guide.get("generation") or 0), "from": cfg["hub"]})
    return True


# ── the worker's part ─────────────────────────────────────
def _guide(engine: Any) -> str:
    return seal((engine.store.get(experience.PLAYBOOK) or experience.blank())["guide"])


def unprepared(engine: Any, state: dict[str, Any]) -> bool:
    """Whether this service should get rules from the guide now: it never had any, the guide is another, or it has new pages."""
    now, since, guide = engine.clock(), float(state.get("prepared", 0)), _guide(engine)
    same = state.get("guide") == guide
    if since and same and now - since < REFRESH:
        return False
    # A guide that the teacher is still working on is another one in a few minutes. It is waited for, but not for days.
    seen = state.get("seen") or {}
    if since and not same and now - since < DAY and (seen.get("guide") != guide or now - seen["at"] < CALM):
        return False
    first = min((row["ts"] for row in engine.store.corpus_samples("server") if row["vouched"] and row["principal"]), default=now)
    if now - first < DAY:
        return False                # a guard that has seen half a morning does not know what is ordinary
    views, known = experience.ordinary(engine), set(state.get("pages") or [])
    return len(views) >= READY and (not since or not same or any(view["route"] not in known for view in views))


def focus(engine: Any) -> str:
    """The gap that memory dreaming keeps finding, here or on a service that said so in the last week. The most common one counts."""
    now = engine.clock()
    topics = [one["topic"] for one in engine.store.get(FOCUS, {}).values() if one.get("topic") in prompts.GUIDE_FOCUS and now - one["at"] < AGAIN]
    own = dreaming.advice(engine).get("topic")
    topics += [own] if own in prompts.GUIDE_FOCUS else []
    return max(prompts.GUIDE_FOCUS, key=topics.count) if topics else ""


def reread(engine: Any, state: dict[str, Any]) -> str:
    """The gap for which the guide should be read again now, although no case waits."""
    topic, last = focus(engine), state.get("reread") or {}
    book = engine.store.get(experience.PLAYBOOK) or {}
    return topic if topic and book.get("cases") and (last.get("topic") != topic or engine.clock() - last["at"] >= AGAIN) else ""


def lesson_due(engine: Any, state: dict[str, Any]) -> bool:
    cfg = settings(engine)
    if cfg["hub"] or not (engine.store.get(QUEUE) or reread(engine, state)):
        return False
    if cfg["lessons_per_day"] is None:
        return True         # one lesson at a time and one for each case, which is what there is to learn
    today = state.get("lessons") or {}
    return today.get("day") != int(engine.clock() // DAY) or today.get("n", 0) < int(cfg["lessons_per_day"])


def turn(defender: Any, send: Any = None) -> dict[str, Any]:
    """What the timer does. It takes no model: whatever needs one runs beside the inbox (``aside``)."""
    engine, out = defender.engine, {}
    cfg = settings(engine)
    if not cfg["auto"] or not engine.config["learning"]["enabled"]:
        return {"skipped": "experience.auto is off"}
    state = dict(engine.store.get(STATE, {}))
    if settled(engine, state):
        one = experience.case(engine, name(engine))
        last, early, rules = newest(engine), newest(engine, True), proven(engine)
        heard, attempts = state.get("heard") or {}, tried(engine)
        fresh = last > float(state.get("told", 0)) or any(those - set(heard.get(page, ())) for page, those in attempts.items())
        state.update(told=last, told_early=early, told_at=engine.clock(), rules=rules, proved=not fresh,
                     heard={**heard, **{page: sorted(those | set(heard.get(page, ())))[-200:] for page, those in attempts.items()}})
        if one["harm"] and one["ordinary"]:
            out["case"] = len(one["harm"])
            if cfg["hub"]:
                state["case"] = one
            else:
                enqueue(engine, one)
    if cfg["hub"]:
        try:
            out["guide"] = exchange(engine, state, send)
            state.pop("failing", None)
        except Exception as exc:        # the teacher being away must not stop this guard. The case waits
            out["error"] = f"{type(exc).__name__}: {exc}"[:200]
            if engine.clock() - float(state.get("failing", 0)) >= DAY:
                state["failing"] = engine.clock()
                notify.emit(engine.home, "guard-failure", {"where": "experience", "error": out["error"]})
    if (state.get("seen") or {}).get("guide") != _guide(engine):
        state["seen"] = {"guide": _guide(engine), "at": engine.clock()}
    engine.store.put(STATE, state)
    if engine.clock() >= float(state.get("rest", 0)) and defender.roster.usable("investigate") and defender.spare("investigate") and (unprepared(engine, state) or lesson_due(engine, state)):
        defender._study_due = True
        out["started"] = True
    return out


def aside(defender: Any) -> dict[str, Any]:
    """The slow part, minutes of work for a model: first the rules that protect this service, then one lesson."""
    try:
        with work.alone(defender.engine, "experience") as mine:
            if not mine:
                return {"skipped": "another worker is at it already"}
            out = _aside(defender)
    except Exception as exc:
        out = {"error": f"{type(exc).__name__}: {exc}"[:300]}
        notify.emit(defender.engine.home, "guard-failure", {"where": "experience", "error": out["error"][:200]})
    if "error" in out or any("error" in part for part in out.values()):
        _keep(defender.engine, {"rest": defender.engine.clock() + REST}, ("rest",))     # a model that is away does not come back by being asked again at once
    return out


def _aside(defender: Any) -> dict[str, Any]:
    engine, out = defender.engine, {}
    state = dict(engine.store.get(STATE, {}))
    if unprepared(engine, state):
        book = engine.store.get(experience.PLAYBOOK) or experience.blank()
        done = experience.foresee(defender, book)
        out["foresight"] = done
        if "error" not in done:
            state.update(prepared=engine.clock(), guide=seal(book["guide"]), pages=sorted({view["route"] for view in experience.ordinary(engine)})[:500])
            _tell(defender, "Rules were written ahead of any attack",
                  f"{sum(r['accepted'] for r in done['rules'])} rules observe for a day and are reviewed before they refuse anybody. They follow generation "
                  f"{book['generation']} of the guide. 'immunity antibody list' shows them.")
            _keep(engine, state, ("prepared", "guide", "pages"))
    if lesson_due(engine, state):
        out["lesson"] = learn(defender, state)
    return out


def learn(defender: Any, state: dict[str, Any]) -> dict[str, Any]:
    """One lesson: the oldest case that waits, or else the guide once more for a gap that keeps coming back."""
    engine = defender.engine
    book, one = engine.store.get(experience.PLAYBOOK) or experience.blank(), next(iter(engine.store.get(QUEUE, [])), None)
    topic = focus(engine)
    # The guide in use on this case, a rewrite and its trial on every case, at most twice.
    if not defender._spend(2 + experience.TRIES * (2 + len(book["cases"]))):
        return {"error": "daily runs exhausted"}
    book = experience.study(defender.roster, book, one, focus=topic)
    last = book["history"][-1]
    if any("unavailable" in str(t.get("error", "")) for t in last["tried"]) and not last["adopted"]:
        return {"error": "no model could be reached"}       # the case waits for another day
    day, today = int(engine.clock() // DAY), state.get("lessons") or {}
    state["lessons"] = {"day": day, "n": (today.get("n", 0) if today.get("day") == day else 0) + 1}
    if topic:
        state["reread"] = {"topic": topic, "at": engine.clock()}
    _keep(engine, state, ("lessons", *(("reread",) if topic else ())))
    engine.store.put(experience.PLAYBOOK, book)
    with engine.store.atomic():
        engine.store._run("UPDATE kv SET value = value WHERE key = ?", (QUEUE,))
        engine.store.put(QUEUE, [c for c in engine.store.get(QUEUE, []) if c != one])
    _tell(defender, "The guide for new services was rewritten" if last["adopted"] else "The guide for new services stays as it is",
          f"After {'the case of ' + one['service'] if one else 'reading it again for ' + topic}, harmful requests that would get past: {last['before']['left']:.0%} before, {last['after']['left']:.0%} now. "
          "'immunity experience' shows the guide.")
    return {"service": one["service"] if one else "", "focus": topic, "generation": book["generation"], "adopted": last["adopted"], "before": last["before"], "after": last["after"]}


def _keep(engine: Any, state: dict[str, Any], keys: tuple[str, ...]) -> None:
    """Write some keys back. The timer may have changed others while a model was at work."""
    with engine.store.atomic():
        engine.store._run("UPDATE kv SET value = value WHERE key = ?", (STATE,))
        engine.store.put(STATE, {**engine.store.get(STATE, {}), **{k: state[k] for k in keys}})


def _tell(defender: Any, title: str, text: str) -> None:
    if defender.outbox is not None:
        defender.outbox.notify("experience", title, text, severity="info")


def status(engine: Any) -> dict[str, Any]:
    state, book, cfg = engine.store.get(STATE, {}), engine.store.get(experience.PLAYBOOK) or experience.blank(), settings(engine)
    return {"auto": bool(cfg["auto"]), "teacher": cfg["hub"] or "this guard", "generation": book["generation"], "cases on record": len(book["cases"]),
            "cases waiting for a lesson": len(engine.store.get(QUEUE, [])), "case waiting to be sent": bool(state.get("case")),
            "gap to look for first": focus(engine) or None, "rules written": state.get("prepared"), "with this guide": state.get("guide") == seal(book["guide"]), "services": engine.store.get("experience_services", {}),
            "lessons": [{k: h[k] for k in ("service", "adopted", "before", "after")} for h in book["history"][-10:]]}
