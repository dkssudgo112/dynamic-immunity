"""What one service went through, for the next one that the same operator runs.

A learned rule is tied to one page of one application. Its page and its parameters have other names in the next application,
so none of it helps there, although the same people often forget the same check again. Here experience travels in three steps:

    case        what a guard kept about one service: ordinary use, the requests that got through and why, the rules that proved right
    guide       how to write rules for an application that nobody has attacked yet, from its ordinary requests alone. A model
                rewrites it after every case, from what the guide would have missed there and what it would have refused wrongly
    foresight   the rules that a guide leads to on a new service, before the first attack

A new guide has to earn its place. It is used on every case on record, with rules written anew from ordinary requests, and takes
over only if fewer of the harmful requests get past and ordinary use fares no worse. Ordinary use includes strange but harmless
requests that a second model thinks of, because a rule never fails the examples of its own writer. What a guide says is text from a model that
has read what clients wrote, so it decides nothing by itself: every rule passes the same checks as any other rule written ahead
of an attack. It observes first, must leave ordinary use alone, and a second model has to agree before it refuses anybody.
"""
from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import weak_spots
from .events import more, unusual_headers
from .defender import prompts
from .defender.providers import ProviderError, extract_json
from .immune import lifecycle
from .immune.verify import _view, capability, example_view
from .rules import Rule, learned_rule_problems, lint

FORMAT = "dynamic-immunity/experience@1"
KEPT = 12               # cases in a playbook, the newest
EACH, SHOWN = 24, 12    # ordinary requests of one page on record, and shown to a model
RULES = 24              # rules written for one service
ODD = 100               # strange but harmless requests for one service
GUIDE = 9000            # characters
TRIES = 2               # rewrites of the guide in one lesson
WORSE = .01             # share of ordinary requests that a new guide may refuse more than the old one
FIELDS = ("method", "path", "path_clean", "path_template", "query", "target", "body", "route", "args", "param_names", "content_type", "length", "headers", "lines", "_respelled", "_more")
PLAYBOOK, FORESEEN = "experience_playbook", "experience_foreseen"


def taught(engine: Any) -> str:
    """The guide, once attacks have taught it something. What it says before that is no more than any model knows."""
    book = engine.store.get(PLAYBOOK) or {}
    return book["guide"] if book.get("guide") and book["guide"] != prompts.GUIDE_SEED else ""


# ── what a service went through ───────────────────────────
def text(view: dict[str, Any]) -> str:
    chosen = "; ".join("%s: %s" % pair for pair in sorted(unusual_headers(view).items()))
    lines = ", ".join(view.get("lines") or ())
    return f"{view.get('method', '')} {view.get('target', '')} {view.get('body') or ''}".strip() + (f" [headers {chosen}]" if chosen else "") + \
        (f" [line breaks in {lines}]" if lines else "")


def trimmed(view: dict[str, Any]) -> dict[str, Any]:
    """What of a request a case keeps: what rules look at, without the address and with the unusual headers only."""
    out = {k: view[k] for k in FIELDS if k in view}
    out["headers"] = unusual_headers(view)
    out.setdefault("_more", more(view.get("args") or (), str(view.get("body") or "")))
    return out


def ordinary(engine: Any) -> list[dict[str, Any]]:
    """Requests that people ordinarily send: what is on record as such, and what clients in good standing did."""
    kept = (example_view("server", k["example"], engine.config["agent"]) for k in engine.store.keeps("server") if k["source"] != "foresight")
    sent = (_view(row["payload"]) for row in reversed(engine.store.corpus_samples("server")) if row["vouched"])
    out: dict[str, dict[str, Any]] = {}
    pages: dict[str, int] = {}
    for view in (*(built[1] for built in kept if built), *sent):
        page, key = capability(view), text(view)
        if page and key not in out and pages.get(page, 0) < EACH:
            pages[page] = pages.get(page, 0) + 1
            out[key] = trimmed(view)
    return list(out.values())


def _ours(engine: Any, request: dict[str, Any]) -> bool:
    """Whether nothing but what this guard learned stood in the way of a request. A new service has the built-in rules as well, but none of these."""
    row = engine.store.event(str(request.get("event", "")))
    against = [rule for rule in row["rules"] if not rule.startswith(("observe:", "spared:", "dispute:", "patrol."))] if row else []
    return bool(against) and all(rule.startswith(("ab-", "stage.")) for rule in against)


def shown(engine: Any) -> list[tuple[dict[str, Any], list[dict[str, Any]], bool]]:
    """What attacks showed on each page: the requests that got through, and apart from them those that only learned rules stopped."""
    out = []
    for spot in weak_spots.listing(engine):
        if spot["state"] not in ("dismissed", "cleared"):
            through = [r for r in spot["requests"] if r["passed"]]
            stopped = [r for r in spot["requests"] if not r["passed"] and _ours(engine, r)]
            out += [(spot, requests, kind) for requests, kind in ((through, False), (stopped, True)) if requests]
    return out


def case(engine: Any, name: str) -> dict[str, Any]:
    """What this guard kept about its service. It holds recorded requests, so it stays with the operator."""
    harm = [{**{k: spot.get(k, "") for k in ("page", "kind", "title", "why")}, **({"stopped": True} if stopped else {}),
             "requests": [{"view": {**trimmed(r["view"]), "_respelled": r["respelled"]}, "respelled": r["respelled"], "answer": r["answer"],
                           "withheld": bool(r.get("withheld"))} for r in requests]} for spot, requests, stopped in shown(engine)]
    # What the investigation wrote is told at once. A rule that has proved right by now stands before one that still observes.
    learned = sorted((a for a in engine.store.antibodies(states=("active", "observing")) if a["origin"] in ("learned", "defender")), key=lambda a: a["state"] != "active")
    rules = [{"title": record["rule"]["title"] + ("" if record["state"] == "active" else " (still observing)"), "match": record["rule"]["match"]} for record in learned]
    return {"service": name[:80], "ordinary": ordinary(engine), "harm": harm, "rules": rules[:40]}


# ── a guide at work ───────────────────────────────────────
def _pages(views: list[dict[str, Any]], limit: int = SHOWN) -> str:
    from .defender.tools import wrap
    pages: dict[str, list[str]] = {}
    for view in views:
        pages.setdefault(capability(view), []).append(text(view)[:240])
    return "\n".join("%s\n%s" % (wrap(page, 200), "\n".join("  " + wrap(one, 240) for one in rows[:limit])) for page, rows in sorted(pages.items()))


def _harm(one: dict[str, Any], requests: list[dict[str, Any]] | None = None, limit: int = 6) -> str:
    from .defender.tools import wrap
    lines = ["- on %s (%s): %s. %s" % (wrap(one["page"], 120), weak_spots.KINDS.get(one["kind"], one["kind"]), wrap(one["title"], 200), wrap(one["why"], 500))]
    for request in (one["requests"] if requests is None else requests)[:limit]:
        spelled = ", sent in another spelling: " + wrap(", ".join(request["respelled"]), 100) if request["respelled"] else ""
        lines.append("    %s%s%s%s" % (wrap(text(request["view"]), 300), ", answer of %d bytes" % request["answer"] if request["answer"] else "", spelled,
                                       ", served by the application and held back only because of what the answer said" if request.get("withheld") else ""))
    return "\n".join(lines)


def digest(cases: list[dict[str, Any]]) -> str:
    """The cases themselves, for a writer who gets them without a guide that was made from them."""
    from .defender.tools import wrap
    return "\n\n".join("Service %d. Ordinary requests:\n%s\nWhat got through:\n%s\nRules that proved right there:\n%s" % (
        number, _pages(one["ordinary"], 4), "\n".join(_harm(h, limit=4) for h in one["harm"]) or "nothing",
        "\n".join("- %s: %s" % (wrap(r["title"], 160), wrap(json.dumps(r["match"], ensure_ascii=False), 500)) for r in one["rules"]) or "none")
        for number, one in enumerate(cases, 1))


def write(roster: Any, guide: str, views: list[dict[str, Any]], cases: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], str]:
    """Rules for a service that shows only these requests: [{"why", "rule", "must_allow"}], and who wrote them."""
    parts = ["How to go about it:\n" + guide]
    if cases:
        parts.append("What the operator's other services went through:\n" + digest(cases))
    parts.append("Ordinary requests of the application that needs rules, page by page:\n" + _pages(views))
    task = "\n\n".join(parts)
    for _ in range(2):
        reply = roster.ask("investigate", prompts.FORESEE_SYSTEM, task, timeout=900)
        try:
            found = extract_json(reply.text).get("rules")
        except ProviderError:
            found = None
        if isinstance(found, list):
            fine = [one for one in found if isinstance(one, dict) and isinstance(one.get("rule"), dict)]
            return fine[:RULES], reply.provider
        task += "\n\nYour last reply could not be read as one JSON object. Escape every backslash in a regular expression once more for JSON."
    raise ProviderError(f"{reply.provider} did not return rules in the required format")


def odd(roster: Any, views: list[dict[str, Any]], writer: str = "") -> list[Any]:
    """Harmless requests that look strange, from another model than the one that writes the rules.

    A writer checks a rule against the ordinary requests that come to its mind, and they agree with the rule. So somebody else
    has to think of the others."""
    writer = writer or next((p.name for p in roster.for_role("investigate")), "")
    reply = roster.second_opinion(prompts.ODD_SYSTEM, "Ordinary requests:\n" + _pages(views), exclude=writer, timeout=600)
    try:
        asked = extract_json(reply.text).get("requests") if reply else None
    except ProviderError:
        asked = None
    known, out = {capability(v) for v in views}, []
    for one in asked if isinstance(asked, list) else []:
        built = example_view("server", one) if isinstance(one, (str, dict)) else None
        if built and capability(built[1]) in known and len(json.dumps(one)) < 2000:
            out.append(one)
    return out[:ODD]


def _seen(examples: list[Any]) -> list[dict[str, Any]]:
    return [built[1] for built in (example_view("server", one) for one in examples) if built]


def usable(found: list[dict[str, Any]], views: list[dict[str, Any]]) -> list[Rule]:
    """The rules that would get as far as observing, given these ordinary requests."""
    rules = []
    for number, one in enumerate(found):
        data = {"title": "rule", "action": "deny", **one["rule"], "id": "f%d" % number, "origin": "survey", "surface": "server", "state": "active"}
        if data["action"] == "deny" and not lint(data, allow_regex=True) and not learned_rule_problems(data):
            rule = Rule.from_dict(data)
            if not any(rule.matches(view) for view in views):
                rules.append(rule)
    return rules


def _half(view: dict[str, Any]) -> bool:
    return hashlib.sha256(text(view).encode()).digest()[0] % 2 == 0


def sit(roster: Any, guide: str, one: dict[str, Any], cases: list[dict[str, Any]] = ()) -> dict[str, Any]:
    """Use a guide on a service whose fate is known. The writer sees half of its ordinary requests and nothing of the attack."""
    shown, rest = [v for v in one["ordinary"] if _half(v)], [v for v in one["ordinary"] if not _half(v)]
    strange = _seen(one.get("odd", []))
    found, _ = write(roster, guide, shown, cases)
    # On a real service strange requests are checked too, but others than those that will come.
    rules, rest = usable(found, shown + [v for v in strange if _half(v)]), rest + [v for v in strange if not _half(v)]
    missed = [[r for r in h["requests"] if not any(rule.matches(r["view"]) for rule in rules)] for h in one["harm"]]
    count = lambda lists, stopped: sum(len(rows) for rows, h in zip(lists, one["harm"]) if bool(h.get("stopped")) is stopped)
    asked = [h["requests"] for h in one["harm"]]
    wrong = [{"request": text(v), "rule": rule.title} for v in rest for rule in rules if rule.matches(v)]
    return {"rules": [{"title": r["rule"].get("title", ""), "match": r["rule"].get("match")} for r in found], "missed": missed, "wrong": wrong,
            "left": count(missed, False), "of": count(asked, False), "early": count(missed, True), "tried": count(asked, True), "refused": len({w["request"] for w in wrong}), "ordinary": len(rest)}


def total(sat: list[dict[str, Any]]) -> dict[str, float]:
    """Every service counts the same, however many of its requests are on record. ``early`` are the attempts that learned rules stopped
    there and that would get past the guide's."""
    share = lambda part, whole: sum(s[part] / s[whole] for s in sat if s.get(whole)) / max(1, sum(bool(s.get(whole)) for s in sat))
    return {"left": round(share("left", "of"), 4), "early": round(share("early", "tried"), 4), "refused": round(share("refused", "ordinary"), 4)}


def better(old: dict[str, float], now: dict[str, float]) -> bool:
    """Whether a new guide may take over: less harm gets past at hardly any cost, or as much does and something else improves at none."""
    if now["left"] != old["left"]:
        return now["left"] < old["left"] and now["refused"] <= old["refused"] + WORSE
    rest = [(now.get(k, 0.0), old.get(k, 0.0)) for k in ("early", "refused")]
    return all(a <= b for a, b in rest) and any(a < b for a, b in rest)


# ── learning from a case ──────────────────────────────────
def _report(one: dict[str, Any], sat: dict[str, Any]) -> str:
    from .defender.tools import wrap
    rows = ["Ordinary requests:\n" + _pages(one["ordinary"], 6), "Rules that the guide led to, from ordinary requests alone:",
            *("- %s: %s" % (wrap(r["title"], 160), wrap(json.dumps(r["match"], ensure_ascii=False), 500)) for r in sat["rules"])]
    part = lambda stopped: [(h, missed) for h, missed in zip(one["harm"], sat["missed"]) if missed and bool(h.get("stopped")) is stopped]
    rows += ["Harmful requests that these rules would have let through:", *([_harm(h, missed) for h, missed in part(False)] or ["none"])]
    if part(True):
        rows += ["Attempts that rules learned from earlier attacks stopped there. These rules would have let them through. Whether the application would have "
                 "held is not known:", *(_harm(h, missed) for h, missed in part(True))]
    rows += ["Harmful requests that they would have stopped:",
             *(["- on %s: %d of %d (%s)" % (wrap(h["page"], 120), len(h["requests"]) - len(missed), len(h["requests"]), h["kind"])
                for h, missed in zip(one["harm"], sat["missed"]) if len(missed) < len(h["requests"])] or ["none"])]
    rows += ["Ordinary requests that they would have refused:", *(["- %s, by: %s" % (wrap(w["request"], 200), wrap(w["rule"], 160)) for w in sat["wrong"][:12]] or ["none"])]
    rows += ["Rules that attacks on this service led to later:", *(["- %s: %s" % (wrap(r["title"], 160), wrap(json.dumps(r["match"], ensure_ascii=False), 500)) for r in one["rules"]] or ["none"])]
    return "\n".join(rows)


def revise(roster: Any, guide: str, cases: list[dict[str, Any]], sat: list[dict[str, Any]], note: str = "") -> str:
    """A better guide, from what the present one did on every case."""
    parts = ["The guide as it is:\n" + guide] + ["Service %d.\n%s" % (n, _report(one, s)) for n, (one, s) in enumerate(zip(cases, sat), 1)]
    task = "\n\n".join(parts + [note] * bool(note))
    for _ in range(2):
        reply = roster.ask("investigate", prompts.GUIDE_SYSTEM, task, timeout=900)
        new = extract_json(reply.text).get("guide")
        if isinstance(new, str) and 200 <= len(new) <= GUIDE:
            return new
        task += "\n\nYour last guide had %d characters. It has to stay below 8000. Keep what matters most:\n%s" % (len(str(new)), str(new)[:3 * GUIDE])
    raise ProviderError(f"{reply.provider} did not return a guide of a usable length")


def blank() -> dict[str, Any]:
    return {"format": FORMAT, "guide": prompts.GUIDE_SEED, "generation": 0, "cases": [], "sat": [], "history": []}


def study(roster: Any, playbook: dict[str, Any], new: dict[str, Any] | None, tries: int = TRIES, focus: str = "") -> dict[str, Any]:
    """One generation: meet a case with the present guide, rewrite the guide from all cases, and keep the better one.

    A service that was attacked again has one case, the newer, which holds what the older did. Without a new case the guide is read
    again for what memory dreaming keeps finding (``focus``)."""
    if new is None:
        cases, sat = list(playbook["cases"]), list(playbook["sat"])
        return _rewrite(roster, playbook, cases, sat, {"service": "", "met": {}}, tries, focus)
    if "odd" not in new:
        new = {**new, "odd": odd(roster, new["ordinary"])}
    others = [n for n, one in enumerate(playbook["cases"]) if one["service"] != new["service"]]
    cases = [*(playbook["cases"][n] for n in others), new][-KEPT:]
    sat = [*(playbook["sat"][n] for n in others), sit(roster, playbook["guide"], new)][-KEPT:]
    return _rewrite(roster, playbook, cases, sat, {"service": new["service"], "met": {k: sat[-1][k] for k in ("left", "of", "refused", "ordinary")}}, tries, focus)


def _rewrite(roster: Any, playbook: dict[str, Any], cases: list[dict[str, Any]], sat: list[dict[str, Any]], about: dict[str, Any], tries: int, focus: str) -> dict[str, Any]:
    guide, task = playbook["guide"], prompts.GUIDE_FOCUS.get(focus, "")
    record: dict[str, Any] = {**about, "before": total(sat), "tried": [], "adopted": False, **({"focus": focus} if task else {})}
    note = task
    for _ in range(tries):
        try:
            new = revise(roster, guide, cases, sat, note)
            with ThreadPoolExecutor(6) as pool:
                again = list(pool.map(lambda one: sit(roster, new, one), cases))
        except ProviderError as exc:
            record["tried"].append({"error": str(exc)[:200]})
            continue
        old, now = total(sat), total(again)
        record["tried"].append({**now, "guide": new})
        if better(old, now):
            guide, sat = new, again
            record["adopted"] = True
            break
        note = "\n\n".join(filter(None, (task, "A rewrite was tried and not taken: harmful requests that got past went from %.0f%% to %.0f%%, ordinary requests refused from "
                                         "%.1f%% to %.1f%%. It said:\n%s" % (100 * old["left"], 100 * now["left"], 100 * old["refused"], 100 * now["refused"], new))))
    record["after"] = total(sat)
    return {**playbook, "guide": guide, "generation": playbook["generation"] + 1, "cases": cases, "sat": sat, "history": [*playbook["history"], record]}


# ── before the first attack ───────────────────────────────
def foresee(defender: Any, playbook: dict[str, Any] | None = None, cases: list[dict[str, Any]] = ()) -> dict[str, Any]:
    """Write rules for this service from its ordinary requests and what other services went through. They only observe at first."""
    engine = defender.engine
    playbook = playbook or engine.store.get(PLAYBOOK) or blank()
    views = ordinary(engine)
    if not views:
        return {"error": "no ordinary request is on record yet. Let the guard watch for a while, or add some with 'immunity keep'"}
    if not defender._spend():
        return {"error": "daily runs exhausted"}
    try:
        found, by = write(defender.roster, playbook["guide"], views, cases)
    except ProviderError as exc:
        return {"error": f"no model could write rules: {exc}"}
    if not defender.roster.gateway.grant(by, "propose"):
        return {"error": f"{by} may not propose rules"}
    strange = odd(defender.roster, views, by) if defender._spend() else []
    for example in strange:
        lifecycle.keep(engine, "server", example, source="foresight")
    out, why = [], dict(engine.store.get(FORESEEN, {}))
    for one in found:
        rule = {k: v for k, v in one["rule"].items() if k in ("title", "surface", "match", "action", "danger")}
        rule["title"], rule["surface"] = f"[foresight] {str(rule.get('title') or one.get('why', 'likely weakness'))[:100]}", "server"
        why[rule["title"]] = str(one.get("why", ""))[:400]
        allow = [x for x in one.get("must_allow") or [] if isinstance(x, (str, dict))][:12] if isinstance(one.get("must_allow"), list) else []
        done = lifecycle.propose(engine, rule, origin="survey", evidence=[], preventive=True, must_allow=allow, author=by, foreseen=True,
                                 note=str(one.get("why", ""))[:200])
        out.append({"title": rule["title"], "accepted": done["accepted"], "reason": done["reason"], "rule": rule, "note": str(one.get("why", ""))[:200],
                    "weakness": {"why": str(one.get("why", ""))}})
    engine.store.put(FORESEEN, dict(list(why.items())[-400:]))
    defender._mend(out, by, foreseen=True)
    engine.bump_rules()
    return {"by": by, "generation": playbook["generation"], "strange": len(strange), "rules": [{k: r[k] for k in ("title", "accepted", "reason")} for r in out]}


# ── files ─────────────────────────────────────────────────
def save(path: Path, document: dict[str, Any]) -> str:
    data = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8")
    Path(path).write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def load(path: Path, kind: str) -> dict[str, Any]:
    """A case or a playbook from a file. Raises ValueError for anything else."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    fields = {"case": ("ordinary", "harm", "rules"), "playbook": ("guide", "cases", "generation")}[kind]
    if not isinstance(document, dict) or document.get("format", FORMAT) != FORMAT or not all(k in document for k in fields):
        raise ValueError(f"{path} is no {kind} that this version understands")
    if kind == "playbook" and not (isinstance(document["guide"], str) and len(document["guide"]) <= GUIDE):
        raise ValueError(f"{path} holds no usable guide")
    return document
