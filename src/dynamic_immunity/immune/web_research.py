"""Durable two-round research for model-designed HTTP encodings and scoring formulas."""
from __future__ import annotations

import json
import secrets

from .. import memory
from ..defender.providers import ProviderError, extract_json
from ..innate import web_profile as web
from ..innate.web_profile import require
from . import discovery

VERSION = 1
DEV = ("wcp", "sr-bh")
PANELS = ("csic", "ecml", *DEV)
ROUNDS = 2
SYSTEM = """Design defensive HTTP representations for legitimate-workflow modeling. Write four DISTINCT
executable models. Learn from numeric measurements only. No payloads, code samples from websites, user
identities, site-specific strings, network actions, raw records or benchmark identifiers in your programs.
Return JSON only {"proposals":[{"question":"one testable sentence", "minimum":5,
"program":{"groups":["a0","-_"],"bands":[1,4,12],"orders":[2,3],"window":45,"score":"odd + foreign"}}]}.
Question is printable 15..240 chars. Minimum is an integer 1..10000, your minimum predicted EXTRA
positive cases per site where this program is useful, measured against the incumbent. Invent the programs.
groups partitions symbols into equivalent classes. Each character may occur ONCE across all groups.
'a'=all letters, '0'=digits, 'u'=non-ASCII/control characters, literal space and ASCII punctuation allowed.
Remaining symbols each form their own class. Up to 16 groups. After regrouping, runs of the same class
become tokens (class plus length bucket). Choose bands (1..5 ascending distinct inclusive endpoints in
1..128). orders selects 1..3 distinct ascending n-gram widths from 1..5, with start and end tokens.
window sets temporal memory in seconds 1..600. A clean profile fits per method/route, field and whole site.
score is your numeric expression, ASCII, <=640 chars and <=96 operands plus operations. Use integers 0..1000,
parentheses, + - * // min(a,b,...) max(a,b,...). Subtraction floors at zero, // divides by at least 1.
No other syntax. Choose freely how to combine current evidence and context. Use at least one learned feature.
Only use the exact feature names below.
new_route: 1 if method and route template unseen.
new_path: 1 for an unseen path shape when the catalog has <=64 types.
schema: 1 for unexpected field set on a stable route.
new_field: 1 for a field without frequent support on a stable route with bounded schema.
odd: 1 for a new shape at a supported field or on paths if catalog <=64.
foreign: largest number of previously absent classes at a supported field or on paths.
broken: max unseen local n-grams in a field or path, capped at 32, zero when vocabulary saturated.
wider: largest excess over previously observed field or path width, capped at 16.
uncommon: max number of n-grams in a value missing from global vocabulary seen in >=2 clean requests (cap 32).
rarity: maximum percent of those absent n-grams in any one value (0..100).
marks: maximum distinct punctuation in a value or path. depth: maximum bracket nesting (cap 16).
imbalance: largest unmatched bracket count (cap 16). switches: most runs in any field or path (cap 64).
Temporal variables refer to up to 64 strictly earlier requests from the same source within window.
recent is their count, spread is distinct route count, unusual is those with learned deviations,
variants is distinct shapes for the current route, repeats is requests to current route. All zero when
timestamps are missing. A pooled source is not a user. At least one current learned deviation is required.
The threshold is calibrated per site just ABOVE the largest score on a separate clean calibration partition.
Prefer separating rare structures from benign outliers, minimize clean interventions. Avoid broad counting
alone. Two programs should invent temporal interactions and two should work without any temporal variables.
Include both a compact model for regular routes, and ways to recognize structure even on highly diverse
sites with no repeated routes. Fit data is clean only. The operator retains all deployment authority."""


def identifier(program):
    parsed = web.Program(program)
    return memory.fingerprint([VERSION, parsed.mapping, parsed.bands, parsed.orders, parsed.window, parsed.code])


def validate_proposal(item):
    require(type(item) is dict and set(item) == {"question", "minimum", "program"})
    require(isinstance(item["question"], str) and item["question"].isprintable()
            and 15 <= len(item["question"].strip()) <= 240)
    require(discovery.integer(item["minimum"], 10000) and item["minimum"] > 0)
    return identifier(item["program"])


def validate_card(card):
    require(type(card) is dict and set(card) == {"version", "baseline", "development"}
            and type(card["version"]) is int and card["version"] == VERSION)
    require(isinstance(card["baseline"], str) and len(card["baseline"]) == 64)
    require(type(card["development"]) is dict and set(card["development"]) == set(DEV))
    for row in card["development"].values():
        require(type(row) is dict and set(row) == {"trusted", "calibration", "routes", "stable", "missed", "clean"})
        require(all(discovery.integer(n, 2_000_000) for n in row.values()))
        require(0 < row["stable"] <= row["routes"] <= row["trusted"] and row["calibration"] and row["clean"])


def register(engine, card):
    validate_card(card)
    require(card["baseline"] == discovery.baseline("web"))
    study = memory.fingerprint(card)
    data = {"card": card, "rounds": [], "selected": []}
    with engine.store.atomic():
        new = engine.store._run("INSERT OR IGNORE INTO web_studies(id,created,phase,data,digest) VALUES(?,?,?,?,?)",
                                (study, engine.clock(), "queued", json.dumps(data), memory.fingerprint(data)))
        if new.rowcount:
            if engine.store._all("SELECT count(*) n FROM web_studies")[0]["n"] > 128:
                require(engine.store._run("DELETE FROM web_studies WHERE id=(SELECT id FROM web_studies "
                        "WHERE phase IN ('assessed','outdated','inconclusive') ORDER BY created,id LIMIT 1)").rowcount)
            memory.record(engine, "signal", study, "queued", surface="grammar")
    return study


def pending(engine):
    return bool(engine.store._all("SELECT 1 FROM web_studies WHERE phase='queued' AND "
                                  "(owner IS NULL OR lease<=?) LIMIT 1", (engine.clock(),)))


def save(engine, old, phase, data, owner=None):
    digest = memory.fingerprint(data)
    with engine.store.atomic():
        updated = engine.store._run("UPDATE web_studies SET data=?,digest=?,phase=?,lease=NULL,owner=NULL "
                                    "WHERE id=? AND digest=? AND phase=? AND owner IS ?",
                                    (json.dumps(data), digest, phase, old["id"], old["digest"], old["phase"], owner))
        if not updated.rowcount:
            return False
        memory.record(engine, "signal", old["id"], phase, rounds=len(data["rounds"]), digest=digest)
        return True


def write(engine, provider, *, only=None):
    now, owner = engine.clock(), secrets.token_hex(16)
    with engine.store.atomic():
        claim = engine.store._run("UPDATE web_studies SET owner=?,lease=? WHERE id=(SELECT id FROM "
                                  "web_studies WHERE phase='queued' AND (owner IS NULL OR lease<=?) "
                                  "AND (? IS NULL OR id=?) ORDER BY created,id LIMIT 1)",
                                  (owner, now+600, now, only, only))
        if not claim.rowcount:
            return {"skipped": "no queued web study"}
        study = engine.store._all("SELECT id FROM web_studies WHERE owner=?", (owner,))[0]["id"]
    state = report(engine, study)
    data = state["data"]
    if data["card"]["baseline"] != discovery.baseline("web"):
        save(engine, state, "outdated", data, owner)
        return {"skipped": "web baseline has changed"}
    used = set()
    context = {"counts": data["card"]["development"], "feedback": []}
    for batch in data["rounds"]:
        for key, item in batch["drafts"].items():
            used.add(key)
            parsed = web.Program(item["program"])
            # Only numeric measurements, class ids and validated operation names can reenter the prompt.
            context["feedback"].append({"formula_postfix": parsed.code, "bands": parsed.bands,
                "orders": parsed.orders, "window": parsed.window, "classes": list(parsed.mapping.values()),
                "development_scores": batch["scores"][key]})
    if data["rounds"]:
        context["task"] = ("Invent improved and different encodings and formulas. Target incremental protection "
            "without new clean hits. For each indicator nonzero gives [previously missed positives with feature, "
            "previously passed controls with feature]. Seek high lift and interactions. Avoid mixing unrelated "
            "anomalies in an additive score if the maximum clean outlier dominates. Consider isolating narrow "
            "regimes using min, subtraction and division. Prefer parsimonious character partitions with only "
            "a few groups so they never repeat a symbol. Two new proposals should exploit temporal coherence "
            "and two should omit time. The pooled stream is the only timed data. "
            "Use at least one time-free model that emphasizes schema and local grammar of regular workflows.")
    drafts, rejected = {}, 0
    try:
        reply = provider.complete(SYSTEM, json.dumps(context, sort_keys=True), role="research", timeout=120)
        require(type(reply) is str and len(reply) <= 16000)
        try:
            answer = extract_json(reply)
        except ProviderError as exc:
            raise ValueError("invalid answer") from exc
        require(set(answer) == {"proposals"} and type(answer["proposals"]) is list and 1 <= len(answer["proposals"]) <= 4)
        for item in answer["proposals"]:
            try:
                key = validate_proposal(item)
                require(key not in used and key not in drafts)
                drafts[key] = item
            except (ValueError, TypeError, RecursionError):
                rejected += 1
    except (ProviderError, OSError):
        save(engine, state, "queued", data, owner)
        return {"skipped": "research author unavailable"}
    except (TypeError, ValueError, RecursionError):
        rejected = 4
    data["rounds"].append({"drafts": drafts, "rejected": rejected, "scores": None})
    if not save(engine, state, "grading", data, owner):
        return {"skipped": "lease changed"}
    return {"id": study, "phase": "grading", "accepted": len(drafts), "rejected": rejected}


def report(engine, study):
    rows = engine.store._all("SELECT * FROM web_studies WHERE id=?", (study,))
    require(len(rows) == 1)
    row = rows[0]
    data = json.loads(row["data"])
    require(row["digest"] == memory.fingerprint(data) and study == memory.fingerprint(data["card"]))
    validate(data, row["phase"])
    return {"id": study, "digest": row["digest"], "phase": row["phase"], "data": data}

PANELS_SIZE = {"csic": (25065, 36000), "ecml": (15110, 10502), "wcp": (55491, 64701), "sr-bh": (167413, 441378)}
DEV_SIZE = {"wcp": (18433, 64842), "sr-bh": (128684, 42601)}


def verify_counts(rows, card, testing):
    sizes = PANELS_SIZE if testing else DEV_SIZE
    require(type(rows) is dict and set(rows) == set(sizes))
    for site, (positive, negative) in sizes.items():
        r = rows[site]
        keys = {"positive", "negative", "blocked", "cost", "gained", "new_cost", "peak", "threshold",
                "untimed_gain", "untimed_cost", "distinct_gain", "distinct_cost"}
        if not testing:
            keys.add("nonzero")
        require(type(r) is dict and set(r) == keys)
        require(all(discovery.integer(r[k], web.LIMIT+1) for k in keys - {"nonzero"}))
        require(r["positive"] == positive and r["negative"] == negative and r["threshold"] >= 1)
        missed, clean = positive - r["blocked"], negative - r["cost"]
        require(r["distinct_gain"] <= r["gained"] <= missed and r["distinct_cost"] <= r["new_cost"] <= clean)
        require(r["untimed_gain"] <= missed and r["untimed_cost"] <= clean)
        require((r["peak"] >= r["threshold"]) == bool(r["gained"]))
        if site != "sr-bh":
            require((r["untimed_gain"], r["untimed_cost"]) == (r["gained"], r["new_cost"]))
        if not testing:
            basis = card["development"][site]
            require(basis["missed"] == missed and basis["clean"] == clean)
            indicators = r["nonzero"]
            require(type(indicators) is dict and set(indicators) == set(web.METRICS))
            for pair in indicators.values():
                require(type(pair) is list and len(pair) == 2 and discovery.integer(pair[0], missed)
                        and discovery.integer(pair[1], clean))


def select(data):
    """One frozen finalist per research direction. Keep temporal and time-free arms distinct."""
    best = {}
    for batch in data["rounds"]:
        for key, rows in batch["scores"].items():
            value = sum(r["gained"] - 100 * r["new_cost"] for r in rows.values())
            timed = web.Program(batch["drafts"][key]["program"]).timed
            if value > 0 and sum(r["distinct_gain"] for r in rows.values()) >= 3:
                best[timed] = min(best.get(timed, (0, "")), (-value, key))
    return sorted(key for _, key in best.values())


def frozen(data):
    require(type(data) is dict and set(data) == {"card", "rounds", "selected"})
    validate(data, "frozen" if data["selected"] else "inconclusive")
    return memory.fingerprint(data)


def findings(data, outcome):
    require(type(outcome) is dict and set(outcome) == {"digest", "scores"} and outcome["digest"] == frozen(data))
    scores = outcome["scores"]
    require(data["selected"] and type(scores) is dict and set(scores) == set(data["selected"]))
    drafts = {k: v for b in data["rounds"] for k, v in b["drafts"].items()}
    verdict = {}
    for key, rows in scores.items():
        verify_counts(rows, data["card"], True)
        prior = next(b["scores"][key] for b in data["rounds"] if key in b["scores"])
        verdict[key] = {}
        for site, row in rows.items():
            if site in prior:
                require(row["threshold"] == prior[site]["threshold"])
            # Site-specific models have independent outcomes. A pooled trace alone cannot certify a client policy.
            ok = (row["gained"] >= drafts[key]["minimum"] and row["distinct_gain"] >= 3
                  and row["new_cost"]*10000 <= row["negative"])
            verdict[key][site] = "supported" if ok else "refuted"
    return verdict


def validate(data, phase):
    keys = {"card", "rounds", "selected"}
    require(type(data) is dict and set(data) == (keys | {"outcome", "findings"} if phase == "assessed" else keys))
    validate_card(data["card"])
    require(phase in {"queued", "grading", "outdated", "frozen", "inconclusive", "assessed"})
    require(type(data["rounds"]) is list and len(data["rounds"]) <= ROUNDS)
    require(data["rounds"] or phase in ("queued", "outdated"))
    seen = set()
    for index, batch in enumerate(data["rounds"]):
        require(type(batch) is dict and set(batch) == {"drafts", "rejected", "scores"})
        drafts, rows = batch["drafts"], batch["scores"]
        require(type(drafts) is dict and discovery.integer(batch["rejected"], 4-len(drafts)))
        for key, item in drafts.items():
            require(key not in seen and validate_proposal(item) == key)
            seen.add(key)
        require((rows is None) == (phase == "grading" and index == len(data["rounds"])-1))
        if rows is not None:
            require(type(rows) is dict and set(rows) == set(drafts))
            for result in rows.values():
                verify_counts(result, data["card"], False)
    if phase in ("queued", "grading", "outdated"):
        require(not data["selected"] and (len(data["rounds"]) < ROUNDS or phase == "grading"))
    else:
        require(len(data["rounds"]) == ROUNDS and select(data) == data["selected"])
        require(bool(data["selected"]) == (phase != "inconclusive"))
    if phase == "assessed":
        snap = {k: data[k] for k in ("card", "rounds", "selected")}
        require(findings(snap, data["outcome"]) == data["findings"])


def observe(engine, study, result):
    state = report(engine, study)
    require(type(result) is dict and set(result) == {"digest", "scores"} and result["digest"] == state["digest"])
    data = state["data"]
    if state["phase"] == "grading":
        data["rounds"][-1]["scores"] = result["scores"]
        if len(data["rounds"]) < ROUNDS:
            phase = "queued"
        else:
            # Validate external data before it can influence ranking.
            last = data["rounds"][-1]
            require(type(last["scores"]) is dict and set(last["scores"]) == set(last["drafts"]))
            for rows in last["scores"].values():
                verify_counts(rows, data["card"], False)
            data["selected"] = select(data)
            phase = "frozen" if data["selected"] else "inconclusive"
    else:
        require(state["phase"] == "frozen")
        verdict = findings(data, result)
        data.update(outcome=result, findings=verdict)
        phase = "assessed"
    validate(data, phase)
    require(save(engine, state, phase, data))
    return phase
