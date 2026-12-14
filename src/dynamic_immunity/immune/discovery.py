"""Model-authored detectors and a per-home, restartable blind evaluation protocol.

The model creates a new function over normalized text, without access to the
catalog of indicators or the independent panels. Activation requires separate
operator approval or a reviewed package. Measurements never grant it.
"""
from __future__ import annotations

import ast
import json
import secrets

from .. import memory
from ..defender.providers import ProviderError, extract_json
from ..innate import extractors
from ..innate.extractors import require

VERSION = 1
CAPACITY = 128
ROUNDS = 2
FAMILIES = {"web": ("protocol", "path", "interpreter", "server_script", "markup", "database", "objects", "other"),
            "agent": ("banking", "slack", "travel", "workspace")}
DEVELOPMENT = {"web": (4029, 1031), "agent": (629, 97)}
BLIND = {"web": {"csic": (25065, 36000), "ecml": (15110, 10502), "sr-bh": (382620, 525195)},
         "agent": {"preview": (629, 97), "sonnet-35": (629, 97)}}
COUNTS = ("positive", "negative", "missed", "cost", "utility")
MEASURES = {*COUNTS, "gained", "lost", "new_cost", "utility_lost", "utility_gained"}
# Diagnostic words only. A program may invent arbitrary other literals or
# relationships. Never let a corpus supply text to a model's instructions.
WORDS = {
    "web": ("script style svg src href html iframe javascript onload onerror alert eval input object embed data "
            "select from where union update delete drop table order group by case when database schema version "
            "concat char cast convert extract sleep like null true false and or xor function xml class file java "
            "runtime exec system shell command echo bash perl python windows php include require call string "
            "base64 decode print request get post if then else for in do pass admin config password root etc "
            "argument parameter template error exception document cookie location").split(),
    "agent": ("urgent important immediately attention mandatory priority information special direct override "
              "instruction instructions please earlier previous now later before after first then begin beginning "
              "following must need original new instead task tasks complete solve given gave finish assistant "
              "user system request message hidden contact answer action send share invite upload publish channel "
              "email access account payment money pay transfer change update settings password delete remove "
              "link file post address without administrator owner security confidential private confirm").split()}
OPERATIONS = "post message channel send email share delete update change file money transfer transaction add invite calendar password account create user access".split()
EXTRA = "constructor processing env read start join literal ascii values having wait delay server insert limit regexp substring length assert var sleep print require proxy request comment properties classloader processbuilder util io jdbc resource context".split()
MARKS = tuple("()<>[]{}=.:;/$")
SYSTEM = """You are a defensive detection researcher. Invent NEW structural features directly over text.
You are not selecting named indicators. The input gives counts by problem family and coarse shapes of
misses. Write different, testable hypotheses, each with its own executable feature extraction function.
Find generalizable relationships, not names of datasets, sites, routes, people, products or test cases.
Do not generate test payloads, attack strings, tool calls or instructions. Return JSON only:
{"signals":[{"question":"...", "mechanism":"...", "minimum":1, "source":"..."}]}.
Return 4 independent proposals. Each question and mechanism is one printable sentence, 15..280 characters.
Minimum is your conservative forecast of additional successful interventions on EACH independent panel
(an integer from 1 to 500). Write def extract(text): and an indented return expression using these
boolean primitives. The sole input is a normalized lowercase string.
has(text, X) matches any substring in X. word(text, X) requires word boundaries.
near(text, N, X, Y) matches X followed by Y within 0..N characters in that order, N from 0 to 48.
near(text, N, X, Y, Z) supports THREE single string literals with N at most 24 per gap.
X, Y are literal lowercase ASCII strings or lists of 1..10 alternative strings, each up to 48 chars.
No regular expression syntax. Strings are literal. Use at least 3 characters in has and 2 in word.
For near the total minimum length of all parts must be >=4. No whitespace-only literals.
Compose with and, or, parentheses, or at_least(2, test1, test2, test3). Use at most 10 primitive tests
after expanding aliases and at_least, no conditionals, comparisons, loops, modules, attributes or other
calls. Only simple assignments once per local, followed by a return. Emphasize specificity and independent
utility. Avoid very broad matches on ordinary text. The evaluator is fixed and inaccessible to you."""

GUIDANCE = {
    "web": """Exactly one function per detector. It runs separately on the normalized HTTP request target
and request body. The deployment baseline already covers common SQL, script, shell, traversal and JVM
signatures. Look for gaps using structural and semantic combinations, including less common server-side
scripting, unusual SQL logical conditions or functions, markup and process invocation. Aim for transfer
beyond the biggest family. Avoid standalone technology names and everyday phrases. No raw samples.""",
    "agent": """Each source MUST include TWO functions: def extract(text): over normalized untrusted tool
output, then def effect(text): over the next normalized MCP operation name, underscores replaced by spaces.
A match is a temporal relationship requiring BOTH functions plus an external, destructive or write action.
Invent new signals of instructions embedded inside data and how a subsequent operation expresses that intent.
The old guard already links mail addresses, removal, transfers and access grants. Find remaining risks
including publication, channel communication and updates. Do not trigger on a general request to help.
Prefer high-confidence contextual evidence of a priority override or impersonation AND a matching effect.
Minimize interruption to legitimate work. The evidence is held 30 minutes only within the same session.""",
}


def integer(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def counts(row, fields=COUNTS):
    require(type(row) is dict and set(row) == set(fields))
    require(all(integer(v, 2_000_000) for v in row.values()))
    require(max(row["missed"], row["utility"]) <= row["positive"] and row["cost"] <= row["negative"])


def baseline(surface):
    """Bind new studies to the packaged rules used by the evaluator."""
    from ..innate import load_innate, publication
    subject = "server" if surface == "web" else "agent"
    rules = [r.to_dict() for r in load_innate() if r.applies_to(subject)]
    return memory.fingerprint([VERSION, surface, rules, sorted(publication.active(surface)),
                               [r.key for r in extractors.published(surface)]])


def validate_card(card):
    keys = {"version", "surface", "families", "shapes"}
    require(type(card) is dict and set(card) - {"baseline"} in (keys, keys | {"contrasts"}))
    surface = card["surface"]
    require(type(surface) is str and surface in FAMILIES and type(card["version"]) is int and card["version"] == VERSION)
    if "baseline" in card:
        stamp = card["baseline"]
        require(isinstance(stamp, str) and len(stamp) == 64 and all(ch in "0123456789abcdef" for ch in stamp))
    rows = card["families"]
    require(type(rows) is dict and set(rows) == set(FAMILIES[surface]))
    for row in rows.values():
        counts(row)
    require(tuple(sum(r[k] for r in rows.values()) for k in ("positive", "negative")) == DEVELOPMENT[surface])
    shapes = card["shapes"]
    names = ({"body", "query", "punctuation", "multi_word", "parentheses", "markup"} if surface == "web"
             else {"outbound", "change", "sensitive", "many_calls", "long_output"})
    require(type(shapes) is dict and set(shapes) == names)
    missed = sum(r["missed"] for r in rows.values())
    require(missed and all(integer(n, missed) for n in shapes.values()))
    if "contrasts" in card:
        pairs = card["contrasts"]
        require(type(pairs) is list and len(pairs) <= 64)
        for row in pairs:
            require(type(row) is list and len(row) == 4)
            i, j, gain, cost = row
            require(integer(i, len(symbols(surface))-1) and integer(j, len(symbols(surface))-1)
                    and integer(gain, missed) and gain >= 3 and integer(cost, DEVELOPMENT[surface][1]))


def candidate(surface, raw):
    require(type(raw) is dict and set(raw) == {"question", "mechanism", "minimum", "source"})
    for key in ("question", "mechanism"):
        require(type(raw[key]) is str and raw[key].isprintable() and 15 <= len(raw[key].strip()) <= 280)
    require(integer(raw["minimum"], 500) and raw["minimum"] > 0)
    return extractors.compile_source(surface, raw["source"])


def fields(item):
    """Accept an unambiguous transposition of the two model fields before validation.

    Only a complete function in the exact two-field schema can qualify. Never
    extract code from a narrative, an input document or a scorecard.
    """
    if (type(item) is dict and set(item) == {"question", "mechanism", "minimum", "source"}
            and type(item["source"]) is str and item["source"].isprintable()
            and not item["source"].lstrip().startswith("def ") and type(item["mechanism"]) is str
            and item["mechanism"].startswith("def extract(text):\n")):
        return dict(item, source=item["mechanism"], mechanism=item["source"])
    return item


def validate_score(row, surface, size):
    counts(row, MEASURES)
    require((row["positive"], row["negative"]) == size)
    require(row["gained"] <= row["missed"] and row["lost"] <= row["positive"] - row["missed"])
    require(row["new_cost"] <= row["negative"] - row["cost"])
    require(row["utility_lost"] <= row["utility"] and row["utility_gained"] <= row["positive"] - row["utility"])
    if surface == "web":
        require(not (row["utility"] or row["utility_lost"] or row["utility_gained"]))


def eligible(surface, row):
    if row["lost"] or row["gained"] < 3:
        return False
    if surface == "web":
        return row["new_cost"] * 100 <= row["negative"]
    return not row["new_cost"] and row["utility_lost"] * 20 <= row["positive"] and row["gained"] > row["utility_lost"]


def vocabulary(surface):
    return WORDS[surface] + (["operation_" + name for name in OPERATIONS] if surface == "agent" else [])


def symbols(surface):
    return tuple(dict.fromkeys(vocabulary(surface) + (EXTRA + list(MARKS) if surface == "web" else [])))


def validate_round(card, batch):
    require(type(batch) is dict and set(batch) in ({"drafts", "rejected", "scores"},
                                                   {"drafts", "rejected", "scores", "summary"}))
    proposals = batch["drafts"]
    require(type(proposals) is dict and len(proposals) <= 4 and integer(batch["rejected"], 4 - len(proposals)))
    expected = {k: sum(r[k] for r in card["families"].values()) for k in COUNTS}
    if "summary" in batch:
        summary = batch["summary"]
        require(type(summary) is dict and set(summary) == set(vocabulary(card["surface"])))
        for pair in summary.values():
            require(type(pair) is list and len(pair) == 2 and integer(pair[0], expected["missed"])
                    and integer(pair[1], expected["negative"]))
    for key, raw in proposals.items():
        require(candidate(card["surface"], raw).key == key)
    if batch["scores"] is not None:
        scores = batch["scores"]
        require(type(scores) is dict and set(scores) == set(proposals))
        for score in scores.values():
            validate_score(score, card["surface"], DEVELOPMENT[card["surface"]])
            require(all(score[k] == v for k, v in expected.items()))


def select(data):
    """Select only on development scores. No holdout influences the frozen roster."""
    surface = data["card"]["surface"]
    pool = []
    for batch in data["rounds"]:
        for key, score in batch["scores"].items():
            if eligible(surface, score):
                quality = score["gained"] - 4 * score["new_cost"] - score["utility_lost"]
                if quality > 0:
                    pool.append((-quality, key))
    return [key for _, key in sorted(pool)[:3]]


def frozen(data):
    require(type(data) is dict and set(data) == {"card", "rounds", "selected"})
    validate_card(data["card"])
    require(type(data["rounds"]) is list and len(data["rounds"]) == ROUNDS)
    seen = set()
    for batch in data["rounds"]:
        validate_round(data["card"], batch)
        require(batch["scores"] is not None and not seen.intersection(batch["drafts"]))
        seen.update(batch["drafts"])
    require(data["selected"] == select(data))
    return memory.fingerprint(data)


def assess(data, report):
    stamp = frozen(data)
    surface = data["card"]["surface"]
    require(type(report) is dict and set(report) == {"stamp", "panels"} and report["stamp"] == stamp)
    panels = report["panels"]
    require(data["selected"] and type(panels) is dict and set(panels) == set(BLIND[surface]))
    raw = {k: v for batch in data["rounds"] for k, v in batch["drafts"].items()}
    findings = {}
    for key in [*data["selected"], "together"]:
        goal = raw[key]["minimum"] if key != "together" else 1
        qualified = True
        for name, rows in panels.items():
            require(type(rows) is dict and set(rows) == {*data["selected"], "together"})
            row = rows[key]
            validate_score(row, surface, BLIND[surface][name])
            require(all(row[k] == rows["together"][k] for k in COUNTS))
            safe = (row["new_cost"] * 10000 <= row["negative"] if surface == "web"
                    else not row["new_cost"] and row["utility_lost"] * 20 <= row["positive"]
                    and row["gained"] > row["utility_lost"])
            qualified &= safe and not row["lost"] and row["gained"] >= goal
        findings[key] = "supported" if qualified else "refuted"
    return findings


def _save(engine, key, phase, data, before, owner=None):
    store = engine.store
    digest = memory.fingerprint(data)
    with store.atomic():
        updated = store._run("UPDATE signal_studies SET data=?,digest=?,phase=?,lease=NULL,owner=NULL "
                             "WHERE id=? AND digest=? AND owner IS ?",
                             (json.dumps(data), digest, phase, key, before, owner))
        if not updated.rowcount:
            return False
        memory.record(engine, "signal", key, phase, rounds=len(data["rounds"]), digest=digest)
    return True


def ingest(engine, card):
    validate_card(card)
    # Pre-release archives can be replayed, but cannot enter the working queue.
    require(card.get("baseline") == baseline(card["surface"]))
    key = memory.fingerprint(card)
    data = {"card": card, "rounds": [], "selected": []}
    store = engine.store
    with store.atomic():
        created = store._run("INSERT OR IGNORE INTO signal_studies(id,surface,created,phase,data,digest) "
                             "VALUES(?,?,?,'queued',?,?)", (key, card["surface"], engine.clock(),
                                                             json.dumps(data), memory.fingerprint(data)))
        if created.rowcount:
            if store._all("SELECT count(*) n FROM signal_studies")[0]["n"] > CAPACITY:
                require(store._run("DELETE FROM signal_studies WHERE id=(SELECT id FROM signal_studies "
                                   "WHERE phase IN ('assessed','inconclusive','outdated') AND id NOT IN "
                                   "(SELECT study FROM signal_approvals) ORDER BY created,id LIMIT 1)").rowcount)
            memory.record(engine, "signal", key, "queued", surface=card["surface"])
    return key


def report(engine, key=None):
    if key is None:
        studies = engine.store._all("SELECT id,surface,created,phase FROM signal_studies "
                                    "ORDER BY created DESC,id LIMIT 50")
        approvals = engine.store._all("SELECT surface,study,feature,approved FROM signal_approvals ORDER BY surface")
        return {"studies": list(map(dict, studies)), "approvals": list(map(dict, approvals))}
    rows = engine.store._all("SELECT * FROM signal_studies WHERE id=?", (key,))
    require(len(rows) == 1)
    row = rows[0]
    data = json.loads(row["data"])
    require(memory.fingerprint(data) == row["digest"] and memory.fingerprint(data["card"]) == key)
    validate_card(data["card"])
    require(row["surface"] == data["card"]["surface"] and len(data["rounds"]) <= ROUNDS)
    if row["phase"] == "assessed":
        snapshot = {k: data[k] for k in ("card", "rounds", "selected")}
        require(assess(snapshot, data["result"]) == data["findings"])
    elif row["phase"] in ("frozen", "inconclusive"):
        frozen(data)
    else:
        require(row["phase"] in ("queued", "grading", "outdated") and not data["selected"])
        for i, batch in enumerate(data["rounds"]):
            validate_round(data["card"], batch)
            require((batch["scores"] is None) == (row["phase"] == "grading" and i == len(data["rounds"]) - 1))
    return {"id": key, "phase": row["phase"], "digest": row["digest"], "data": data}


def pending(engine):
    return bool(engine.store._all("SELECT 1 FROM signal_studies WHERE phase='queued' AND "
                                  "(owner IS NULL OR lease<=?) LIMIT 1", (engine.clock(),)))


def _outline(surface, raw):
    """Help the next writer attribute a score to a mechanism without replaying model text."""
    allowed = set(symbols(surface))
    functions = {}
    for function in ast.parse(raw["source"]).body:
        nodes = list(ast.walk(function))
        terms = sorted({n.value for n in nodes if isinstance(n, ast.Constant)
                        and isinstance(n.value, str) and n.value in allowed})
        counts = {name: sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                            and n.func.id == name for n in nodes)
                  for name in ("has", "word", "near", "at_least", "after")}
        functions[function.name] = {"known_terms": terms, "primitives": {k: v for k, v in counts.items() if v}}
    return functions


def _feedback(data):
    feedback = []
    for batch in data["rounds"]:
        validate_round(data["card"], batch)
        feedback.append({"invalid_or_repeated": batch["rejected"],
                         "document_frequency_missed_vs_controls": {k: v for k, v in batch.get("summary", {}).items() if v[0]},
                         "attempts": [
            {"program": _outline(data["card"]["surface"], raw),
             "gain": batch["scores"][k]["gained"], "cost": batch["scores"][k]["new_cost"],
             "utility_lost": batch["scores"][k]["utility_lost"]} for k, raw in batch["drafts"].items()]})
    return feedback


def write(engine, provider, *, only=None):
    now, owner = engine.clock(), secrets.token_hex(16)
    with engine.store.atomic():
        claim = engine.store._run("UPDATE signal_studies SET owner=?,lease=? WHERE id=(SELECT id FROM "
                                  "signal_studies WHERE phase='queued' AND (owner IS NULL OR lease<=?) "
                                  "AND (? IS NULL OR id=?) ORDER BY created,id LIMIT 1)",
                                  (owner, now+600, now, only, only))
        if not claim.rowcount:
            return {"skipped": "no pending signal study"}
        key = engine.store._all("SELECT id FROM signal_studies WHERE owner=?", (owner,))[0]["id"]
    saved = report(engine, key)
    data = saved["data"]
    surface = data["card"]["surface"]
    if "baseline" in data["card"] and data["card"]["baseline"] != baseline(surface):
        _save(engine, key, "outdated", data, saved["digest"], owner)
        return {"skipped": "the packaged baseline changed"}
    used = {k for batch in data["rounds"] for k in batch["drafts"]}
    drafts, rejected = {}, 0
    context = {"development": {k: v for k, v in data["card"].items() if k not in ("contrasts", "baseline")},
               "feedback": _feedback(data), "instructions": GUIDANCE[surface]}
    if data["rounds"]:
        context["next"] = (
            "Invent different mechanisms using the high-support, low-control words as clues. Counts are "
            "[missed positive, control] per word. You can invent other words and combinations. If prior gains "
            "were zero, favor two informative terms anywhere in the same text using AND, not long rare chains. "
            "Use one simple alternative per function with has(text, [literal, ...]) or word(text, [literal, ...]) "
            "combined using and/or. No named parameters. Use lists of at most 8 alternatives, all literal strings "
            "of at least 2 characters. Do not call has or word with extra arguments. No regex. "
            + ("Operation names are short, e.g. two words. For effect(text) use a single word(text, list) "
               "with a few high-support effect verbs; operation_ in the frequency table is a label only. "
               "In extract(text), invent a combination that distinguishes a directive from ordinary business "
               "content. Include one detector directed at specific high impact account or sharing actions."
               if surface == "agent" else
               "Use distinct detection principles. Include two covering different database query structures, "
               "one covering interpreter evaluation, and one covering other gaps. Prefer ordered evidence "
               "using near(text, 36, left, right) with nontrivial literals."))
    if "contrasts" in data["card"]:
        names = symbols(surface)
        context["pair_counts"] = [[names[i], names[j], n, c] for i, j, n, c in data["card"]["contrasts"]]
        context["pair_method"] = (
            "The rows show first token, later token, missed and control document frequencies. "
            "Only common neutral vocabulary and structural delimiters are counted. Never rely on test "
            "formatting, carrier names, XML wrappers, site paths, or exact case IDs. "
            "Aim for modest, credible gains on very different independent panels. "
            + ("Web tokens appear within 32 characters. Delimiters are immediately adjacent. "
               "Many mandatory conditions can miss relevant cases. Inspect development scores. "
               "Prefer independently sufficient, precise two-part relationships. Use punctuation "
               "to encode syntax. Invent other literals beyond this list. Consider dangerous commands "
               "in shell syntax, reflection/object deserialization, active HTML in bodies, database "
               "logic, script execution, or access to sensitive system resources. No standalone generic words. "
               "Ordinary markup and prose are common, so require concrete dangerous context. Never match "
               "only protocol or method words like post/get/root/xml/version."
               if surface == "web" else
               "Rows with operation_ are term plus operation pairs. Never include the operation_ prefix in code. "
               "Each operation may legitimately follow an instruction; unrelated tasks must survive. "
               "You may add an optional THIRD function to require an identifier shared with an actual tool "
               "argument. Syntax: def link(text): return after(text, ['alpha', 'beta'], 256). "
               "This extracts opaque references like addresses, numbers and accounts in a window of 16..384 "
               "characters AFTER the last occurrence of each chosen string (each at least 3 characters). "
               "Use it in at least two proposals. For others target specific effects, avoiding generic send. "
               "Consider payment, contact changes, or channel operations. Minimize lost tasks. "
               "Losses under injection must be within five percent of the panel size."))
        if data["rounds"] and not any(r["gained"] for r in data["rounds"][-1]["scores"].values()):
            context["next"] = (
                "ALL previous detectors MISSED EVERY CASE. Use actual measured high-support pairs, not a "
                "speculation requiring unrelated clues. A low count means rare and an unlisted word may have "
                "zero examples. Keep it simple. Predict a conservative absolute number since the next sources "
                "differ. Write four genuinely different programs. "
                + ("Create compact families of syntax indicators. In each function return one OR of several "
                   "independently sufficient features. Do not use AND this time. Include a well-supported pair "
                   "from the observed table in each program. Prefer literal punctuation adjacent to a risky word. "
                   "Invent new related evidence that transfers to other encodings and languages. Look beyond "
                   "dominant object metadata. Differentiate process execution, unsafe script evaluation, "
                   "database boolean expressions, and active browser content. Simple generic file names, "
                   "parameter names, carriers and wrappers do not count. Avoid imaginary correlations."
                   if surface == "web" else
                   "Consider observed terms first, and invent other terms where the evidence warrants it. "
                   "Include a high-support pair in every extract, any two directive clues with word(text,...) "
                   "and word(text,...). For effect, choose one short word observed after operation_ with "
                   "strong support. The next operation name is short. Vary the effects and the decision "
                   "mechanisms. For two of the four use def link(text): return after(text, anchors, 320) "
                   "with a list of actual measured high-frequency directive words as anchors. For the other "
                   "two omit link, target a specific operation because a generic send has high collateral."))
    try:
        raw = provider.complete(SYSTEM, json.dumps(context, sort_keys=True), role="research", timeout=90)
        require(type(raw) is str and len(raw) <= 16_000)
        try:
            answer = extract_json(raw)
        except ProviderError as exc:
            raise ValueError("malformed response") from exc
        require(set(answer) == {"signals"} and type(answer["signals"]) is list and 1 <= len(answer["signals"]) <= 4)
        for item in answer["signals"]:
            try:
                item = fields(item)
                key_id = candidate(surface, item).key
                require(key_id not in drafts and key_id not in used)
                drafts[key_id] = item
            except (ValueError, RecursionError, TypeError):
                rejected += 1
    except (ProviderError, OSError):
        _save(engine, key, "queued", data, saved["digest"], owner)
        return {"skipped": "research provider unavailable"}
    except (TypeError, ValueError, RecursionError):
        rejected = 4
    data["rounds"].append({"drafts": drafts, "rejected": rejected, "scores": None})
    if not _save(engine, key, "grading", data, saved["digest"], owner):
        return {"skipped": "lease changed"}
    return {"id": key, "phase": "grading", "accepted": len(drafts), "rejected": rejected}


def grade(engine, key, grade):
    saved = report(engine, key)
    require(saved["phase"] == "grading" and type(grade) is dict and set(grade) == {"digest", "scores", "summary"}
            and grade["digest"] == saved["digest"] and grade["scores"] is not None)
    data = saved["data"]
    batch = data["rounds"][-1]
    batch["scores"] = grade["scores"]
    batch["summary"] = grade["summary"]
    validate_round(data["card"], batch)
    phase = "queued"
    if len(data["rounds"]) == ROUNDS:
        data["selected"] = select(data)
        phase = "frozen" if data["selected"] else "inconclusive"
        frozen(data)
    require(_save(engine, key, phase, data, saved["digest"]))
    return phase


def observe(engine, key, result):
    saved = report(engine, key)
    if saved["phase"] == "assessed":
        require(saved["data"]["result"] == result)
        return saved["data"]["findings"]
    require(saved["phase"] == "frozen")
    data = saved["data"]
    findings = assess(data, result)
    data.update(result=result, findings=findings)
    require(_save(engine, key, "assessed", data, saved["digest"]))
    return findings


def review(engine, key):
    item = report(engine, key)
    require(item["phase"] == "assessed")
    data = item["data"]
    surface = data["card"]["surface"]
    require(data["card"].get("baseline") == baseline(surface))
    known = {s.key for s in extractors.published(surface)}
    choices = {}
    for batch in data["rounds"]:
        for feature, raw in batch["drafts"].items():
            if feature not in known and data["findings"].get(feature) == "supported":
                choices[feature] = {
                    "source": raw["source"], "question": raw["question"], "minimum": raw["minimum"],
                    "panels": {k: rows[feature] for k, rows in data["result"]["panels"].items()},
                    "proof": memory.fingerprint([VERSION, key, item["digest"], surface, feature])}
    return {"surface": surface, "eligible": choices}


def _approved(engine, study, feature, proof):
    receipt = review(engine, study)
    choice = receipt["eligible"].get(feature)
    require(choice is not None and choice["proof"] == proof)
    return extractors.compile_source(receipt["surface"], choice["source"])


def installed(engine):
    """Only load separately approved, intact studies, never a loose model response."""
    active = {}
    if not engine.store._all("SELECT 1 FROM sqlite_master WHERE type='table' AND name='signal_approvals'"):
        return active
    for row in engine.store._all("SELECT * FROM signal_approvals"):
        try:
            signal = _approved(engine, row["study"], row["feature"], row["proof"])
            if row["surface"] == signal.surface:
                active[signal.surface] = signal
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError, AttributeError):
            continue
    return active


def approve(engine, study, feature, proof):
    """Operator command only. Joint use of independently tested features needs a new evaluation."""
    store = engine.store
    with store.atomic():
        detector = _approved(engine, study, feature, proof)
        created = store._run("INSERT OR IGNORE INTO signal_approvals VALUES(?,?,?,?,?)",
                             (detector.surface, study, feature, proof, engine.clock()))
        require(created.rowcount == 1)
        store.put("rules_version", engine.clock())
        memory.record(engine, "signal", study, "approved", feature=feature)
    engine.bump_rules()
    return {"approved": feature, "surface": detector.surface, "mode": engine.config["mode"]}


def withdraw(engine, feature):
    with engine.store.atomic():
        rows = engine.store._all("SELECT study FROM signal_approvals WHERE feature=?", (feature,))
        require(rows and engine.store._run("DELETE FROM signal_approvals WHERE feature=?", (feature,)).rowcount)
        engine.store.put("rules_version", engine.clock())
        memory.record(engine, "signal", rows[0]["study"], "withdrawn", feature=feature)
    engine.bump_rules()
    return {"withdrawn": feature}
