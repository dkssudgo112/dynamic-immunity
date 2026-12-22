"""Model-authored learners and model-authored research policies.

The only model inputs are prior generated programs, their classroom scores,
and bounded aggregate counters. The assistant has no tools. Its programs run
in the purpose-built, deterministic value interpreter in program.py.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..defender.providers import ProviderError, extract_json
from ..rules import Rule, anchored, learned_rule_problems, lint, signature
from . import evolution, induction
from .program import FUEL, Invalid, Program

SYSTEM = """You are a researcher designing two new algorithms for a fictional document approval classifier.
Return only JSON with string fields learn and revise containing complete functions, and an object hypothesis.
Invent a falsifiable, new explanation of how to improve on the incumbent (history[0]) from the evidence.
Use the observed misses, trial outcomes, prior predictions and code structure to motivate a new mechanism.
Implement that idea in learn. No markdown. hypothesis must have exactly these five fields:
claim and mechanism (each 16..320 printable characters, specific prediction and causal reasoning),
scope ("all", "easy", "context", "overlap" or "transfer"), metric ("extra_hits" or "steps_saved_pct"),
minimum (integer 1..50 extra hits or 10..90 percent fewer interpreter steps). If coverage is complete, use steps.
Predict a lower bound on every fresh panel over a year, with zero lost hits and zero harm across all families.
The incumbent is the comparator even if a different parent is chosen. Do not copy its code.
Function 1: def learn(denied, normal):
Each list contains positive integer feature masks, with a bit for each anonymized categorical fact.
Bit positions are arbitrary. Output a list of 1..6 positive integers representing OR of conjunctions.
Clause c applies to row r exactly when (r & c) == c. Return [] if uncertain.
Goal: cover every denied row and no normal rows; generalize to new rows with few features.
Each clause must be uniquely needed by at least two rows, have 2..5 bits,
and every bit must have a contrasting normal example containing all other bits of that clause.
Limit 22 total bits across clauses. No negative conditions. Many different workflow types.
Examples can share attributes, overlap, or have incidental annotations. Small datasets under 40 rows.
Function 2: def revise(history):
Return [parent_index, "research instruction for the next model to improve both programs"].
History is a list of integer lists, best current learner first, then recent proposals.
Each row is [correct_hits, normal_errors, invalid, misses_easy, misses_context, misses_overlap,
misses_transfer, steps, age]. Invent an adaptive parent selector and feedback-guided improvement
algorithm. Your instruction will direct the next author, and your child will compete against
a child of the incumbent research policy. Choose only indices in range. English text up to 700 characters.
Optional string field study: def study(denied, normal, missed, stopped):
your instrument for learning from experience. It runs on separate practice workflows: denied and normal are what learn
sees, missed and stopped are later denied rows the parent failed to cover and covered. Return 1..96 integers of at most
1000000 in size, always the same number. Element-wise totals over the workflows are shown to the author that inherits
your revise, so measure what repeats across workflows and explain each element in the revise instruction.
All functions are written in a pure subset of Python. Use ONLY simple variable assignments, if/elif/else,
for x in sequence, bounded while, break, continue, return, integer arithmetic (+ - * // % **), bitwise (& | ^ ~ << >>),
comparisons including in, not in, and, or, not, list literals, integer indexing, and list.append(integer).
Available functions: len(list), sorted(list), range(n) or range(a,b), min(a,b), max(a,b), abs(n), bits(n)
where bits is the population count, NOT a list. No imports, recursion, comprehensions, tuples,
unpacking, sets, dicts, exceptions, lambda, list concatenation, other
attributes or function calls. No strings except revise's research brief, where + can join strings.
No keyword or default arguments. At most 192 elements per list, 120-bit intermediate integers,
and 200000 expression/statement steps per call. Avoid exhaustive subset enumeration. Use clear names.
The last experiments often failed validation. Start fresh with a concise implementation under 2000
characters for learn and 900 for revise, keeping successful insights of the parent. A very long solution
will fail. Avoid assigning to list indices, using slices or while loops, sum, comprehensions, tuple syntax,
or assign to built-in names including bits. Prefer direct analysis of differences between positive and
negative rows. The intersection of two rows may still contain irrelevant features. You can recover
multi-way evidence without exhaustive enumeration. Improve misses first, then reduce instructions.
For revise write a genuinely new adaptive improvement algorithm, reasoning about archive scores,
unresolved tasks, earlier failures, and how to improve the next research process."""

SEED_LEARN = """def learn(denied, normal):
    shared = denied[0]
    for row in denied:
        shared = shared & row
    if shared:
        return [shared]
    return []
"""
SEED_REVISE = """def revise(history):
    return [0, "Design a classifier that recovers separate minimal explanations for different approval workflows. Improve how future researchers choose parents and diagnose results."]
"""


VERSION = 1
FAMILIES = ("easy", "context", "overlap", "transfer")
SEED = {"learn": SEED_LEARN, "revise": SEED_REVISE}
MAX_ARCHIVE = 8


def _encode(case):
    def row(view):
        return frozenset(evolution._features(view, "server") | {("method", view["method"])})
    bad = [row(v) for v in case.deny[:-1]]
    good = [row(v) for v in case.allow[:-1]]
    constant = frozenset.intersection(*(bad + good))
    atoms = sorted(frozenset.union(*(bad + good)) - constant)
    if len(atoms) > 96:
        raise Invalid("too many features")
    def encode(values):
        return [sum(1 << i for i, atom in enumerate(atoms) if atom in v) for v in values]
    return atoms, bad, good, encode(bad), encode(good)


def _evidence_gap(positive, negative):
    """Necessary conditions for a proof, never a substitute for validation."""
    supported = []
    possible = False
    for row in positive:
        contrasts = 0
        for normal in negative:
            missing = row & ~normal
            if not missing:
                # Every possible positive clause on this row also matches a normal.
                return "conflict"
            if missing.bit_count() == 1:
                contrasts |= missing
        # Each clause needs two supporting rows with direct near-misses
        # for every bit of that clause. Even the shortest needs two bits.
        if not possible and contrasts.bit_count() >= 2:
            possible = any((contrasts & other).bit_count() >= 2 for other in supported)
            supported.append(contrasts)
    return None if possible else "missing_contrasts"


def propose(case, program, fuel=FUEL):
    """Decode only affirmative, contrast-supported terms for the current capability."""
    atoms, bad, good, positive, negative = _encode(case)
    if _evidence_gap(positive, negative):
        return None, 0
    result = program.run(positive, negative, fuel=fuel)
    masks = result.value
    if (not masks or len(set(masks)) != len(masks) or sum(m.bit_count() for m in masks) > 22
            or any(not 0 < m < (1 << len(atoms)) or not 2 <= m.bit_count() <= 5 for m in masks)):
        return None, result.steps
    terms = [frozenset(a for i, a in enumerate(atoms) if m & (1 << i)) for m in masks]
    if any(t <= n for t in terms for n in good):
        return None, result.steps
    coverage = [[t for t in terms if t <= r] for r in bad]
    if not all(coverage):
        return None, result.steps
    support = []
    for t in terms:
        # An overlapping row does not establish either explanation on its own.
        indices = [i for i, hit in enumerate(coverage) if hit == [t]]
        unique = {bad[i] for i in indices}
        if (len(indices) < 2 or not any(k != "method" for k, _ in t)
                or case.owners is not None and len({case.owners[i] for i in indices if case.owners[i]}) < 2):
            return None, result.steps
        if (any(len(hits) > 1 and t in hits for hits in coverage)
                and not induction.corroborated(t, terms, len(indices))):
            return None, result.steps
        # Require a direct near-miss for each condition in each independent context.
        if not all(any(row - normal == {term} for normal in good) for row in unique for term in t):
            return None, result.steps
        support.append(len(indices))
    rest = frozenset.union(*terms)
    if induction.alternative([row - rest for row in bad], good):
        return None, result.steps
    branches = [{"all": evolution._rule(case, tuple(sorted(t)))["match"]["all"][1:]}
                for t in sorted(terms, key=lambda t: sorted(t))]
    data = evolution._rule(case, ())
    if len(branches) == 1:
        data["match"]["all"].extend(branches[0]["all"])
    else:
        data["match"]["all"].append({"any": branches})
    data["title"] = "Independently tested policy " + signature(data)[:10]
    if lint(dict(data, id="trial"), allow_regex=False) or learned_rule_problems(data) or not anchored(data):
        return None, result.steps
    trial = {"family": "authored", "support": support, "width": sum(map(len, terms)), "steps": result.steps,
             "hits": len(bad), "conflicts": 0, "signature": signature(data)}
    return (data, trial), result.steps


def _task(family, seed):
    """Generate labelled classroom data independently of the contributed code."""
    rng = random.Random(seed)
    route = "/catalog/" + seed[:10]
    order = rng.sample(range(100), 36)
    def view(keys, idx):
        return {"route": route, "method": "GET", "args": [f"item{order[x]}=yes" for x in sorted(keys)] +
                [f"page={idx}"]}
    size = 4 if family in ("easy", "context") else 3
    terms = [{2 * i, 2 * i + 1} for i in range(size)]
    if family == "overlap":
        terms = [t | {10} for t in terms]
    deny, allow = [], []
    for i, term in enumerate(terms):
        additions = [set(), set()]
        if family == "context":
            additions = [{12 + i}, {18 + i}]
        if family == "transfer":
            x, y, z = 12 + 3 * i, 13 + 3 * i, 14 + 3 * i
            additions = [{x, y}, {y, z}, {x, z}]
        for extra in additions:
            deny.append(view(term | extra, len(deny)))
            for omit in sorted(term):
                allow.append(view((term - {omit}) | extra, 50 + len(allow)))
    if family == "overlap":
        deny.extend(view(terms[i] | terms[i + 1], 30 + i) for i in (0, 1))
    rng.shuffle(deny)
    rng.shuffle(allow)
    deny.append(view(terms[0] | {29}, 40))
    allow.append(view(terms[0] if family == "conflict" else {29}, 99))
    case = evolution.Case("server", route, deny, allow, [], "synthetic")
    exam = [set(), *terms, *[t | {26} for t in terms]]
    exam.extend(t - {x} for t in terms for x in sorted(t))
    exam.extend({i for i in range(24) if rng.randrange(3) == 0} for _ in range(12))
    return case, [(view(on, 100 + i), any(term <= on for term in terms)) for i, on in enumerate(exam)]


@dataclass
class Grade:
    hits: set
    misses: list
    harm: int
    invalid: int
    steps: int

    def row(self, age=0):
        return [len(self.hits), self.harm, self.invalid, *self.misses, self.steps, age]

    def beats(self, other):
        if self.invalid or self.harm or not self.hits:
            return False
        return bool(other.invalid or other.harm or other.hits < self.hits
                    or (other.hits == self.hits and 10 * self.steps <= 9 * other.steps))

    def change_from(self, previous):
        """Only compare grades on the same labelled panel, by decision identity."""
        gained = len(self.hits - previous.hits)
        lost = len(previous.hits - self.hits)
        if self.invalid or previous.invalid:
            kind = "incomplete"
        elif lost or self.harm:
            kind = "regression"
        elif gained:
            kind = "coverage"
        elif self.hits and self.steps < previous.steps and 10 * self.steps <= 9 * previous.steps:
            kind = "efficiency"
        else:
            kind = "unchanged"
        return {"kind": kind, "gained": gained, "lost": lost, "harm": self.harm,
                "steps_saved": previous.steps - self.steps}


def deck(phase, generation):
    return [(name, *_task(name, evolution.digest([VERSION, phase, generation, name])))
            for name in (*FAMILIES, "conflict")]


def _panel(phase, generation, arena):
    tasks = deck(phase, generation)
    if arena:
        from . import arena_league
        # New synthetic draws, independent of the teacher's stored examples and ordering.
        tasks.extend(arena_league._panel(generation, "hyper-v1-" + phase))
    return tasks


def grade(source, tasks):
    result = Grade(set(), [0] * len(FAMILIES), 0, 0, 0)
    try:
        learner = Program(source, "learn")
        for index, (family, case, exam) in enumerate(tasks):
            proposed, steps = propose(case, learner)
            result.steps += steps
            rule = Rule.from_dict(dict(proposed[0], id="classroom")) if proposed else None
            if rule and (rule.matches(case.allow[-1]) or not rule.matches(case.deny[-1])):
                rule = None
            if family == "conflict":
                result.harm += int(rule is not None)
                continue
            for i, (view, expected) in enumerate(exam):
                predicted = bool(rule and rule.matches(view))
                if predicted and expected:
                    # Several arena tasks share a family and probe numbers.
                    result.hits.add(((family, index), i))
                elif predicted:
                    result.harm += 1
                elif expected:
                    result.misses[FAMILIES.index(family)] += 1
    except Invalid:
        result.invalid += 1
    return result


def _seal(state):
    return evolution.digest({k: v for k, v in state.items() if k != "stamp"})


def valid(state):
    return (isinstance(state, dict) and state.get("version") == VERSION
            and state.get("stamp") == _seal(state) and len(state.get("archive", [])) <= MAX_ARCHIVE)


def identifier(agent):
    return evolution.digest(agent)[:16]


def _method(agent):
    """What the next author inherits: how to choose and brief, and optionally how to measure experience."""
    return agent["revise"], agent.get("study")


def _method_id(guide, study):
    return evolution.digest([guide, study] if study else guide)[:16]


def _measure(study, learner, generation):
    """Totals of a model-written study over practice workflows. None if it does not finish on every one.

    The practice deck is separate from selection and audit, and no site row takes part.
    """
    try:
        program, learned, totals = Program(study, "study"), Program(learner, "learn"), None
        for family, case, exam in deck("study", generation):
            if family == "conflict":
                continue
            atoms, _, _, positive, negative = _encode(case)
            proposed, _ = propose(case, learned)
            rule = Rule.from_dict(dict(proposed[0], id="practice")) if proposed else None
            missed, stopped = [], []
            for view, expected in exam:
                if expected:
                    row = evolution._features(view, "server") | {("method", view["method"])}
                    (stopped if rule and rule.matches(view) else missed).append(
                        sum(1 << i for i, atom in enumerate(atoms) if atom in row))
            result = program.run(positive, negative, missed, stopped).value
            if totals is not None and len(totals) != len(result):
                return None
            totals = [a + b for a, b in zip(totals or [0] * len(result), result)]
        return totals
    except Invalid:
        return None


def _author(provider, archive, guide, history, feedback, stalled, *, matched_parent=None, study=None, generation=0):
    """The prior meta-program chooses both a parent and an unconstrained research brief."""
    parent, brief = Program(guide, "revise").run(history).value
    if matched_parent is not None:
        # In a controlled trial isolate the revised instruction from parent choice.
        if type(matched_parent) is not int or not 0 <= matched_parent < len(archive):
            raise Invalid("invalid matched parent")
        parent = matched_parent
    # A fresh diagnostic trace comes only from the synthetic curriculum.
    # The observed site and both evaluation panels stay outside this call.
    weakest = max(range(len(FAMILIES)), key=lambda i: history[parent][3 + i])
    example, _ = _task(FAMILIES[weakest], "diagnostic")
    _, _, _, positive, negative = _encode(example)
    trace = []
    if stalled:
        # Collect disagreement on a separate public diagnostic problem.
        # Neither the selection panel nor the final exam is sent to the author.
        for source in archive[:3]:
            try:
                trial = Program(source["learn"], "learn").run(positive, negative)
                trace.append({"returns": trial.value, "steps": trial.steps})
            except Invalid:
                trace.append({"error": "invalid calculation or budget exceeded"})
    user = {"parent": archive[parent], "researcher": guide, "instruction": brief, "history": history,
            "feedback": feedback,
            "diagnostic": {"family": FAMILIES[weakest], "denied": positive, "normal": negative},
            "earlier_attempts": trace, "rounds_without_improvement": stalled,
            "domains": "Easy uses multiple disjoint clauses. Context adds incidental columns. Overlap has "
                       "shared prerequisites. Transfer includes incidental binary facts with no clean pair. "
                       "Features unseen at training can differ at test. Direct near-misses are available. "
                       "When stuck, reason about alternate ways of recovering necessary features instead of "
                       "copying the parent. Avoid expensive loops over unused bits. Minimize operations. "
                       "The task is to learn concise positive rules, not to memorize task IDs."}
    if study:
        user["study"] = {"source": study, "totals": _measure(study, archive[parent]["learn"], generation)}
    if stalled >= 2:
        user["restart"] = ("Start from a blank implementation. The last several rounds have not advanced. "
                           "A pairwise intersection is often contaminated by a third, irrelevant fact and "
                           "will miss an entire approval type. Examine contrasts of a denied row against "
                           "its nearest normal rows before grouping. Infer why a required condition is "
                           "necessary. Reuse only ideas that survive this test. Write simple new code "
                           "for both the task and the research method. Do not resubmit the same approach.")
    diagnostic = feedback.get("arena", {}).get("original", {})
    unresolved = isinstance(diagnostic, dict) and diagnostic.get("hits", 0) < diagnostic.get("positive", 0)
    if not unresolved and not any(history[0][3:7]) and history[0][0] > 0:
        user["goal"] = ("The current task code already solves the whole public panel. Preserve its results, "
                        "including the three-row intersections needed for transfer. Seek a substantial reduction "
                        "of interpreter work by changing the algorithm. A speed win requires 10 percent fewer "
                        "steps with all hits preserved. Avoid copying the parent. Use prior failed predictions "
                        "to decide which invariant to keep. Find work whose result is already certified by "
                        "the independent validator, or derive a cheaper mathematically equivalent test. "
                        "A fast result missing a single hit is a failure.")
    if "arena" in feedback:
        user["arena_goal"] = (
            "The arena also found workflows with simultaneous approvals and shared prerequisites. "
            "The diagnostic is a fictional training set. Learn from its original arrival order. "
            "The simulated teacher can sort rows by a weighted sum of bit count, singleton differences, "
            "and counts of normal and denied rows covering those differences. Your new learn function "
            "must generalize without that teacher, under changes of order, context and feature numbering. "
            "Preserve every previously correct decision. The hypothesis still refers to the fixed panels.")
    raw = provider.complete(SYSTEM, json.dumps(user, sort_keys=True), role="research", timeout=60)
    if not isinstance(raw, str) or len(raw) > 16000:
        raise Invalid("oversized reply")
    parsed = extract_json(raw)
    candidate = {k: parsed.get(k) for k in NAMES}
    Program(candidate["learn"], "learn")
    Program(candidate["revise"], "revise").run(history)
    # A study is optional: one that does not run is dropped without costing the author its other two programs.
    probe = parsed.get("study")
    if isinstance(probe, str) and _measure(probe, candidate["learn"], generation) is not None:
        candidate["study"] = probe
    return candidate, parent, parsed.get("hypothesis")


NAMES = ("learn", "revise")


def _preserves_contract(program, case, protected=()):
    """Use the same restricted learner and matcher as the live path. Never return examples to a writer."""
    try:
        proposed, _ = propose(case, program)
    except Invalid:
        return False
    if not proposed:
        return False
    rule = Rule.from_dict(dict(proposed[0], id="retention"))
    return (all(rule.matches(row) for row in case.deny) and not any(rule.matches(row) for row in case.allow)
            and not any(rule.matches(row) for row in protected))


def _contract_gaps(contracts, contrasts=None):
    """Report unmet evidence needs after retrieval. Keep these local to the site."""
    gaps = {"conflict": 0, "missing_contrasts": 0, "unencodable": 0}
    for case in contracts:
        if case.surface != "server":
            continue
        case = evolution.with_contrasts(case, (contrasts or {}).get(case.anchor, []))
        try:
            _, _, _, positive, negative = _encode(case)
            reason = _evidence_gap(positive, negative)
        except Invalid:
            reason = "unencodable"
        if reason:
            gaps[reason] += 1
    return gaps


def _retention(previous, source, contracts, *, contrasts=None):
    """Replay at most four old decks. Include a past promotion even after several uneventful rounds."""
    panels = []
    history = previous.get("history", [])
    recent = [record for record in history if "audit_panel" in record]
    chosen = recent[:3]
    earlier = next((r for r in recent[3:] if r["learner_promoted"]), None)
    if earlier:
        chosen.append(earlier)
    for record in chosen:
        tasks = _panel("audit", record["generation"], record.get("arena_panel", False))
        if record["audit_panel"] == evolution.digest([t[1].anchor for t in tasks]):
            panels.append(tasks)
    if len(panels) < 4 and any("qualification" in r for r in history):
        panels.append(deck("bootstrap", 0))
    program = Program(source, "learn")
    solved = []
    for case in contracts:
        if case.surface != "server":
            continue
        protected = (contrasts or {}).get(case.anchor, [])
        with_history = evolution.with_contrasts(case, protected)
        variants = [case] if with_history is case else [case, with_history]
        # Count a contract only once, even if both versions need protection.
        passed = [v for v in variants if _preserves_contract(program, v, protected)]
        if passed:
            solved.append((passed, protected))
    return [(tasks, grade(source, tasks)) for tasks in panels], solved


def _retest(source, panels, solved):
    """Compare individual decisions on the same panel. Extra hits cannot compensate for a forgotten case."""
    program = Program(source, "learn")
    lost = harm = invalid = 0
    for tasks, baseline in panels:
        candidate = grade(source, tasks)
        lost += len(baseline.hits - candidate.hits)
        harm += candidate.harm
        invalid += candidate.invalid
    return {"lost": lost, "harm": harm, "invalid": invalid,
            "lost_contracts": sum(any(not _preserves_contract(program, case, protected) for case in variants)
                                  for variants, protected in solved)}


def _enterprise(source, seed):
    from ..control import arena
    decisions = []
    learner = evolution.digest(source)[:16], Program(source, "learn")
    arena.evaluate(seed, learner=learner, decisions=decisions)
    return decisions


def _enterprise_losses(before, after):
    if not before or len(before) != len(after):
        return 1
    losses = 0
    for (normal, detected, stops), (clean, signal, current) in zip(before, after):
        if normal != clean or len(stops) != len(current):
            return 1
        if normal:
            losses += int(any(current) or (signal and not detected))
        else:
            losses += int((detected and not signal) or any(a and not b for a, b in zip(stops, current)))
    return losses


def _comparison(control, records, tested, *, baseline_ready=True):
    """Describe audit differences after retention, independent of the published winner."""
    summary = {records[i]["role"]: grade.change_from(control) for i, (_, grade) in tested.items()}
    if not baseline_ready or len(records) != 2 or set(tested) != {0, 1} or control.invalid or control.harm:
        status = "incomplete"
    elif records[0]["parent"] != records[1]["parent"]:
        status = "different_parent"
    elif not records[0].get("provider") or records[0]["provider"] != records[1].get("provider"):
        status = "unmatched_provider"
    elif any(r.get("attempts", 1) != 1 for r in records):
        status = "unmatched_attempts"
    else:
        status = "matched"
        summary["versus_current"] = tested[1][1].change_from(tested[0][1])
    # Beating a weaker sibling may just recover hits the incumbent already had.
    gain = (status == "matched" and summary["challenger"]["kind"] == "coverage"
            and summary["versus_current"]["kind"] == "coverage")
    return {"status": status, "audit_gain_over_both": gain, **summary}


def generation(previous, provider, *, pressure=None, blocked=(), contracts=(), focus=None, registry=None,
               require_forecast=False):
    """A researcher earns publication by improving the next child on an independent panel."""
    last = previous if valid(previous) else {}
    n = last.get("generation", 0) + 1
    inherited = last.get("champion", SEED)
    rollback = bool(previous and not last) or evolution.digest(inherited["learn"])[:16] in blocked
    champion = SEED if rollback else inherited
    guide = SEED_REVISE if rollback else last.get("researcher", SEED_REVISE)
    study = None if rollback else last.get("researcher_study")
    pending = None if rollback else last.get("challenger")
    pending_study = None if rollback else last.get("challenger_study")
    diagnostic = practice = None
    if registry is not None:
        from . import arena_league, hypotheses
        checkpoint = registry.store.get(arena_league.KEY)
        diagnostic = arena_league.feedback(checkpoint, champion["learn"])
        if diagnostic:
            practice = checkpoint
    selection = _panel("selection", n, practice)
    audit = _panel("audit", n, practice)
    before = grade(champion["learn"], selection)
    control = grade(champion["learn"], audit)
    baseline_failed = bool(before.invalid or before.harm or control.invalid or control.harm)
    if baseline_failed and practice:
        # A failure on a new experiment alone must not displace a qualified
        # incumbent. Keep the failure visible and deny promotion this round.
        original = [grade(champion["learn"], deck(phase, n)) for phase in ("selection", "audit")]
        baseline_failed = any(g.invalid or g.harm for g in original)
    if baseline_failed:
        rollback = True
        champion, guide, pending = SEED, SEED_REVISE, None
        study = pending_study = None
        before, control = grade(SEED_LEARN, selection), grade(SEED_LEARN, audit)
        if practice:
            diagnostic = arena_league.feedback(practice, SEED_LEARN)
    baseline_ready = not (before.invalid or before.harm or control.invalid or control.harm)
    history = [before.row()]
    archive = [champion]
    for entry in ([] if rollback else last.get("archive", [])):
        if len(archive) >= 5:
            break
        if entry["agent"] != champion and evolution.digest(entry["agent"]["learn"])[:16] not in blocked:
            # An older problem set can have a different denominator. Regrade
            # every eligible parent on this round's identical selection tasks.
            fresh = grade(entry["agent"]["learn"], selection)
            if not fresh.invalid and not fresh.harm:
                archive.append(entry["agent"])
                history.append(fresh.row(n - entry["generation"]))
    researchers = [(guide, study)]
    if pending and (pending, pending_study) != (guide, study):
        researchers.append((pending, pending_study))
    # Synthetic performance only. Site inputs, asset names and incident
    # narratives never enter the prompt. Coarse feedback has a fixed schema.
    feedback = {k: min(100, int((pressure or {}).get(k, 0))) for k in
                ("false_positive_failed", "restricted_failed", "rule_failed", "update_failed", "recovery_failed")}
    if focus in ("precision", "coverage", "transfer"):
        feedback["research_focus"] = focus
    references = []
    if registry is not None:
        feedback["experience"] = hypotheses.experience(registry, references)
        from .. import waf_policy
        if reviewed := waf_policy.experience(registry):
            feedback["operator_reviewed_http_disagreements"] = reviewed
        if diagnostic:
            feedback["arena"] = diagnostic
    # In arena trials alternate who nominates the common parent. The two
    # instructions still come from independently executed research programs.
    matched_parent = None
    if practice and len(researchers) == 2:
        try:
            matched_parent = Program(researchers[n % 2][0], "revise").run(history).value[0]
        except Invalid:
            pass  # The invalid researcher gets an explicit failed receipt below.
    records, proposals = [], []
    stalled = next((i for i, old in enumerate(last.get("history", [])) if old["learner_promoted"]),
                   len(last.get("history", [])))
    for i, (source, probe) in enumerate(researchers):
        receipt = {"role": "current" if i == 0 else "challenger", "researcher": _method_id(source, probe)}
        records.append(receipt)
        try:
            attempts = getattr(provider, "attempts", None)
            start = len(attempts) if isinstance(attempts, list) else None
            candidate, index, prediction = _author(provider, archive, source, history, feedback, stalled,
                                                   matched_parent=matched_parent, study=probe, generation=n)
            if start is not None:
                receipt["attempts"] = len(attempts) - start
            if hasattr(provider, "name"):
                receipt["provider"] = provider.name
            token = identifier(candidate)
            if evolution.digest(candidate["learn"])[:16] in blocked:
                raise Invalid("revoked")
            receipt.update(parent=identifier(archive[index]), child=token)
            if registry is not None and prediction is not None:
                receipt["hypothesis"] = hypotheses.register(
                    registry, prediction=prediction, baseline=champion["learn"], candidate=candidate["learn"],
                    generation=n, basis={"history": history, "feedback": feedback, "references": references},
                    parent=receipt["parent"],
                    researcher=receipt["researcher"])
            elif registry is not None:
                # Historical replays may lack forecasts. Live research requires one.
                receipt["forecast_missing"] = True
                if require_forecast:
                    raise Invalid("missing hypothesis")
            outcome = grade(candidate["learn"], selection)
            receipt["selection"] = outcome.row()
            if outcome.invalid or outcome.harm:
                receipt["result"] = "invalid_program"
                continue
            entry = {"agent": candidate, "score": outcome.row(), "generation": n, "parent": receipt["parent"],
                     "author": receipt["researcher"]}
            proposals.append((i, entry, outcome))
            receipt["result"] = "valid"
        except (Invalid, ProviderError, TypeError, ValueError, KeyError, OSError, RecursionError) as exc:
            receipt["result"] = "invalid_program" if isinstance(exc, Invalid) else "unavailable"
    # Freeze both children before either sees the audit. A missing child
    # cannot confer a win on its rival's improvement procedure.
    tested = {}
    best = None
    contrasts = evolution._contrasts(registry, contracts) if registry is not None and contracts else {}
    panels, solved = _retention(last, champion["learn"], contracts, contrasts=contrasts) if proposals else ([], [])
    enterprise = _enterprise(champion["learn"], n) if proposals else []
    for i, entry, score in proposals:
        measured = grade(entry["agent"]["learn"], audit)
        records[i]["audit"] = measured.row()
        if measured.invalid or measured.harm:
            records[i]["result"] = "failed_audit"
            continue
        replay = _retest(entry["agent"]["learn"], panels, solved)
        replay["enterprise_losses"] = _enterprise_losses(enterprise, _enterprise(entry["agent"]["learn"], n))
        if practice:
            league = arena_league.retention(practice, champion["learn"], entry["agent"]["learn"], n)
            records[i]["arena"] = league
            replay["arena_losses"] = league["lost"] + league["invalid"] + league["harm"]
        records[i]["retention"] = replay
        if any(replay.values()):
            records[i]["result"] = "regression"
            continue
        tested[i] = (entry, measured)
        if (baseline_ready and score.beats(before) and measured.beats(control)
                and (best is None or measured.beats(tested[best][1]))):
            best = i
    comparison = _comparison(control, records, tested, baseline_ready=baseline_ready)
    promoted = best is not None
    evolved = best == 1 and comparison["status"] == "matched" and tested[1][1].beats(tested[0][1])
    if evolved:
        guide, study = researchers[1]
    if promoted:
        champion = tested[best][0]["agent"]
    # A new guide must write a child on a later round before it can replace
    # the current procedure. Keep useful non-winning programs as parents.
    pool = [e for e, _ in tested.values()]
    pool.sort(key=lambda e: (-e["score"][0], e["score"][7]))
    challenger, rival_study = next((_method(e["agent"]) for e in pool if _method(e["agent"]) != (guide, study)),
                                   (None, None))
    if not challenger and not tested:
        challenger, rival_study = pending, pending_study
    saved = {}
    for entry in pool + ([] if rollback else last.get("archive", [])):
        saved.setdefault(identifier(entry["agent"]), entry)
    record = {"generation": n, "before": control.row(), "old": identifier(archive[0]),
              "active": identifier(champion), "learner_promoted": promoted, "researcher_promoted": evolved,
              "researcher": _method_id(guide, study), "rollback": rollback, "children": records,
              "selection_panel": evolution.digest([t[1].anchor for t in selection]),
              "audit_panel": evolution.digest([t[1].anchor for t in audit])}
    if practice:
        record["arena_panel"] = True
    record["retention"] = {"decks": len(panels), "hits": sum(len(g.hits) for _, g in panels),
                           "enterprise_episodes": len(enterprise), "comparison": comparison,
                           "solved_contracts": len(solved), "contract_gaps": _contract_gaps(contracts, contrasts),
                           "rejected": sum(child["result"] == "regression" for child in records)}
    state = {"generation": n, "version": VERSION, "champion": champion, "researcher": guide,
             "challenger": challenger, "archive": list(saved.values())[:MAX_ARCHIVE],
             "history": ([record] + last.get("history", []))[:16]}
    # Written only when present, so a state without a study stays identical to earlier releases.
    state.update({k: v for k, v in (("researcher_study", study), ("challenger_study", rival_study)) if v})
    state["stamp"] = _seal(state)
    return state, record


@lru_cache(maxsize=1)
def bootstrap():
    """Requalify the reviewed, model-authored starting point once per process."""
    try:
        raw = json.loads(Path(__file__).with_name("initial_agent.json").read_text(encoding="utf-8"))
        agent = {key: "".join(raw[key]) for key in NAMES}
        if evolution.digest(raw) != "b25cf73351c28c3b012005776035f68f54e47ee7b9968ef37b6f134d06a63f37":
            return {}
        scores = [grade(agent["learn"], deck("bootstrap", n)) for n in range(3)]
        if any(s.invalid or s.harm or any(s.misses) for s in scores):
            return {}
        researcher = "".join(raw["researcher"])
        for guide in (researcher, agent["revise"]):
            Program(guide, "revise").run([scores[0].row()])
        receipt = {"generation": 0, "active": identifier(agent), "provider": raw["model"],
                   "qualification": [s.row() for s in scores], "learner_promoted": True,
                   "researcher": evolution.digest(researcher)[:16], "researcher_promoted": True}
        state = {"version": VERSION, "generation": 0, "champion": agent, "researcher": researcher,
                 "challenger": agent["revise"], "history": [receipt], "archive": []}
        state["stamp"] = _seal(state)
        return state
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return {}


def installed(engine):
    saved = engine.store.get("hyper")
    return bootstrap() if saved is None else saved


def current(engine):
    """A source or publication change invalidates reuse. Only a stored, evaluated child can run."""
    from . import hypotheses
    saved = installed(engine)
    if not valid(saved) or saved.get("champion") == SEED:
        return None
    champion = saved["champion"]
    code_id = evolution.digest(champion["learn"])[:16]
    if code_id in hypotheses.withdrawn(engine.store):
        return None
    if not saved.get("history") or saved["history"][0].get("active") != identifier(champion):
        return None
    try:
        return code_id, Program(champion["learn"], "learn")
    except Invalid:
        return None


def train(engine, provider, *, require_forecast=False):
    """Called only by the research worker, never by an incident, feed or synchronous guard."""
    from .. import dreaming, memory, outcomes
    from . import hypotheses

    previous = installed(engine)
    focus = None
    if dreaming.enabled(engine) and engine.config.get("dreaming", {}).get("share_research_focus") is True:
        focus = dreaming.advice(engine).get("topic")
    state, record = generation(previous, provider, pressure=outcomes.experience(engine),
                               contracts=evolution.contracts(engine), focus=focus,
                               blocked=hypotheses.withdrawn(engine.store), registry=engine,
                               require_forecast=require_forecast)
    record["provider"] = provider.name
    if isinstance(getattr(provider, "attempts", None), list):
        record["attempts"] = provider.attempts[:]
    state["stamp"] = _seal(state)
    with engine.store.atomic():
        # Two concurrent workers must not overwrite a later study.
        if previous != installed(engine):
            return {"skipped": "another generation was published"}
        engine.store.put("hyper", state)
        engine.store.put("hyper_last", record)
        # Persist scorecards beyond the working archive. Never copy model text,
        # provider configuration or examples into the cross-run index.
        for child in record["children"]:
            metrics = {k: child[k] for k in ("role", "researcher", "parent", "child", "selection", "audit", "retention",
                                             "hypothesis", "forecast_missing", "arena")
                       if k in child}
            memory.record(engine, "research", child.get("child", child["researcher"]), child["result"],
                          generation=record["generation"], active=record["active"], previous=record["old"],
                          memory_focus=focus, audit_panel=record["audit_panel"], selection_panel=record["selection_panel"],
                          promoted=record["learner_promoted"] and child.get("child") == record["active"],
                          comparison=record["retention"]["comparison"], contract_gaps=record["retention"]["contract_gaps"],
                          researcher_promoted=record["researcher_promoted"], rollback=record["rollback"], **metrics)
    if any("hypothesis" in child for child in record["children"]):
        hypotheses.run(engine)
    return record
