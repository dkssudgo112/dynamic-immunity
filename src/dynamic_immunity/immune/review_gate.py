"""Learn when to withhold a proposed additional alert, never an incumbent one."""
from __future__ import annotations

from functools import lru_cache

from ..control.observation import FIELDS, TRACE_FIELDS, VOTE_FIELDS
from . import observer_model as model
from .program import Program, check

INPUTS = VOTE_FIELDS + TRACE_FIELDS
METRICS = ("fit_kept", "mixed_kept", "dev_gain", "dev_categories", "dev_unseen",
           "dev_outside_largest", "past_false", "unreviewed_repeat", "unreviewed_first",
           "review_effect", "time_effect", "shape_repeat_gain")


class Confirmation:
    """The judgement on this row and the evaluator's follow-up bit are never inputs."""

    def __init__(self, code):
        check(type(code) is str and 0 < len(code) <= 1600 and "#" not in code)
        program = Program(code, "observe")

        @lru_cache(maxsize=4096)
        def decide(x):
            check(len(x) == len(INPUTS) and all(type(v) is int and 0 <= v <= 255 for v in x))
            result = program.run(x, fuel=model.FUEL).value
            check(len(result) == 1 and result[0] in (0, 1))
            return result[0]

        self.decide = decide
        self.code = code
        for n in (0, 255):
            decide((n,) * len(INPUTS))

    def __call__(self, x, *, reviews=True, ages=True):
        check(len(x) == model.WITH_TRACE)
        votes = x[len(FIELDS):model.WITH_REVIEWS] if reviews else (0,) * len(VOTE_FIELDS)
        times = x[model.WITH_FOLLOWUP:] if ages else (0,) * len(TRACE_FIELDS)
        return self.decide((*votes, *times))


def ranker(code):
    check(type(code) is str and 0 < len(code) <= 1600 and "#" not in code)
    program = Program(code, "rank")

    def rank(values):
        return program.run(tuple(min(v, 255) for v in values), fuel=model.FUEL).value[0]

    for n in (0, 255):
        rank((n,) * len(METRICS))
    return rank


def _repeat(x):
    # First strictly earlier event of this same shape. A censored age still
    # records a repeat. Zero means there was no such event in the horizon.
    return x[model.WITH_FOLLOWUP + len(TRACE_FIELDS) // 2] > 0


def audit(rule, rows, before, after):
    """Measure vetoes on independent additions, separately from incumbent losses."""
    from .observation_trace import detector

    original = dict(rule)
    confirm = Confirmation(original.pop("confirm"))
    match = detector(original)
    cut = rule["cut"]
    report = {key: {"incident": 0, "normal": 0}
              for key in ("withheld", "only_with_reviews", "only_without_reviews")}
    for row, old, new in zip(rows, before, after, strict=True):
        if old[0] >= cut:
            check(new[0] >= cut)
            continue
        x = row[-1]
        if not match(x):
            check(new[0] < cut)
            continue
        check(row[3] in (0, 1))
        label = "incident" if row[3] else "normal"
        kept = confirm(x)
        check(kept == (new[0] >= cut))
        if not kept:
            report["withheld"][label] += 1
        if kept != confirm(x, reviews=False):
            report["only_with_reviews" if kept else "only_without_reviews"][label] += 1
    # A better total cannot compensate for dropping an independently
    # confirmed incident covered by this very same unfiltered proposal.
    report["passed"] = not report["withheld"]["incident"]
    return report


class Study:
    """Compare confirmations on the same frozen additions and earlier snapshots.

    History, when provided by an offline evaluator, contains only snapshots
    and completed prior judgements or None. Absence of review is not a label.
    No history or ranking function is needed when applying an accepted rule.
    """

    def __init__(self, rules, fit, dev, before, *, history=()):
        from . import observation_trace as trace

        check(1 <= len(rules) <= trace.MAX_RULES)
        check(all("maximum" in r.get("window", {}) and "context" in r and "confirm" not in r
                  and r["cells"] == [1] and r["cut"] == rules[0]["cut"] for r in rules))
        self.rules = rules
        self.fit = fit
        self.known = {r[1] for r in fit}
        self.normal = {r[-1][:model.WITH_REVIEWS] for r in fit if not r[3]}
        ops = [trace.detector(r) for r in rules]
        self.training = [[r for r in fit if op(r[-1])] for op in ops]
        check(all(all(r[3] for r in group) for group in self.training))
        self.development = [[] for _ in ops]
        for row, old in zip(dev, before, strict=True):
            if old[0] < rules[0]["cut"]:
                for group, op in zip(self.development, ops, strict=True):
                    if op(row[-1]):
                        group.append(row)
                        break
        self.history = []
        for y, x in history:
            check(y is None or (type(y) is int and y in (0, 1)))
            if any(op(x) for op in ops):
                self.history.append((y, x))

    def assess(self, source):
        from .observation_trace import outside_support

        confirm = Confirmation(source)
        fit_hits, mixed, lost = set(), set(), set()
        hits, fresh, repeated, categories = set(), set(), set(), {}
        supported = True
        examples = []
        for rule, group, additions in zip(self.rules, self.training, self.development, strict=True):
            supported = supported and outside_support(self.fit, dict(rule, confirm=source))["passed"]
            for who, _, _, _, _, x in group:
                examples.append(x)
                kept = confirm(x)
                if kept:
                    fit_hits.add(who)
                if x[:model.WITH_REVIEWS] in self.normal:
                    (mixed if kept else lost).add(who)
            current, contexts = set(), set()
            for who, category, _, y, _, x in additions:
                examples.append(x)
                if not confirm(x):
                    continue
                if not y:
                    supported = False
                    continue
                current.add(who)
                hits.add(who)
                contexts.add(category)
                categories.setdefault(category, set()).add(who)
                if category not in self.known:
                    fresh.add(who)
                if _repeat(x):
                    repeated.add(who)
            supported = supported and len(current) >= model.MIN_SUPPORT and len(contexts) >= 2
        false = unanswered = first = missed = 0
        for y, x in self.history:
            examples.append(x)
            kept = confirm(x)
            if y is None:
                if _repeat(x):
                    unanswered += kept
                else:
                    first += kept
            elif y:
                missed += 1 - kept
            else:
                false += kept
        review_effect = sum(confirm(x) != confirm(x, reviews=False) for x in examples)
        time_effect = sum(confirm(x) != confirm(x, ages=False) for x in examples)
        rest = len(hits) - max(map(len, categories.values()), default=0)
        metrics = (len(fit_hits), len(mixed), len(hits), len(categories), len(fresh), rest,
                   false, unanswered, first, review_effect, time_effect, len(repeated))
        return dict(values=dict(zip(METRICS, metrics, strict=True)), mixed_lost=len(lost), past_lost=missed,
                    supported=supported, eligible=bool(supported and not lost and not missed and not false
                                                       and review_effect and time_effect))

    def select(self, codes, ranking, feedback):
        """Keep all vetoes outside the model's ranking function. Zero abstains."""
        check(1 <= len(codes) <= 4 and len(set(codes)) == len(codes))
        rank = ranker(ranking)
        winner = None
        best = (0, 0, 0)
        feedback["comparisons"] = {}
        for i, code in enumerate(codes):
            report = self.assess(code)
            values = report["values"]
            priority = rank(tuple(values[k] for k in METRICS)) if report["eligible"] else 0
            feedback["comparisons"][str(i)] = dict(report, priority=priority)
            key = priority, values["dev_gain"], values["dev_categories"]
            if priority and key > best:
                best, winner = key, code
                feedback["selected"] = values
        return winner
