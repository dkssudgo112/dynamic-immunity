"""Advisory ranking of already grouped security cases. No credentials or enforcement.

Features are computed once per distinct typed component, never once per
evidence row. Only integer tuples reach the restricted research interpreter.
"""

from __future__ import annotations

import ast
import math
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import sha256
from itertools import groupby

from ..immune.program import Program
from .model import require

PERIOD = 900
MAX_CASES = 300_000
MAX_COMPONENTS = 1_000_000
MAX_CASE_TERMS = 8192
MAX_ROWS = 1_000_000
MAX_OBS = 4_000_000
MAX_TAGS = 128

FIELDS = (
    "is_technique",
    "frequency",
    "frequency_with_cap",
    "df_log2_plus_one",
    "idf_milli",
    "known",
    "local_df",
    "local_cases",
    "local_share_per_thousand",
    "local_idf_milli",
    "alert_count",
    "technique_mentions",
    "all_mentions",
    "capped_mentions",
    "different_detectors",
    "different_techniques",
    "most_repeated",
    "alerts_with_techniques",
    "avg_history_length_x100",
    "bm25_milli",
    "capped_bm25_milli",
    "tfidf_milli",
    "alerts_in_first_slice",
    "duration_minutes",
    "distinct_capped_techniques",
    "mean_history_mentions_when_present_x100",
)
CONTROLS = ("volume", "breadth", "tfidf", "bm25", "capped", "local")


@dataclass
class Case:
    first: int
    last: int
    batches: Counter = field(default_factory=Counter)
    terms: Counter = field(default_factory=Counter)
    alerts: int = 0
    first_slice: int = 0

    def add(self, t, detector, tags):
        require(self.first <= self.last <= t and len(tags) <= MAX_TAGS)
        self.last = t
        self.alerts += 1
        self.first_slice += int(t // PERIOD == self.first // PERIOD)
        self.batches[detector, tags] += 1
        self.terms[detector] += 1
        self.terms.update(tags)
        require(len(self.terms) <= MAX_CASE_TERMS)


class History:
    """Incremental document frequencies. Repeated observations count once per case."""

    def __init__(self):
        self.cases = {}
        self.df = Counter()
        self.freq = Counter()
        self.length = 0

    def observe(self, key, detector, tags):
        seen = self.cases.setdefault(key, set())
        for term in (detector, *tags):
            self.length += 1
            self.freq[term] += 1
            if term not in seen:
                self.df[term] += 1
                seen.add(term)
        require(
            len(self.cases) <= MAX_CASES
            and len(self.df) <= MAX_COMPONENTS
            and self.length <= MAX_OBS
        )

    def idf(self, k):
        n = self.df[k]
        return info(len(self.cases), n) if n else 0


@lru_cache(maxsize=32000)
def info(total, n):
    return round(1000 * math.log((total + 1) / (n + 1)))


def components(case, base, local, *, known_locally):
    """Input keys are (0, detector alias) and (1, technique alias)."""
    n = len(base.cases)
    m = len(local.cases) - int(known_locally)
    require(m >= 0)
    clipped = Counter()
    with_tags = 0
    for (det, tags), count in case.batches.items():
        clipped[det] += count
        with_tags += count * int(bool(tags))
        for k in sorted(tags, key=lambda x: (-base.idf(x), x))[:3]:
            clipped[k] += count
    length = sum(case.terms.values())
    short = sum(clipped.values())
    top = max(case.terms.values())
    signal_count = sum(k[0] == 0 for k in case.terms)
    technique_count = len(case.terms) - signal_count
    kept = len(clipped) - signal_count
    avg = 100 * base.length // max(1, n)
    for key, f in sorted(case.terms.items()):
        used = clipped[key]
        h = base.df[key]
        rarity = base.idf(key)
        earlier = local.df[key] - int(known_locally)
        require(0 <= earlier <= m)

        # BM25 k1=2, b=1/2. Quantize IDF before using exact integer ratios.
        def weight(tf, size, rarity=rarity):
            return (3 * tf * rarity * base.length) // max(
                1, (tf + 1) * base.length + size * n
            )

        values = (
            key[0],
            f,
            used,
            h.bit_length(),
            rarity,
            int(h > 0),
            earlier,
            m,
            earlier * 1000 // max(1, m),
            info(m, earlier),
            case.alerts,
            length - case.alerts,
            length,
            short,
            signal_count,
            technique_count,
            top,
            with_tags,
            avg,
            weight(f, length),
            weight(used, short),
            min(1_000_000, f * rarity),
            case.first_slice,
            (case.last - case.first) // 60,
            kept,
            100 * base.freq[key] // max(1, h),
        )
        require(len(values) == len(FIELDS) and min(values) >= 0)
        yield key, tuple(min(1_000_000, v) for v in values)


FIELD_COUNT = len(FIELDS)


def compile_score(text, kind="rank", *, width=FIELD_COUNT):
    """Restrict generated code to the small arithmetic subset supported by both scorers."""
    require(type(width) is int and 1 <= width <= 64)
    require(
        type(text) is str
        and text.isascii()
        and len(text) <= 1800
        and "#" not in text
        and kind in ("rank", "observe")
    )
    program = Program(text, kind)
    tree = ast.parse(text)
    used = set()
    permitted = (
        ast.FunctionDef,
        ast.arguments,
        ast.arg,
        ast.Assign,
        ast.Name,
        ast.Load,
        ast.Store,
        ast.Return,
        ast.If,
        ast.List,
        ast.Constant,
        ast.UnaryOp,
        ast.USub,
        ast.BinOp,
        ast.Add,
        ast.Sub,
        ast.Mult,
        ast.FloorDiv,
        ast.BoolOp,
        ast.And,
        ast.Or,
        ast.Compare,
        ast.Eq,
        ast.NotEq,
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.Call,
        ast.Subscript,
    )
    for parent in ast.walk(tree.body[0]):
        require(isinstance(parent, permitted))
        if isinstance(parent, ast.Assign):
            require(
                len(parent.targets) == 1
                and isinstance(parent.targets[0], ast.Name)
                and parent.targets[0].id != "counts"
            )
        if isinstance(parent, ast.Constant):
            require(type(parent.value) is int)
        if isinstance(parent, ast.Compare):
            require(len(parent.ops) == 1)
        if isinstance(parent, ast.Call):
            require(
                isinstance(parent.func, ast.Name)
                and parent.func.id in ("min", "max", "abs")
            )
        if isinstance(parent, ast.Return):
            require(isinstance(parent.value, ast.List) and len(parent.value.elts) == 1)
        if isinstance(parent, ast.Subscript):
            require(
                isinstance(parent.value, ast.Name)
                and parent.value.id == "counts"
                and isinstance(parent.ctx, ast.Load)
            )
            require(
                isinstance(parent.slice, ast.Constant)
                and type(parent.slice.value) is int
                and 0 <= parent.slice.value < width
            )
            used.add(parent.slice.value)
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, ast.Name) and child.id == "counts":
                require(isinstance(parent, ast.Subscript) and parent.value is child)
    require(used)
    columns = tuple(sorted(used))

    @lru_cache(maxsize=32000)
    def run(values):
        full = [0] * width
        for j, v in zip(columns, values, strict=True):
            full[j] = v
        out = program.run(full, fuel=1400).value
        require(
            len(out) == 1
            and type(out[0]) is int
            and 0 <= out[0] <= (4 if kind == "observe" else 1_000_000)
        )
        return out[0]

    def score(row):
        require(
            len(row) == width
            and all(type(v) is int and 0 <= v <= 1_000_000 for v in row)
        )
        return run(tuple(row[j] for j in columns))

    for v in (0, 1, 1000, 1_000_000):
        score((v,) * width)
    return score


def baseline(name):
    if name == "volume":
        return lambda v: v[1] if not v[0] else 0
    if name == "breadth":
        return lambda v: 1
    if name == "local":
        return lambda v: v[9] if v[2] else 0
    index = {"tfidf": 21, "bm25": 19, "capped": 20}[name]
    return lambda v: v[index]


def scores(rows, fn):
    return sum(fn(features) for _, features in rows)


def tie(identity):
    return sha256(("incident-priority-v1/" + identity).encode("ascii")).digest()


def snapshots(reference, events):
    """Chronological streams. Yield newly opened cases at the first closed quarter, then the final snapshot.

    Reference rows have a separate namespace. At time t, only reference events
    before the current quarter have influenced IDF. Local cases are updated
    together after every first-slice score is materialized.
    """
    history = History()
    tenants = {}
    groups = iter(reference)
    upcoming = next(groups, None)
    last = -1
    for step, batch in groupby(events, lambda e: e[0] // PERIOD):
        require(step > last)
        last = step
        while upcoming is not None and upcoming[0] // PERIOD < step:
            _, _, key, det, tags = upcoming
            history.observe(key, det, tags)
            upcoming = next(groups, None)
        fresh = []
        pending = []
        for t, org, key, det, tags in batch:
            if org not in tenants:
                tenants[org] = (History(), {})
            local, cases = tenants[org]
            if key not in cases:
                cases[key] = Case(t, t)
                fresh.append((org, key))
            cases[key].add(t, det, tags)
            pending.append((org, key, det, tags))
        for org, key in fresh:
            local, cases = tenants[org]
            yield (
                "opening",
                org,
                key,
                step,
                tuple(components(cases[key], history, local, known_locally=False)),
            )
        for org, key, det, tags in pending:
            tenants[org][0].observe(key, det, tags)
    require(tenants)
    while upcoming is not None:
        _, _, key, det, tags = upcoming
        history.observe(key, det, tags)
        upcoming = next(groups, None)
    for org, (local, cases) in sorted(tenants.items()):
        for key, case in sorted(cases.items()):
            yield (
                "full",
                org,
                key,
                case.first // PERIOD,
                tuple(components(case, history, local, known_locally=True)),
            )
