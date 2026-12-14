"""Bounded decisions for completed eight-hour account windows. No raw events or labels."""

from collections import defaultdict, deque
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from statistics import median_low

from .access_review import MAX_SHIFTS, AccessHistory, Rarity, read_records, tie
from .incident_priority import compile_score
from .model import HEX, exact, parse, require

FEATURES = (
    "remaining_daily_slots",
    "later_windows",
    "active_accounts",
    "tail_rank_1",
    "tail_rank_5",
    "tail_rank_10",
    "tail_rank_15",
    "tail_rank_20",
    "tail_rank_30",
    "median_past_tail10",
    "same_period_median_tail10",
    "past_median_absolute_deviation_tail10",
    "above_past_tail10",
    "above_same_period_tail10",
    "above_past_tail5",
    "above_past_tail20",
    "median_past_accounts",
    "same_period_median_accounts",
    "current_top20_previous_activity",
    "current_top20_new_origins",
    "current_top20_new_destinations",
    "current_top20_new_site_origins",
    "current_top20_failed_links",
    "current_top20_new_personal_routes",
    "prior_tails",
    "previous_quota",
)


def describe(order):
    require(order)
    center = order[len(order) // 2][0]
    scale = max(1, order[len(order) // 10][0] - center)
    normalized = tuple(
        min(1_000_000, max(0, 1000 * (x[0] - center) // scale)) for x in order[:200]
    )
    return normalized + (0,) * max(0, 30 - len(order))


def features(window, ordered, past, remaining, last):
    tail = describe(ordered)
    same = [r for r in past if r[0] % 3 == window % 3]

    def middle(column, group):
        return median_low([r[column] for r in group]) if group else 0

    pivot = middle(2, past)
    season = middle(2, same)

    def above(limit):
        return sum(x > limit for x in tail)

    top = ordered[:20]
    data = (
        remaining,
        2 - window % 3,
        len(ordered),
        *(tail[i - 1] for i in (1, 5, 10, 15, 20, 30)),
        pivot,
        season,
        median_low([abs(x[2] - pivot) for x in past]) if past else 0,
        above(pivot),
        above(season),
        above(middle(1, past)),
        above(middle(3, past)),
        middle(4, past),
        middle(4, same),
        *(sum(bool(x[3][i]) for x in top) for i in (6, 10, 11, 18, 5, 13)),
        len(past),
        last,
    )
    require(len(data) == len(FEATURES))
    return tuple(min(x, 1_000_000) for x in data), (
        window,
        tail[4],
        tail[9],
        tail[19],
        len(ordered),
    )


def pressure(v):
    demand = v[12]
    return (v[0] * demand) // max(1, demand + 10 * v[1])


def policy(code):
    return compile_score(code, width=len(FEATURES))


class Allocation:
    def __init__(self, fn):
        self.fn = fn
        self.history = deque()
        self.remaining = 0
        self.last = -1
        self.quota = 10

    def plan(self, t, ordered):
        require(type(t) is int and t > self.last and ordered)
        first = self.last < 0 or self.last // 3 != t // 3
        if first:
            self.remaining = 30 - 10 * (t % 3)
        elif self.last != t - 1:
            self.remaining = max(5, self.remaining - 10 * (t - self.last - 1))
        while self.history and self.history[0][0] < t - 21:
            self.history.popleft()
        v, record = features(t, ordered, self.history, self.remaining, self.quota)
        left = 2 - t % 3
        hi = min(20, self.remaining - 5 * left)
        lo = max(5, self.remaining - 20 * left)
        if len(self.history) < 6:
            requested = 10
        elif not left:
            requested = self.remaining
        else:
            requested = self.fn(v)
        require(type(requested) is int and requested >= 0 and 5 <= lo <= hi <= 20)
        quota = max(lo, min(hi, requested))
        self.last = t
        self.history.append(record)
        self.quota = quota
        self.remaining -= quota
        return quota, v


PIN = "a5f511c182581d72d3a4a0d9a191b6a6adba9c52c83180486310c5dacf498e38"


def algorithms():
    path = Path(__file__).with_name("access_allocation.json")
    with path.open("rb") as f:
        data = f.read(8193)
    raw = data.replace(b"\r\n", b"\n")
    require(len(data) <= 8192 and (raw == data or raw.replace(b"\n", b"\r\n") == data))
    require(sha256(raw).hexdigest() == PIN)
    codes = parse(raw, 8192)["proposals"]
    require(type(codes) is list and len(codes) == 2)
    return {
        "pressure": Allocation(pressure),
        **{f"ai_{i}": Allocation(policy(x)) for i, x in enumerate(codes, 1)},
    }


def _evaluate(path, shifts, choices, daily):
    # Marks are looked up only after the last selection is immutable. Absence
    # of an exercise mark is never counted as evidence of a false alarm.
    marks = defaultdict(set)
    with Path(path).open("rb") as f:
        n = 0
        while raw := f.readline(257):
            row = parse(raw, 256)
            exact(row, ("window", "actor"))
            t, who = row["window"], row["actor"]
            n += 1
            require(n <= 1_000_000 and type(t) is int and t in choices)
            require(type(who) is str and HEX.fullmatch(who) and who not in marks[t])
            marks[t].add(who)
    require(n > 0)
    names = tuple(shifts[0]["assigned"])
    summary = {k: {"reviewed": 0, "matched": 0, "gained": 0, "lost": 0} for k in names}
    eligible = 0
    for item in shifts:
        window = item["window"]
        labels = marks[window]
        picks = choices[window]
        matched = {
            key: labels.intersection(picks[: item["selected"][key]]) for key in names
        }
        item["marked"] = len(labels)
        item["matches"] = {key: len(v) for key, v in matched.items()}
        if daily[window // 3]["comparable"]:
            eligible += len(labels)
            for name, hit in matched.items():
                summary[name]["reviewed"] += item["selected"][name]
                summary[name]["matched"] += len(hit)
                summary[name]["gained"] += len(hit - matched["fixed"])
                summary[name]["lost"] += len(matched["fixed"] - hit)
    return {
        "total_marked": n,
        "marked_on_comparable_days": eligible,
        "comparable_days_only": summary,
    }


def compare(path, now, show=False, *, markers=None):
    hist, score = AccessHistory(), Rarity()
    methods = algorithms()
    shifts = []
    daily = {}
    choices = {}
    for w, records in groupby(read_records(path, now), key=lambda x: x[0]):
        require(not shifts or w - shifts[0]["window"] < MAX_SHIFTS)
        obs = hist.observe(w, (r[1] for r in records))
        rarity = score.score(w, obs)
        ranks = sorted(
            ((s, tie(w, k), k, obs[k]) for k, s in rarity.items()),
            key=lambda x: (-x[0], x[1]),
        )
        ready = any(r[6] > 0 for r in obs.values())
        decisions = {name: m.plan(w, ranks) for name, m in methods.items()}
        quotas = {"fixed": 10, **{k: v[0] for k, v in decisions.items()}}
        x = decisions["pressure"][1]
        if markers is not None:
            choices[w] = tuple(r[2] for r in ranks[:20])
        counts = {k: min(len(ranks), q) if ready else 0 for k, q in quotas.items()}
        item = {
            "window": w,
            "accounts": len(ranks),
            "state": "ready" if ready else "insufficient_history",
            "assigned": quotas,
            "selected": counts,
            "history_windows": x[24],
            "above_historical_top_ten": x[12] if x[24] >= 6 else None,
        }
        if show:
            item["references"] = {
                k: [r[2] for r in ranks[:n]] for k, n in counts.items()
            }
        shifts.append(item)
        day = daily.setdefault(
            w // 3, {"windows": 0, "selected": dict.fromkeys(counts, 0)}
        )
        day["windows"] += 1
        for k, v in counts.items():
            day["selected"][k] += v
            require(day["selected"][k] <= 30)
    require(shifts)
    for group in daily.values():
        group["comparable"] = group["windows"] == 3 and all(
            n == 30 for n in group["selected"].values()
        )
    result = {
        "mode": "offline_comparison",
        "comparison_only": True,
        "comparable_days": sum(x["comparable"] for x in daily.values()),
        "policy_changed": False,
        "uses_network": False,
        "shifts": shifts,
        "days": daily,
    }
    if markers is not None:
        result["evaluation"] = _evaluate(markers, shifts, choices, daily)
    return result
