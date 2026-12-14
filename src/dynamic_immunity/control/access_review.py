"""Offline access review. One row per pseudonymous account and completed eight-hour shift.

No live credentials, network, external model, policy updates, or untrusted Python execution.
The history is bounded in time and size. A shift is scored before it enters historical counts.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from functools import lru_cache
import hashlib
from itertools import groupby
from math import log2
from pathlib import Path

from .model import HEX, exact, parse, require
from ..immune.program import Program

LOOKBACK = 21
MAX_LINKS = 2_000_000
MAX_ROWS = 10_000_000
MAX_SHIFTS = 3 * 366
FIELDS = (
    "successes_bits", "failures", "origins", "destinations", "links", "failed_links",
    "past_shifts", "past_origins", "past_destinations", "past_max_links",
    "new_origins", "new_destinations", "new_routes", "new_personal_routes",
    "both_ends_new", "new_from_known_origin", "new_rare_destinations",
    "new_shared_destinations", "origins_new_to_site", "destinations_new_to_site",
    "max_peer_accounts_on_origin", "max_new_accounts_on_origin", "max_peer_destinations_on_origin",
    "max_new_destinations_from_origin", "max_accounts_on_destination", "max_new_accounts_on_destination",
    "rare_origins", "max_prior_accounts_on_origin", "prior_gap", "last_shift_links",
    "new_origins_with_new_routes", "largest_repeat_bits",
)
VOLUME = """def rank(counts):
    return [counts[0] + counts[1]]"""
NOVELTY = """def rank(counts):
    return [counts[10] + counts[11] + counts[12]]"""
PEER = """def rank(counts):
    known = min(1, counts[6])
    return [known * (4 * counts[10] + counts[11] + 2 * counts[16]) + counts[12]]"""
CONTROLS = {"volume": VOLUME, "novelty": NOVELTY, "peer": PEER}


def scorer(code):
    require(type(code) is str and len(code) <= 1800 and "#" not in code)
    program = Program(code, "rank")

    @lru_cache(maxsize=32768)
    def score(values):
        require(len(values) == len(FIELDS) and all(type(x) is int and 0 <= x <= 255 for x in values))
        return program.run(values, fuel=1800).value[0]

    for n in (0, 1, 255):
        score((n,) * len(FIELDS))
    return score


def tie(window, actor):
    return hashlib.sha256(f"{window}/{actor}".encode("ascii")).digest()


class AccessHistory:
    """Count distinct relationships, expiring a complete shift at a time."""

    def __init__(self):
        self.past = deque()
        self.active = defaultdict(dict)
        self.origins, self.destinations = Counter(), Counter()
        self.routes, self.personal = Counter(), Counter()
        self.actor_origins, self.actor_destinations = Counter(), Counter()
        self.origin_users, self.destination_users = Counter(), Counter()
        self.links = 0
        self.last = -1

    def _change(self, window, groups, delta):
        def update(counter, key):
            counter[key] += delta
            if not counter[key]:
                del counter[key]

        def track(pairs, left, right, totals, reverse):
            new = not pairs[left, right]
            update(pairs, (left, right))
            if new or not pairs[left, right]:
                update(totals, left)
                update(reverse, right)

        for actor, rows in groups.items():
            if delta == 1:
                self.active[actor][window] = len(rows)
            else:
                del self.active[actor][window]
                if not self.active[actor]:
                    del self.active[actor]
            self.links += delta * len(rows)
            for src, dst in rows:
                track(self.origins, actor, src, self.actor_origins, self.origin_users)
                track(self.destinations, actor, dst, self.actor_destinations, self.destination_users)
                update(self.routes, (src, dst))
                update(self.personal, (actor, src, dst))

    def observe(self, window, records):
        require(type(window) is int and self.last < window <= 2**40)
        while self.past and self.past[0][0] < window - LOOKBACK:
            self._change(*self.past.popleft(), -1)
        groups = defaultdict(dict)
        src_people, dst_people = defaultdict(set), defaultdict(set)
        src_targets, new_src_targets = defaultdict(set), defaultdict(set)
        src_new, dst_new = defaultdict(set), defaultdict(set)
        size = self.links
        for actor, src, dst, ok, fail in records:
            size += 1
            require(size <= MAX_LINKS and (src, dst) not in groups[actor])
            require(all(type(n) is int and 0 <= n <= 2**31 for n in (ok, fail)) and ok + fail > 0)
            groups[actor][src, dst] = (ok, fail)
            src_people[src].add(actor)
            dst_people[dst].add(actor)
            src_targets[src].add(dst)
            if not self.routes[src, dst]:
                new_src_targets[src].add(dst)
            if not self.origins[actor, src]:
                src_new[src].add(actor)
            if not self.destinations[actor, dst]:
                dst_new[dst].add(actor)
        result = {}
        for actor, rows in groups.items():
            origins = {s for s, _ in rows}
            destinations = {d for _, d in rows}
            new_origins = {s for s in origins if not self.origins[actor, s]}
            new_destinations = {d for d in destinations if not self.destinations[actor, d]}
            active = self.active.get(actor, {})
            previous = max(active, default=-1)
            values = (
                sum(ok for ok, _ in rows.values()).bit_length(), sum(fail for _, fail in rows.values()),
                len(origins), len(destinations), len(rows), sum(fail > 0 for _, fail in rows.values()),
                len(active), self.actor_origins[actor], self.actor_destinations[actor], max(active.values(), default=0),
                len(new_origins), len(new_destinations), sum(not self.routes[pair] for pair in rows),
                sum(not self.personal[actor, s, d] for s, d in rows),
                sum(s in new_origins and d in new_destinations for s, d in rows),
                sum(s not in new_origins and d in new_destinations for s, d in rows),
                sum(self.destination_users[d] <= 2 for d in new_destinations),
                sum(self.destination_users[d] >= 10 for d in new_destinations),
                sum(not self.origin_users[s] for s in origins),
                sum(not self.destination_users[d] for d in destinations),
                max(len(src_people[s]) for s in origins), max(len(src_new[s]) for s in origins),
                max(len(src_targets[s]) for s in origins), max(len(new_src_targets[s]) for s in origins),
                max(len(dst_people[d]) for d in destinations), max(len(dst_new[d]) for d in destinations),
                sum(self.origin_users[s] <= 2 for s in origins), max(self.origin_users[s] for s in origins),
                window - previous if previous >= 0 else 0, active.get(window - 1, 0),
                sum(s in new_origins and not self.routes[s, d] for s, d in rows),
                max(ok + fail for ok, fail in rows.values()).bit_length(),
            )
            require(len(values) == len(FIELDS))
            result[actor] = tuple(min(v, 255) for v in values)
        snapshot = {a: tuple(g) for a, g in groups.items()}
        self.past.append((window, snapshot))
        self._change(window, snapshot, 1)
        self.last = window
        return result


class Rarity:
    """Independent discrete histograms with one pseudo-count per bin over prior shifts."""
    def __init__(self):
        self.history = deque()
        self.hist = [Counter() for _ in FIELDS]

    def score(self, window, observations):
        while self.history and self.history[0][0] < window - LOOKBACK:
            _, old = self.history.popleft()
            for counts, part in zip(self.hist, old):
                counts.subtract(part)
        weights = [[round(10_000 * log2(1 + counts[i])) for i in range(256)] for counts in self.hist]
        result = {actor: -sum(w[x] for w, x in zip(weights, row)) for actor, row in observations.items()}
        current = [Counter(column) for column in zip(*observations.values())] if observations else []
        for counts, part in zip(self.hist, current):
            counts.update(part)
        self.history.append((window, current))
        return result


def fused_scores(left, right):
    """Reciprocal ranks with a ten-place offset. Average ties before combining channels."""
    require(left.keys() == right.keys())
    result = Counter()
    for channel in (left, right):
        order = sorted(channel, key=channel.get, reverse=True)
        offset = 0
        for _, group in groupby(order, key=channel.get):
            items = list(group)
            twice_rank = offset * 2 + len(items) + 1
            points = 2_000_000_000 // (20 + twice_rank)
            for actor in items:
                result[actor] += points
            offset += len(items)
    return dict(result)


def read_records(path, now):
    """The file must contain one tenant's completed, chronologically ordered shift counts."""
    with Path(path).open("rb") as stream:
        count = 0
        while line := stream.readline(2049):
            count += 1
            require(count <= MAX_ROWS)
            item = parse(line, 2048)
            exact(item, ("window","actor","origin","destination","successes","failures"))
            window = item["window"]
            require(type(window) is int and 0 <= window < int(now // 28800))
            ids = [item[k] for k in ("actor","origin","destination")]
            require(all(type(v) is str and HEX.fullmatch(v) for v in ids))
            require(ids[1] != ids[2])
            yield window, (*ids, item["successes"], item["failures"])


def review_file(path, now, *, references=False):
    """Print aggregate workload and optional local opaque references. Never modify a login or send a record."""
    history, rarity = AccessHistory(), Rarity()
    shifts = []
    first = None
    for window, entries in groupby(read_records(path, now), key=lambda row:row[0]):
        if first is None:
            first = window
        require(window - first < MAX_SHIFTS)
        observations = history.observe(window, (row for _,row in entries))
        scores = rarity.score(window,observations)
        has_baseline = any(x[6] for x in observations.values())
        review = sorted(scores, key=lambda a:(-scores[a],tie(window,a)))[:10] if has_baseline else []
        result = {"window":window, "accounts":len(scores), "selected":len(review),
                  "state":"review" if review else "insufficient_history"}
        if references:
            result["references"] = review
        shifts.append(result)
    require(shifts)
    return {"mode":"offline_review", "method":"rarity", "policy_changed":False, "shifts":shifts}
