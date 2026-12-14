"""Reconstruct all GUIDE priorities from the archive with stdlib CSV and time indexes.

No project runtime, DuckDB, credentials or prepared feature data. We use a
separate integer interpreter and locate prior terms by binary search against
first-appearance and occurrence times, not a replay of mutable histories.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
import csv
from datetime import datetime
from functools import lru_cache
from hashlib import sha256
from io import TextIOWrapper
import math
from pathlib import Path
import sys
from zipfile import ZipFile

from flow_independent import arithmetic, check, load, fingerprint
from guide import HASH

ROOT = Path(__file__).resolve().parents[1] / "results" / "incident-priority"
END = 2**54


def hash_id(s):
    return sha256(s.encode("ascii")).hexdigest()


@lru_cache(maxsize=32768)
def term(family, value):
    return family, hash_id(
        f"di-guide-key/{family}/{int(value) if family == 0 else value}"
    )


def build(z, queues, part):
    history = part == "Train"
    groups = {}
    with z.open("GUIDE_" + part + ".csv") as f:
        lines = csv.reader(TextIOWrapper(f, encoding="utf-8-sig", newline=""))
        fields = next(lines)
        cols = [
            fields.index(k)
            for k in (
                "OrgId",
                "IncidentId",
                "AlertId",
                "Timestamp",
                "DetectorId",
                "MitreTechniques",
            )
        ]
        for row in lines:
            org = int(row[cols[0]])
            if (org in queues) == history:
                continue
            ticket, alert = int(row[cols[1]]), int(row[cols[2]])
            key = org, ticket, alert
            t, d, raw = (row[k] for k in cols[3:])
            if key not in groups:
                groups[key] = (t, d, set())
            first, detector, tags = groups[key]
            check(t == first and detector == d)
            if raw:
                tags.update(raw.split(";"))
    result = defaultdict(lambda: defaultdict(list))
    epoch = datetime(1970, 1, 1)
    while groups:
        (org, case, _), (stamp, det, tags) = groups.popitem()
        check(stamp.endswith("Z"))
        sec = round((datetime.fromisoformat(stamp[:-1]) - epoch).total_seconds())
        result[org][case].append((sec, term(0, det), tuple(term(1, k) for k in tags)))
    return result


class Index:
    def __init__(self, records):
        self.starts = []
        self.mentions = []
        self.first = defaultdict(list)
        self.times = defaultdict(list)
        for cases in records:
            for rows in cases.values():
                self.starts.append(min(t for t, _, _ in rows))
                prior = {}
                for t, detector, tags in rows:
                    for component in (detector, *tags):
                        self.mentions.append(t)
                        self.times[component].append(t)
                        prior[component] = min(t, prior.get(component, t))
                for key, ts in prior.items():
                    self.first[key].append(ts)
        self.starts.sort()
        self.mentions.sort()
        for table in (self.first, self.times):
            for dates in table.values():
                dates.sort()

    def frequency(self, k, cut):
        return bisect_left(self.first.get(k, ()), cut)


def values(records, bank, site, full):
    first = min(row[0] for row in records)
    slot = first // 900
    subset = records if full else [row for row in records if row[0] // 900 == slot]
    until = END if full else slot * 900
    total = bisect_left(bank.starts, until)
    length = bisect_left(bank.mentions, until)
    others = bisect_left(site.starts, until) - int(full)
    counts = Counter(c for _, det, tags in subset for c in (det, *tags))
    df = {k: bank.frequency(k, until) for k in counts}
    rarity = {
        k: round(math.log((total + 1) / (n + 1)) * 1000) if n else 0
        for k, n in df.items()
    }
    capped = Counter()
    for _, det, tags in subset:
        capped[det] += 1
        capped.update(sorted(tags, key=lambda x: (-rarity[x], x))[:3])
    size = sum(counts.values())
    trimmed = sum(capped.values())
    detectors = sum(k[0] == 0 for k in counts)
    most = counts.most_common(1)[0][1]
    tagged = sum(bool(row[2]) for row in subset)
    recent = sum(row[0] // 900 == slot for row in subset)
    span = (max(row[0] for row in subset) - first) // 60
    for k in sorted(counts):
        f = counts[k]
        g = capped[k]
        past = site.frequency(k, until) - int(full)
        yield tuple(
            min(i, 1000000)
            for i in (
                k[0],
                f,
                g,
                df[k].bit_length(),
                rarity[k],
                int(df[k] != 0),
                past,
                others,
                (1000 * past) // (others or 1),
                round(1000 * math.log((others + 1) / (past + 1))),
                len(subset),
                size - len(subset),
                size,
                trimmed,
                detectors,
                len(counts) - detectors,
                most,
                tagged,
                (100 * length) // (total or 1),
                3 * f * length * rarity[k] // (((f + 1) * length + size * total) or 1),
                3
                * g
                * length
                * rarity[k]
                // (((g + 1) * length + trimmed * total) or 1),
                f * rarity[k],
                recent,
                span,
                len(capped) - detectors,
                (100 * bisect_left(bank.times.get(k, ()), until)) // (df[k] or 1),
            )
        )


def verify(file):
    h = sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    check(h.hexdigest() == HASH)
    proof = load(ROOT / "trajectory.json")
    paths = [proof["initial"]] + [t["winners"] for t in proof["turns"]]
    required = {tag for role in paths for tag in role.values()}
    functions = dict(
        volume=lambda x: x[1] if x[0] == 0 else 0,
        breadth=lambda x: 1,
        tfidf=lambda x: x[21],
        bm25=lambda x: x[19],
        capped=lambda x: x[20],
        local=lambda x: x[9] if x[2] else 0,
    )
    for k in sorted(required - functions.keys()):
        n, i = map(int, k[1:].split("_"))
        code = (
            proof["turns"][n - 1]["proposals"][i - 1].split("\ndef observe(")[0].strip()
        )
        functions[k] = arithmetic(code)
    truth = defaultdict(dict)
    with ZipFile(file) as z:
        with z.open("GUIDE_Test_Queue_Rankings.csv") as f:
            for row in csv.DictReader(TextIOWrapper(f, encoding="utf-8-sig")):
                truth[int(row["OrgId"])][int(row["IncidentId"])] = int(row["QueueRank"])
        organizations = sorted(truth, key=lambda n: hash_id(f"di-priority-v1/{n}"))
        check(len(organizations) == 499)
        bank = Index(build(z, truth, "Train").values())
        print("independent reference cases", len(bank.starts), flush=True)
        cases = build(z, truth, "Test")
    for i, panel in enumerate(("alpha", "bravo", "charlie", "delta")):
        saved = load(ROOT / (panel + ".json"))
        orgs = organizations[99 + i * 100 : 199 + i * 100]
        check(fingerprint(orgs) == saved["input"]["split"])
        for view in ("full", "opening"):
            out = {k: [] for k in functions}
            results = {k: Counter() for k in functions}
            count = 0
            for index, org in enumerate(orgs):
                site = Index([cases[org]])
                scored = {k: [] for k in functions}
                for ticket, rows in cases[org].items():
                    count += 1
                    key = hash_id(f"di-guide-case/{org}/{ticket}")
                    final = int(hash_id("incident-priority-v1/" + key), 16)
                    start = min(r[0] for r in rows) // 900
                    group = list(values(rows, bank, site, view == "full"))
                    for k, fn in functions.items():
                        value = sum(map(fn, group))
                        scored[k].append(
                            (value, final, key, start, truth[org].get(ticket, 21))
                        )
                for k, ranking in scored.items():
                    ranking.sort(reverse=True)
                    decided = {}
                    depth = Counter()
                    for _, _, key, start, grade in ranking:
                        depth[start] += 1
                        if start not in decided:
                            decided[start] = (key, grade)
                    out[k].append(
                        [
                            index,
                            [item[2] for item in ranking[:20]],
                            sorted((ts, row[0]) for ts, row in decided.items())
                            if view == "opening"
                            else [],
                        ]
                    )
                    for depth_k in (1, 5, 10, 20):
                        results[k][f"at{depth_k}"] += sum(
                            r[4] <= depth_k for r in ranking[:depth_k]
                        )
                    if view == "opening":
                        results[k]["tickets"] += len(decided)
                        results[k]["delivered"] += sum(
                            v[1] <= 10 for v in decided.values()
                        )
                        results[k]["actionable"] += sum(
                            depth[t] > 1 and v[1] <= 10 for t, v in decided.items()
                        )
            for k, batches in out.items():
                ref = saved["arms"][k][view]
                check(fingerprint(batches) == ref["order"])
                check(
                    all(n == ref["counts"][metric] for metric, n in results[k].items())
                )
            check(count == saved["input"]["cases"])
            print(
                panel,
                view,
                count,
                len(functions),
                "independent order hashes verified",
                flush=True,
            )


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
