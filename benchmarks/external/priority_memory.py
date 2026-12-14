"""Exploratory chronological disposition comparison with a four-day review gap."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from itertools import groupby
from pathlib import Path
import random

from dynamic_immunity.control.incident_priority import snapshots, PERIOD, scores, tie
from dynamic_immunity.control.incident_memory import Confirmations, preferred
from dynamic_immunity.control.incident_review import compiled
from flow_independent import check, load
from flow_prepare import digest, write
from priority_data import DEV, ROOT, alias, labels, component, unpack
from priority_grades import GRADES

NAMES = ("local", "ai", "history", "history_local", "history_ai", "guarded")
DELAYS = (7, 14)
TRAIN_END = 1717804800
START = 1718150400
STOP = 1718668800


def provision(db, folder):
    # Case eligibility and the grades table are not features.
    for name in ("Train", "Test"):
        db.execute(
            f"""CREATE TABLE g_{name} AS
        SELECT OrgId::BIGINT org, IncidentId::BIGINT inc,AlertId::BIGINT alarm,
          epoch(Timestamp::TIMESTAMP)::BIGINT ts,DetectorId::BIGINT det,
          MitreTechniques tags,IncidentGrade grade
        FROM read_csv(?,all_varchar=true,header=true,delim=',')""",
            [str(folder / (name + ".csv"))],
        )
    db.execute(f"""CREATE TABLE prior AS
        SELECT org,inc,min(grade) grade FROM g_Train GROUP BY org,inc
        HAVING max(ts)<{TRAIN_END} AND count(distinct grade)=1 AND count(grade)=count(*)""")
    db.execute(f"""CREATE TABLE candidates AS
        WITH duration AS (SELECT org,inc,CASE WHEN count(distinct grade)=1 AND count(grade)=count(*)
                        THEN min(grade) ELSE 'unclear' END grade
          FROM g_Test GROUP BY org,inc HAVING min(ts)>={START} AND max(ts)<{STOP}),
        alert_collisions AS (SELECT DISTINCT a.org,a.inc FROM g_Test a JOIN g_Train b USING(org,alarm)
                    WHERE b.ts<{TRAIN_END})
        SELECT * FROM duration ANTI JOIN alert_collisions USING(org,inc)
        ANTI JOIN (SELECT DISTINCT org,inc FROM g_Train WHERE ts<{TRAIN_END}) USING(org,inc)""")
    # Rows are de-duplicated before scoring. Do not select verdicts here.
    db.execute("""CREATE TABLE feed AS
         SELECT true as is_prior,org,inc,ts,alarm,det,list(distinct tags) codes
           FROM g_Train JOIN prior USING(org,inc) SEMI JOIN candidates USING(org)
           GROUP BY org,inc,ts,alarm,det
         UNION ALL
         SELECT false as is_prior,org,inc,ts,alarm,det,list(distinct tags) codes
           FROM g_Test JOIN candidates USING(org,inc) GROUP BY org,inc,ts,alarm,det""")
    return {
        name: {
            (o, alias(o, i)): g if g in GRADES else "unclear"
            for o, i, g in db.execute(f"select org,inc,grade from {name}").fetchall()
        }
        for name in ("prior", "candidates")
    }


def streams(db):
    db.execute(
        "SELECT org,is_prior,inc,ts,det,codes FROM feed ORDER BY org,ts,inc,alarm,det"
    )

    def typed():
        while batch := db.fetchmany(8192):
            for org, ref, case, t, d, tags in batch:
                codes = tuple(
                    sorted({component(1, v) for s in tags if s for v in s.split(";")})
                )
                yield org, ref, (t, org, alias(org, case), component(0, d), codes)

    for org, events in groupby(typed(), lambda r: r[0]):
        prior = []
        current = []
        for _, ref, row in events:
            (prior if ref else current).append(row)
        yield org, prior, current


def compare(choices):
    def win(order):
        return max(choices, key=lambda k: order(choices[k]))

    local = win(lambda x: (x[0], x[2]))
    ai = win(lambda x: (x[1], x[2]))
    return dict(
        local=local,
        ai=ai,
        history=win(lambda x: (x[3][0], x[2])),
        history_local=win(lambda x: (x[3][0], x[0], x[2])),
        history_ai=win(lambda x: (x[3][0], x[1], x[2])),
        guarded=ai if preferred(choices[local][3], choices[ai][3]) else local,
    )


def uncertainty(logs, grades):
    orgs = defaultdict(Counter)
    for events in logs.values():
        for org, _, size, choices in events:
            if size < 2:
                continue
            orgs[org]["tickets"] += 1
            for name, key in choices.items():
                orgs[org][name] += grades[org, key] == "TruePositive"
    values = list(orgs.values())
    moments = {}
    for reference in ("local", "history", "history_local"):
        differences = [(r["tickets"], r["history_ai"] - r[reference]) for r in values]
        rng = random.Random(40715)
        samples = []
        for _ in range(2000):
            draw = rng.choices(differences, k=len(values))
            samples.append(
                round(10000 * sum(x[1] for x in draw) / sum(x[0] for x in draw))
            )
        samples.sort()
        moments[reference] = dict(
            teams=len(values),
            ahead=sum(b > 0 for _, b in differences),
            behind=sum(b < 0 for _, b in differences),
            net=sum(b for _, b in differences),
            low_basis_points=samples[49],
            high_basis_points=samples[1949],
        )
    return moments


def run(work):
    import duckdb

    folder = work / "source"
    unpack(folder)
    known, dev, _ = labels(folder, DEV)
    arms = compiled()["opening"]
    logs = {p: [] for p in ("expert", "other")}
    volumes = {p: Counter() for p in logs}
    with closing(
        duckdb.connect(
            config={
                "threads": 4,
                "memory_limit": "3100MB",
                "temp_directory": str(work / "tmp-memory"),
                "preserve_insertion_order": False,
                "autoload_known_extensions": False,
                "autoinstall_known_extensions": False,
            }
        )
    ) as db:
        outcomes = provision(db, folder)
        for org, prior, current in streams(db):
            if org in dev:
                continue
            p = "expert" if org in known else "other"
            history = Confirmations()
            unique = defaultdict(set)
            delayed = {n: Confirmations() for n in DELAYS}
            latest = {}
            for t, _, key, d, _ in prior:
                check(t < TRAIN_END)
                unique[key].add(d)
                latest[key] = max(latest.get(key, 0), t)
            for key, v in unique.items():
                grade = outcomes["prior"][org, key]
                if grade != "unclear":
                    history.record(v, grade == "TruePositive")
                    for n, h in delayed.items():
                        if latest[key] < START - n * 86400:
                            h.record(v, grade == "TruePositive")
            volumes[p].update(
                organizations=1,
                prior_cases=len(unique),
                cases=len({k for _, _, k, _, _ in current}),
            )
            first = (
                x for x in snapshots(iter(prior), iter(current)) if x[0] == "opening"
            )
            for step, batch in groupby(first, lambda x: x[3]):
                check(START <= step * PERIOD < STOP)
                items = {}
                detector_sets = {}
                for _, _, k, _, terms in batch:
                    detector_sets[k] = {d for d, _ in terms if d[0] == 0}
                    support = history.estimate(detector_sets[k])
                    items[k] = (*[scores(terms, f) for f in arms], tie(k), support)
                picks = compare(items)
                for n, h in delayed.items():
                    picks[f"delay_{n}"] = max(
                        items,
                        key=lambda k: (
                            h.estimate(detector_sets[k])[0],
                            items[k][1],
                            items[k][2],
                        ),
                    )
                logs[p].append((org, step, len(items), picks))
    result = {}
    for panel, traces in logs.items():
        views = {}
        for view in ("all", "contested"):
            events = [x for x in traces if x[2] > 1 or view == "all"]
            grades = outcomes["candidates"]
            table = {}
            for name in (*NAMES, *(f"delay_{n}" for n in DELAYS)):
                totals = Counter({k: 0 for k in GRADES})
                totals.update(changed=0, gained=0, lost=0)
                ordered = []
                for org, w, _, choices in events:
                    base = choices["local"]
                    choice = choices[name]
                    y = grades[org, choice]
                    totals[y] += 1
                    if base != choice:
                        totals["changed"] += 1
                        totals["lost"] += int(grades[org, base] == "TruePositive")
                        totals["gained"] += int(y == "TruePositive")
                    ordered.append((org, w, choice))
                table[name] = dict(totals, order=digest(ordered))
            views[view] = dict(tickets=len(events), methods=table)
        result[panel] = dict(volumes=dict(volumes[panel]), **views)
        print(
            panel,
            dict(volumes[panel]),
            [v["TruePositive"] for v in views["contested"]["methods"].values()],
            flush=True,
        )
    result["paired_contested"] = uncertainty(logs, outcomes["candidates"])
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    report = run(args.work)
    if args.verify:
        check(report == load(ROOT / "memory.json"))
    else:
        write(args.work / "results/memory.json", report)
