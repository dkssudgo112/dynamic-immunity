"""Local, advisory review of pseudonymous incident queues. No external actions."""

from __future__ import annotations

from collections import deque
from contextlib import closing
from hashlib import sha256
from heapq import heappush, heapreplace
from itertools import groupby
import json
from pathlib import Path

from .incident_memory import Confirmations, preferred
from .incident_priority import (
    FIELDS,
    CONTROLS,
    MAX_CASES,
    MAX_OBS,
    MAX_ROWS,
    MAX_TAGS,
    PERIOD,
    baseline,
    compile_score,
    snapshots,
    tie,
)
from .model import HEX, exact, parse, require
from .review_store import private_journal

PROFILE = "d15345f2b7af37d77529c43081a3bd75bf65d449ff35fc20a9764de23285614d"
DB = "incident-reviews.sqlite3"
APP = 0x44495052
ROLES = ("opening", "full")
DISPLAY = 100


def compiled():
    with Path(__file__).with_name("incident_priority.json").open("rb") as f:
        b = f.read(16385)
    require(len(b) <= 16384)
    lf = b.replace(b"\r\n", b"\n")
    require(
        (b == lf or b == lf.replace(b"\n", b"\r\n"))
        and sha256(lf).hexdigest() == PROFILE
    )
    cfg = parse(lf, 16384)
    exact(cfg, ("fields", "winners", "controls"))
    require(cfg["fields"] == list(FIELDS))
    exact(cfg["winners"], ROLES)
    exact(cfg["controls"], ROLES)
    arms = {}
    for role in ROLES:
        formula = cfg["winners"][role]
        require(cfg["controls"][role] in CONTROLS)
        fn = baseline(formula) if formula in CONTROLS else compile_score(formula)
        arms[role] = (baseline(cfg["controls"][role]), fn)
    return arms


def _start(db):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN IMMEDIATE")
    marker = db.execute("PRAGMA application_id").fetchone()[0]
    if not marker:
        require(not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone())
        db.execute(f"PRAGMA application_id={APP}")
        db.execute(
            "CREATE TABLE settings (id INTEGER PRIMARY KEY, scope TEXT, profile TEXT, watermark INTEGER)"
        )
        db.execute("INSERT INTO settings VALUES(1,NULL,?,-1)", (PROFILE,))
        db.execute("""CREATE TABLE events (
                    reference INTEGER NOT NULL, t INTEGER NOT NULL, ticket TEXT NOT NULL, alert TEXT NOT NULL,
                    detector TEXT NOT NULL, tags TEXT NOT NULL, components INTEGER NOT NULL,
                    PRIMARY KEY(ticket,alert)) WITHOUT ROWID""")
        db.execute("CREATE INDEX event_time ON events(reference,t,ticket,alert)")
        db.execute(
            "CREATE TABLE feedback (ticket TEXT PRIMARY KEY, reviewed INTEGER, positive INTEGER)"
        )
        db.execute(
            "CREATE TABLE decisions (step INTEGER PRIMARY KEY, proof TEXT NOT NULL)"
        )
    else:
        require(marker == APP)
    scope, version, last = db.execute(
        "SELECT scope,profile,watermark FROM settings WHERE id=1"
    ).fetchone()
    require(version == PROFILE and type(last) is int)
    return scope, last


def _valid(value):
    return type(value) is str and bool(HEX.fullmatch(value))


def _feedback(db, path, scope, old, now):
    if path is None:
        return 0
    n = added = 0
    with Path(path).open("rb") as f:
        while raw := f.readline(513):
            n += 1
            require(n <= MAX_CASES)
            row = parse(raw, 512)
            exact(row, ("scope", "case", "at", "verdict"))
            key, at, grade = row["case"], row["at"], row["verdict"]
            require(
                row["scope"] == scope
                and _valid(key)
                and grade in ("incident", "benign")
            )
            require(type(at) is int and 0 <= at < now)
            value = int(grade == "incident")
            prior = db.execute(
                "SELECT reviewed,positive FROM feedback WHERE ticket=?", (key,)
            ).fetchone()
            if prior:
                require(prior == (at, value))
                continue
            latest = db.execute(
                "SELECT max(t) FROM events WHERE ticket=?", (key,)
            ).fetchone()[0]
            require(latest is not None and at >= latest and at // PERIOD > old)
            db.execute("INSERT INTO feedback VALUES(?,?,?)", (key, at, value))
            added += 1
    require(n)
    return added


def _votes(db):
    records = db.execute("""SELECT f.reviewed,f.positive,f.ticket,e.detector
        FROM feedback f JOIN events e ON f.ticket=e.ticket
        GROUP BY f.reviewed,f.ticket,f.positive,e.detector ORDER BY f.reviewed,f.ticket,e.detector""")
    for (reviewed, positive, _), members in groupby(records, lambda r: r[:3]):
        require(type(reviewed) is int and reviewed >= 0 and positive in (0, 1))
        yield reviewed, bool(positive), {(0, row[3]) for row in members}


def _append(db, path, ref, scope, old, now, count, terms):
    n = 0
    watermark = old
    with Path(path).open("rb") as f:
        while raw := f.readline(12289):
            row = parse(raw, 12288)
            exact(row, ("scope", "case", "alert", "at", "detector", "techniques"))
            if scope is None:
                scope = row["scope"]
            require(
                all(_valid(row[k]) for k in ("scope", "case", "alert", "detector"))
                and row["scope"] == scope
            )
            t = row["at"]
            require(
                type(t) is int and 0 <= t and old < t // PERIOD < int(now // PERIOD)
            )
            watermark = max(watermark, t // PERIOD)
            tags = row["techniques"]
            require(
                type(tags) is list
                and len(tags) <= MAX_TAGS
                and all(_valid(v) for v in tags)
                and len(set(tags)) == len(tags)
            )
            n += 1
            terms += len(tags) + 1
            require(n + count <= MAX_ROWS and terms <= MAX_OBS)
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?)",
                (
                    int(ref),
                    t,
                    row["case"],
                    row["alert"],
                    row["detector"],
                    json.dumps(sorted(tags)),
                    len(tags) + 1,
                ),
            )
    require(n)
    return scope, watermark, n, terms


def _read(db, ref):
    for t, case, det, raw, n in db.execute(
        "SELECT t,ticket,detector,tags,components FROM events WHERE reference=? ORDER BY t,ticket,alert",
        (ref,),
    ):
        ids = parse(raw.encode(), 12288)
        require(type(t) is int and t >= 0 and _valid(case) and _valid(det))
        require(
            type(ids) is list and len(ids) <= MAX_TAGS and all(_valid(v) for v in ids)
        )
        require(n == len(ids) + 1 and ids == sorted(set(ids)))
        yield t, 0, case, (0, det), tuple((1, k) for k in ids)


def _labels(path):
    if path is None:
        return {}
    answers = {}
    with Path(path).open("rb") as f:
        while raw := f.readline(513):
            row = parse(raw, 512)
            exact(row, ("case", "rank"))
            k, r = row["case"], row["rank"]
            require(_valid(k) and k not in answers and type(r) is int and 1 <= r <= 20)
            answers[k] = r
    require(answers and sorted(answers.values()) == list(range(1, len(answers) + 1)))
    return answers


def _keep(top, entry, k):
    if len(top) < k:
        heappush(top, entry)
    elif entry > top[0]:
        heapreplace(top, entry)


def _explain(entry):
    score, _, case, step, terms = entry
    return dict(
        case=case,
        first_slice=step,
        score=score,
        terms=[
            dict(kind="technique" if key[0] else "detector", alias=key[1], points=value)
            for value, key in terms
        ],
        other_points=score - sum(v for v, _ in terms),
    )


def _rank(rows, fn, who, w, explain):
    total = 0
    top = []
    for term, x in rows:
        s = fn(x)
        total += s
        if explain and s:
            _keep(top, (s, term), 3)
    return total, tie(who), who, w, tuple(sorted(top, reverse=True))


def _proof(choices):
    return sha256(json.dumps(choices, separators=(",", ":")).encode()).hexdigest()


def _run(db, last, arms, answers, references):
    top = {v: [[], []] for v in ROLES}
    coverage = {
        v: dict(cases=0, matched_cases=0, terms=0, matched_terms=0) for v in ROLES
    }
    reviewed = deque(maxlen=DISPLAY)
    recent_count = old_count = 0
    slots = live_total = 0
    live_hits = [0, 0]
    observed = set()
    memory = Confirmations()
    votes = iter(_votes(db))
    vote = next(votes, None)
    changes = guarded_hits = memory_changes = memory_hits = 0
    feed = snapshots(_read(db, 1), _read(db, 0))
    for (view, w), batch in groupby(feed, lambda row: (row[0], row[3])):
        local = [[], []]
        by_history = []
        if view == "opening":
            while vote is not None and vote[0] < w * PERIOD:
                memory.record(vote[2], vote[1])
                vote = next(votes, None)
        for _, _, key, _, values in batch:
            known = sum(x[5] for _, x in values)
            coverage[view]["cases"] += 1
            coverage[view]["matched_cases"] += int(known > 0)
            coverage[view]["terms"] += len(values)
            coverage[view]["matched_terms"] += known
            if key in answers:
                observed.add(key)
            if view == "opening":
                support = memory.estimate({d for d, _ in values if d[0] == 0})
            for idx, fn in enumerate(arms[view]):
                entry = _rank(values, fn, key, w, references and idx == 1)
                _keep(top[view][idx], entry, 20)
                if view == "opening":
                    _keep(local[idx], (*entry, support), 1)
                    if idx == 1:
                        _keep(by_history, (support[0], *entry, support[1]), 1)
        if view != "opening":
            continue
        pair = [v[0] for v in local]
        guarded = pair[int(preferred(pair[0][5], pair[1][5]))]
        rate, _, _, memory_choice, _, _, evidence_count = by_history[0]
        receipt = _proof(
            (
                [(r[2], r[0], r[5]) for r in pair],
                guarded[2],
                memory_choice,
                rate,
                evidence_count,
            )
        )
        memory_changes += int(memory_choice != pair[0][2])
        memory_hits += int(answers.get(memory_choice, 21) <= 10)
        changes += int(guarded[2] != pair[0][2])
        guarded_hits += int(answers.get(guarded[2], 21) <= 10)
        if w <= last:
            saved = db.execute(
                "SELECT proof FROM decisions WHERE step=?", (w,)
            ).fetchone()
            require(saved == (receipt,))
            old_count += 1
        else:
            db.execute("INSERT INTO decisions VALUES(?,?)", (w, receipt))
            recent_count += 1
        live_total += int(pair[0][2] != pair[1][2])
        slots += 1
        for idx, entry in enumerate(pair):
            live_hits[idx] += int(answers.get(entry[2], 21) <= 10)
        if references:
            reviewed.append(
                dict(
                    _explain(pair[1][:5]),
                    new=w > last,
                    ready_at=(w + 1) * PERIOD,
                    control=pair[0][2],
                    guarded=guarded[2],
                    history_ai=memory_choice,
                    history_cases=evidence_count,
                    past_case_counts=[entry[5][1] for entry in pair],
                )
            )
    require(observed == set(answers))
    require(
        slots
        and old_count + recent_count
        == db.execute("SELECT count(*) FROM decisions").fetchone()[0]
    )
    result = dict(
        slots=slots,
        coverage=coverage,
        new_slots=recent_count,
        changed_slots=live_total,
        guarded_changes=changes,
        history_ai_changes=memory_changes,
    )
    if answers:
        result["labelled_choices_in_slots"] = dict(
            control=live_hits[0],
            candidate=live_hits[1],
            guarded=guarded_hits,
            history_ai=memory_hits,
        )
    for v in ROLES:
        a, b = (sorted(q, reverse=True) for q in top[v])
        # Supplying a partial expert judgement must not change the visible list.
        width = min(10, len(a))
        before = {r[2] for r in a[:width]}
        after = {r[2] for r in b[:width]}
        item = dict(k=width, changed=len(after - before))
        if answers:
            high = {k for k, x in answers.items() if x <= width}
            item.update(
                control=len(before & high),
                candidate=len(after & high),
                gained=len((after - before) & high),
                lost=len((before - after) & high),
            )
        if references:
            item["priorities"] = [_explain(r) for r in b[:width]]
            item["control_priorities"] = [r[2] for r in a[:width]]
            if len(a) > width:
                alternate = next(r for r in b if r[2] not in before)
                item["extra_review"] = dict(
                    control=a[width][2], candidate=_explain(alternate)
                )
        result[v] = item
    if references:
        result["recent"] = list(reviewed)
        result["truncated"] = slots > len(reviewed)
    return result


def review(
    path,
    now,
    *,
    reference=None,
    folder=None,
    labels=None,
    feedback=None,
    references=False,
):
    require(path is not None or (folder is not None and (Path(folder) / DB).is_file()))
    arms = compiled()
    answers = _labels(labels)
    with closing(private_journal(folder, DB)) as db:
        try:
            scope, last = _start(db)
            count, terms = db.execute(
                "SELECT count(*),coalesce(sum(components),0) FROM events"
            ).fetchone()
            require(0 <= count <= MAX_ROWS and 0 <= terms <= MAX_OBS)
            watermark = last
            added = 0
            for file, ref in ((reference, True), (path, False)):
                if file is not None:
                    scope, step, n, terms = _append(
                        db, file, ref, scope, last, now, count + added, terms
                    )
                    added += n
                    watermark = max(step, watermark)
            cases = db.execute("SELECT count(distinct ticket) FROM events").fetchone()[
                0
            ]
            require(0 < cases <= MAX_CASES)
            require(
                not db.execute(
                    "SELECT ticket FROM events GROUP BY ticket HAVING min(reference)!=max(reference) LIMIT 1"
                ).fetchone()
            )
            require(
                not db.execute(
                    "SELECT 1 FROM events e JOIN feedback f ON e.ticket=f.ticket WHERE e.t>f.reviewed LIMIT 1"
                ).fetchone()
            )
            accepted = _feedback(db, feedback, scope, last, now)
            result = _run(db, last, arms, answers, references)
            result["new_feedback"] = accepted
            result["feedback_cases"] = db.execute(
                "SELECT count(*) FROM feedback"
            ).fetchone()[0]
            result["reference_events"] = db.execute(
                "SELECT count(*) FROM events WHERE reference=1"
            ).fetchone()[0]
            db.execute(
                "UPDATE settings SET scope=?,watermark=? WHERE id=1", (scope, watermark)
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
    return dict(
        mode="offline_incident_priority",
        comparison_only=True,
        has_reference=result["reference_events"] > 0,
        policy_changed=False,
        profile=PROFILE,
        events=count + added,
        added=added,
        latest_slice=watermark,
        **result,
    )
