"""Local, advisory daily review. No enforcement, model access, or imported code."""

from __future__ import annotations

import json
from collections import Counter, deque
from contextlib import closing
from hashlib import sha256
from itertools import groupby
from pathlib import Path

from .model import HEX, exact, parse, require
from .review_cycle import FEATURES, Bin, Memory, choose, control, programs
from .review_store import private_journal

REVISION = "ce0d9eb08fbda56f29af7534e4ce3607f7a0d7d09e98530ce47494ab0fb8f029"
APP = 0x44494642
DAY = 86400
MAX_DAY = 250_000
MAX_ROWS = 2_000_000
MAX_FEEDBACK = 100_000
MAX_STATE = 32 * 1024 * 1024
HORIZON = 90
PROFILES = ("nad-control", "nad-authored", "guide-control", "guide-authored")


def _alias(s):
    return type(s) is str and bool(HEX.fullmatch(s))


def _digest(raw):
    return sha256(raw).hexdigest()


def _encode(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()


def study(name):
    require(name in PROFILES)
    with Path(__file__).with_name("daily_review.json").open("rb") as f:
        raw = f.read(24001)
    data = raw.replace(b"\r\n", b"\n")
    require(
        len(raw) <= 24000
        and (raw == data or raw == data.replace(b"\n", b"\r\n"))
        and _digest(data) == REVISION
    )
    record = parse(data, 24000)
    exact(record, ("fields", "profiles"))
    require(record["fields"] == list(FEATURES))
    exact(record["profiles"], PROFILES)
    x = record["profiles"][name]
    exact(x, ("name", "budget", "threshold", "source"))
    return x, programs(x["source"]) if x["source"] else control(x["name"])


def _restore(blob):
    bank = Memory()
    state = parse(blob, MAX_STATE)
    bank.last_day, bank.received = state["day"], state["received"]
    for k, n, p in state["counts"]:
        require(type(n) is int and type(p) is int and 0 <= p <= n)
        bank.count[tuple(k)] = [n, p]
    for k, values in state["recent"].items():
        bank.recent[k] = deque(values)
    bank.exposure.update(state["seen"])
    bank.latest = state["latest"]
    return bank


def _snapshot(bank):
    data = {
        "day": bank.last_day,
        "received": bank.received,
        "counts": [[list(k), v[0], v[1]] for k, v in sorted(bank.count.items())],
        "seen": dict(bank.exposure),
        "latest": bank.latest,
        "recent": {
            r: [v for v in q if v[0] > bank.last_day - 14]
            for r, q in bank.recent.items()
            if q and q[-1][0] > bank.last_day - 14
        },
    }
    blob = _encode(data)
    require(len(blob) <= MAX_STATE)
    return blob


def _start(db, name):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN IMMEDIATE")
    mark = db.execute("PRAGMA application_id").fetchone()[0]
    if not mark:
        require(not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone())
        db.execute(f"PRAGMA application_id={APP}")
        db.execute(
            "CREATE TABLE settings(id INTEGER PRIMARY KEY,scope TEXT,name TEXT,revision TEXT,blob BLOB,proof TEXT)"
        )
        db.execute("""CREATE TABLE tickets (
            ticket TEXT PRIMARY KEY, ordinal INTEGER NOT NULL, day INTEGER NOT NULL, rule TEXT NOT NULL,
            context TEXT NOT NULL, size INTEGER NOT NULL, outlier INTEGER NOT NULL,
            score INTEGER NOT NULL, role TEXT NOT NULL, flagged INTEGER NOT NULL, paired_flag INTEGER NOT NULL, prior_votes INTEGER NOT NULL, prior_days INTEGER NOT NULL,
            received INTEGER,positive INTEGER, learned INTEGER NOT NULL DEFAULT 0,
            paired_selected INTEGER)""")
        db.execute("CREATE INDEX by_day ON tickets(day,ordinal)")
        db.execute("CREATE INDEX by_receipt ON tickets(learned,received)")
        return None, Memory()
    require(mark == APP)
    scope, previous, revision, blob, proof = db.execute(
        "SELECT scope,name,revision,blob,proof FROM settings WHERE id=1"
    ).fetchone()
    require(
        name == previous
        and _alias(scope)
        and revision == REVISION
        and _digest((scope + name + revision).encode() + blob) == proof
    )
    if "paired_selected" not in {
        r[1] for r in db.execute("PRAGMA table_info(tickets)")
    }:
        # Earlier journals recorded flags, not membership in the other queue.
        # Historical votes cannot reconstruct that choice. Leave it unknown.
        db.execute("ALTER TABLE tickets ADD COLUMN paired_selected INTEGER")
    return scope, _restore(blob)


def _stream(path, now, channel, maximum):
    if path is None:
        return
    n = 0
    with Path(path).open("rb") as f:
        while raw := f.readline(1025):
            n += 1
            require(n <= maximum)
            record = parse(raw, 1024)
            extra = (
                ("verdict",)
                if channel == "feedback"
                else ("detector", "context", "size", "outlier")
            )
            exact(record, ("case", "scope", "at", *extra))
            require(_alias(record["case"]) and _alias(record["scope"]))
            at = record["at"]
            require(type(at) is int and 0 <= at < now)
            if channel == "feedback":
                require(record["verdict"] in ("positive", "negative"))
            else:
                require(
                    at // DAY < now // DAY
                    and _alias(record["detector"])
                    and _alias(record["context"])
                )
                require(
                    type(record["outlier"]) is bool
                    and type(record["size"]) is int
                    and 1 <= record["size"] <= 1_000_000
                )
            yield record
    require(n)


def _bins(rows, db, scope):
    keys = set()
    counts = Counter()
    representatives = {}
    for row in rows:
        ticket = row["case"]
        if scope is None:
            scope = row["scope"]
        require(row["scope"] == scope and ticket not in keys and len(keys) < MAX_DAY)
        keys.add(ticket)
        k = (
            row["detector"],
            row["context"],
            min(12, row["size"].bit_length() - 1),
            int(row["outlier"]),
        )
        counts[k] += 1
        representatives[k] = max(ticket, representatives.get(k, ""))
    require(not any(x[0] in keys for x in db.execute("SELECT ticket FROM tickets")))
    return scope, sorted(
        (Bin(*k, c, representatives[k]) for k, c in counts.items()), key=lambda b: b.key
    )


def _accept(db, scope, row, last):
    require(row["scope"] == scope)
    key, at = row["case"], row["at"]
    value = int(row["verdict"] == "positive")
    prior = db.execute(
        "SELECT day,received,positive FROM tickets WHERE ticket=?", (key,)
    ).fetchone()
    require(prior is not None)
    if prior[1] is not None:
        require(prior[1:] == (at, value))
        return 0
    require(prior[0] < at // DAY <= prior[0] + HORIZON and at // DAY >= last)
    db.execute(
        "UPDATE tickets SET received=?,positive=? WHERE ticket=?", (at, value, key)
    )
    return 1


def _apply(db, bank, d):
    votes = db.execute(
        """SELECT received,ticket,rule,context,size,outlier,positive FROM tickets
        WHERE learned=0 AND received<? ORDER BY received/86400,ticket""",
        (d * DAY,),
    )
    for at, key, rule, ctx, size, bit, positive in votes:
        require(positive in (0, 1))
        bank.confirm(at // DAY + 1, Bin(rule, ctx, size, bit, 1, key), bool(positive))
    db.execute(
        "UPDATE tickets SET learned=1 WHERE learned=0 AND received<?", (d * DAY,)
    )


def _record(db, bank, d, bins, profile, policy, paired):
    vectors = bank.vectors(d, bins)
    scores = {v: policy[0](v) for _, v in vectors}
    selected = choose(vectors, profile["budget"], (scores.__getitem__, policy[1]))
    flagged = {b.key for b, v in vectors if scores[v] >= profile["threshold"]}
    paired_profile, (paired_rank, paired_explore) = paired
    require(profile["budget"] == paired_profile["budget"])
    # A threshold flag is not a review seat. Compare on the same pre-vote
    # history, without storing unselected cases or accepting votes for them.
    other_scores = {v: paired_rank(v) for _, v in vectors}
    other = choose(
        vectors, profile["budget"], (other_scores.__getitem__, paired_explore)
    )
    paired_keys = {r[1] for r in other}
    for order, (score, _, b, vector, role) in enumerate(selected):
        db.execute(
            """INSERT INTO tickets(ticket,ordinal,day,rule,context,size,outlier,score,role,flagged,paired_flag,prior_votes,prior_days,paired_selected)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                b.key,
                order,
                d,
                b.rule,
                b.context,
                b.size,
                b.outlier,
                score,
                role,
                int(b.key in flagged),
                int(other_scores[vector] >= paired_profile["threshold"]),
                vector[0],
                vector[14],
                int(b.key in paired_keys),
            ),
        )
    db.execute(
        "DELETE FROM tickets WHERE day<? AND (received IS NULL OR learned=1)",
        (d - HORIZON,),
    )
    return {
        "day": d,
        "groups": sum(b.count for b in bins),
        "flags": sum(b.count for b in bins if b.key in flagged),
        "groups_with_detector_votes": sum(b.count for b, v in vectors if v[0]),
        "first_day_for_detector": sum(b.count for b, v in vectors if not v[14]),
        "prior_votes": bank.count.get(("a",), (0, 0))[0],
        "chosen": len(selected),
        "exploring": sum(r[-1] == "explore" for r in selected),
        "order": _digest(_encode([r[1] for r in selected])),
    }


def _matched(db, day):
    # Both verdicts were predicted before the analyst result became available.
    result, retention = {}, {}
    for horizon in (7, 30, 90):
        groups = db.execute(
            """SELECT flagged,paired_flag,positive,paired_selected,count(*) FROM tickets
           WHERE learned=1 AND day>? AND day<=? GROUP BY flagged,paired_flag,positive,paired_selected""",
            (day - horizon, day),
        )
        stats = {
            k: {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
            for k in ("chosen_profile", "paired_profile")
        }
        hits = {"kept": 0, "lost": 0, "unmeasured": 0}
        for flag, alt, positive, also_chosen, n in groups:
            if positive:
                hits[{1: "kept", 0: "lost", None: "unmeasured"}[also_chosen]] += n
            for name, pred in (("chosen_profile", flag), ("paired_profile", alt)):
                tag = ("t" if pred == positive else "f") + ("p" if pred else "n")
                stats[name][tag] += n
        result[str(horizon)] = stats
        # Unreviewed alternatives have no verdict. Absence of observed losses
        # can never establish a gain or qualify a replacement.
        retention[str(horizon)] = dict(
            hits, decision="reject" if hits["lost"] else "insufficient_evidence"
        )
    return result, retention


def review(path, now, *, name, folder=None, feedback=None, references=False):
    profile, policy = study(name)
    family, arm = name.split("-")
    alternate = family + ("-control" if arm == "authored" else "-authored")
    paired = study(alternate)
    require(type(now) in (int, float) and 0 < now < 10**11)
    reports = deque(maxlen=90)
    receipts = iter(
        sorted(_stream(feedback, now, "feedback", MAX_FEEDBACK), key=lambda x: x["at"])
    )
    item = next(receipts, None)
    accepted = processed = 0
    with closing(private_journal(folder, "review-cycle.sqlite3")) as db:
        try:
            scope, bank = _start(db, name)
            previous = bank.last_day
            rows = _stream(path, now, "observations", MAX_ROWS)
            for d, batch in groupby(rows, key=lambda r: r["at"] // DAY):
                require(d > bank.last_day)
                while item is not None and item["at"] // DAY < d:
                    accepted += _accept(db, scope, item, previous)
                    item = next(receipts, None)
                _apply(db, bank, d)
                scope, bins = _bins(batch, db, scope)
                reports.append(_record(db, bank, d, bins, profile, policy, paired))
                processed += 1
            require(scope is not None and 0 <= bank.last_day < now // DAY)
            while item is not None:
                accepted += _accept(db, scope, item, previous)
                item = next(receipts, None)
            state = _snapshot(bank)
            db.execute(
                "INSERT OR REPLACE INTO settings VALUES(1,?,?,?,?,?)",
                (
                    scope,
                    name,
                    REVISION,
                    state,
                    _digest((scope + name + REVISION).encode() + state),
                ),
            )
            count, pending = db.execute(
                "SELECT count(*),count(*) FILTER (WHERE received IS NULL) FROM tickets"
            ).fetchone()
            used = bank.count.get(("a",), (0, 0))[0]
            last_vote = max((k[0] for k in bank.latest.values()), default=None)
            matched, retention = _matched(db, bank.last_day)
            report = {
                "comparison_only": True,
                "policy_changed": False,
                "profile": name,
                "revision": REVISION,
                "daily_budget": profile["budget"],
                "last_day": bank.last_day,
                "new_days": processed,
                "recent_days": list(reports),
                "days_truncated": processed > len(reports),
                "new_feedback": accepted,
                "votes_used": used,
                "history_state": "no_feedback" if not used else "past_verdicts",
                "days_since_last_vote": None
                if last_vote is None
                else bank.last_day - last_vote,
                "zero_flags_is_not_clearance": True,
                "paired_profile": alternate,
                "selected_sample_only": True,
                "matched_by_review_day": matched,
                "paired_selection_by_review_day": retention,
                "retained_choices": count,
                "awaiting_verdict": pending,
            }
            if references:
                result = db.execute("""SELECT day,ticket,role,score,flagged,received IS NOT NULL,prior_votes,prior_days FROM tickets
                     ORDER BY day DESC,ordinal""")
                report["choices"] = [
                    {
                        "day": d,
                        "case": ticket,
                        "role": role,
                        "score": score,
                        "flagged": bool(flag),
                        "reviewed": bool(done),
                        "earlier_detector_verdicts": votes,
                        "earlier_days_seen": seen,
                    }
                    for d, ticket, role, score, flag, done, votes, seen in result
                ]
            db.commit()
            return report
        except Exception:
            db.rollback()
            raise
