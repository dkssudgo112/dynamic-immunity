"""Pinned, offline transfer studies. These private scratch databases contain public benchmark inputs."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery
from dynamic_immunity.innate.web_profile import require
from features import crs_cases
from web_cases import cases, sr_cases

SOURCES = ("crs", "csic", "wcp")
TARGETS = ("ecml", "sr-bh")
VERSION = 1


def stream(root, site):
    if site == "crs":
        for record in crs_cases(root):
            yield "source", 0, *record[1:]
    elif site == "sr-bh":
        yield from sr_cases(root, include_labeled_history=True)
    else:
        yield from cases(root, site)


def cache(root, site, directory):
    dest = directory / (site + ".db")
    path = dest.with_suffix(".part")
    require(not path.exists() and not dest.exists())
    db = sqlite3.connect(path)
    counts = Counter()
    try:
        db.execute("CREATE TABLE source(site TEXT, version INTEGER, baseline TEXT)")
        db.execute("INSERT INTO source VALUES(?,?,?)", (site, VERSION, discovery.baseline("web")))
        db.execute("CREATE TABLE cases (phase TEXT, positive INTEGER, blocked INTEGER, ref BLOB, fields TEXT)")
        with guard() as engine:
            for phase, _, label, method, target, headers, body in stream(root, site):
                ref = hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).digest()
                if site in SOURCES:
                    if site == "wcp" and (phase == "test" or (phase == "group" and ref[0] >= 64)):
                        phase = "audit"
                    else:
                        phase = "source"
                event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000)
                decision = engine.evaluate(event)
                require(not event.view.get("unreadable") and not decision.shed)
                view = event.view
                # Never expose names of sites, headers, response metadata or the original IP.
                fields = [view["path"][:512], view["query"][:1024], view["body"][:1024],
                          [s.partition("=")[2][:200] for s in view["args"][:16]]]
                db.execute("INSERT INTO cases VALUES(?,?,?,?,?)", (phase, label, decision.blocked,
                           ref, json.dumps(fields, separators=(",", ":"))))
                counts[phase, int(label)] += 1
        db.execute("CREATE INDEX subset ON cases(phase,positive,blocked)")
        db.commit()
    finally:
        db.close()
    path.rename(dest)
    return sorted([*k, n] for k, n in counts.items())


def connect(directory, site):
    db = sqlite3.connect((directory / (site + ".db")).resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    require(db.execute("SELECT * FROM source").fetchall() == [(site, VERSION, discovery.baseline("web"))])
    return db


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("site", choices=SOURCES+TARGETS)
    args = parser.parse_args()
    print(args.site, cache(args.root, args.site, args.directory))
