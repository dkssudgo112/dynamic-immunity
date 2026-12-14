"""Follow-up to pooled monitoring. Freeze changes at noon on the second day and rescore later events."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from adaptation import connect
from web_cases import sr_cases
from dynamic_immunity.innate import web_transfer as transfer
from dynamic_immunity.innate.web_profile import require
from dynamic_immunity import memory

NOON = 18 * 86400 + 12 * 3600


def run(root, directory, history):
    db = connect(directory, "sr-bh")
    events = db.execute("SELECT ref,positive,blocked,fields FROM cases WHERE phase='test' ORDER BY rowid")
    pilots, later = [], []
    for phase, tick, label, method, target, _, body in sr_cases(root):
        if phase != "test":
            continue
        ref, pos, blocked, raw = next(events)
        require(label == bool(pos) and ref == hashlib.sha256(
            method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).digest())
        (pilots if tick < NOON else later).append((ref, pos, blocked, raw))
    require(next(events, None) is None and len(pilots)+len(later)==608791)
    original = json.loads(history.read_bytes())["patterns"]
    veto = set(map(tuple, original))
    known = set(r[0] for r in db.execute("SELECT ref FROM cases WHERE phase!='test'"))
    db.close()
    for ref, pos, blocked, raw in pilots:
        known.add(ref)
        if not pos:
            veto.difference_update(transfer.pieces(json.loads(raw)))
    after = [p for p in original if tuple(p) in veto]
    headings = ("positive", "negative", "blocked", "cost", "gain", "extra", "novel_gain", "novel_extra")
    def measure(rows, patterns):
        flags = transfer.Matcher(patterns)
        out = dict.fromkeys(headings, 0)
        seen = set(known)
        for ref, pos, blocked, raw in rows:
            out["positive" if pos else "negative"] += 1
            if blocked:
                out["blocked" if pos else "cost"] += 1
            elif flags.hit(json.loads(raw)):
                out["gain" if pos else "extra"] += 1
                if ref not in seen:
                    out["novel_gain" if pos else "novel_extra"] += 1
            seen.add(ref)
        return out
    return {"pilot_rows": len(pilots), "remaining": len(after), "fingerprint": memory.fingerprint(after),
            "later_original": measure(later, original), "later_recalibrated": measure(later, after)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("root", "directory", "history"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.root, args.directory, args.history), sort_keys=True, indent=2))
