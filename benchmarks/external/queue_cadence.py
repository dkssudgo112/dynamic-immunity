"""Retrospective timing diagnostic using the six fixed later panels. No tuning or promotion."""

from __future__ import annotations

from collections import defaultdict
from itertools import groupby
import json
from pathlib import Path
import argparse

from queue_study import ROOT, read, report, load, check
from queue_eval import lineage
from queue_prepare import TEST
from dynamic_immunity.control.flow_queue import method
from hashlib import sha256


def measurements(labels, events):
    choices = [(w, s) for w, s, _ in events]
    sent = {(w, s): end for w, s, end in events}
    results = report(labels, choices)
    last = {}
    episodes = defaultdict(list)
    starts = {}
    for key, label in sorted(labels.items()):
        if label not in (1, 3):
            continue
        w, s = key
        if s not in last or w - last[s] > 6:
            starts[s] = key
        last[s] = w
        episodes[starts[s]].append(key)
    offered = {(w // 12, s): w for w, s in choices}
    hits = near = same_origin_later_hit = same_origin_other = 0
    for start, keys in episodes.items():
        eligible = [sent[k] for k in keys if k in sent]
        hits += int(bool(eligible))
        near += int(bool(eligible) and min(eligible) - (start[0] + 1) <= 3)
        w, s = start
        if start not in sent and (w // 12, s) in offered:
            later = offered[w // 12, s]
            same_origin_other += 1
            same_origin_later_hit += int(later > w and (later, s) in keys)
    check(len(episodes) == results["openings"] and len(sent) == len(choices))
    return dict(
        **results,
        episodes_seen=hits,
        notified_by_15_min=near,
        opening_missed_but_source_chosen=same_origin_other,
        same_episode_later_window=same_origin_later_hit,
        delivered_on_half_hour=sum(t % 12 == 6 for _, _, t in events),
    )


def calculate(work, panel):
    model = load(ROOT / "frozen.json")
    path, programs = lineage(model)
    main = load(ROOT / (panel + "-review.json"))
    rows, labels = read(work, panel)
    output = {}
    for name in (path[0], path[-1]):
        fn = method(name, programs)
        hourly = []
        split = []
        for h, group in groupby(rows, lambda row: row.window // 12):
            early = None
            ranks = {}
            for r in group:
                order = (
                    fn(r),
                    r.volume,
                    sha256(f"{r.window}/{r.source}".encode()).digest(),
                    r.window,
                    r.source,
                )
                if r.window % 12 < 6 and (not early or order > early):
                    early = order
                if r.source not in ranks or order > ranks[r.source]:
                    ranks[r.source] = order
            ordered = sorted(ranks.values(), reverse=True)
            selected = [(w, s, h * 12 + 12) for _, _, _, w, s in ordered[:2]]
            hourly.extend(selected)
            if early is not None:
                w, s = early[-2:]
                first = [(w, s, h * 12 + 6)]
                second = [v for v in selected if v[1] != s][:1]
                check(len(first) + len(second) == len(selected))
                split.extend(first + second)
            else:
                split.extend(selected)
        reference = measurements(labels, hourly)
        for field, value in main["outcomes"][name].items():
            check(reference[field] == value)
        alt = measurements(labels, split)
        check(alt["reviewed"] == reference["reviewed"])
        output[name] = {"hour": reference, "split": alt}
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--verify", choices=(*TEST, "all"))
    args = parser.parse_args()
    panels = TEST if args.verify in (None, "all") else (args.verify,)
    results = {}
    for key in panels:
        results[key] = calculate(args.work, key)
        if args.verify:
            check(results[key] == load(ROOT / "cadence.json")[key])
            print(key, "timing diagnostic verified", flush=True)
    if not args.verify:
        print(json.dumps(results, indent=2, sort_keys=True))
