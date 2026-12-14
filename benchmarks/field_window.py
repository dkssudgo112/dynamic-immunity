"""Read a fixed interval of the long-running local reporting service. Aggregate outcomes only."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dynamic_immunity import outcomes
from dynamic_immunity.store import Store


def window(root, hours):
    if type(hours) is not int or not 1 <= hours <= 366 * 24 or not (root / "loopback-v1").is_file():
        raise ValueError("expected the local field fixture directory and a bounded number of hours")
    store = Store(root / "guard" / "immunity.db", read_only=True)
    try:
        first, last = store._all("SELECT MIN(ts),MAX(ts) FROM defense_outcomes WHERE source='loopback'")[0]
        if first is None or last - first < hours * 3600:
            raise ValueError("requested interval not yet observed")
        end = first + hours * 3600
        report = outcomes.continuity(store, first, end, "loopback")
        report["duration_hours"] = hours
        report["scope"] = "Loopback fixture, earliest retained interval, no model attribution"
        return report
    finally:
        store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()
    print(json.dumps(window(args.root, args.hours), indent=2, sort_keys=True))
