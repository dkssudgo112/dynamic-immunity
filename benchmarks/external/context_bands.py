"""Replay the frozen context band experiments from a pinned SR-BH CSV."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from context_window import verify_training
from mixed_trace import read, replay

RESULT = Path(__file__).resolve().parents[1] / "results" / "context-bands.json"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory containing sr-bh.csv")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    args = parser.parse_args()
    replay(read(args.root, args.workers), json.loads(RESULT.read_text(encoding="utf-8")), verify_training)
