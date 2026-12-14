"""Exercise the installed model path on the origin-form subset of the ECML static fixtures."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile

from dynamic_immunity import config, edge
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import web_install
from dynamic_immunity.innate.web_profile import require, RULE_ID
from web_cases import cases


def files(root, folder):
    skipped = {"train": 0, "test": 0}
    with ExitStack() as stack:
        streams = {part: stack.enter_context((folder / part).open("w", encoding="utf-8"))
                   for part in ("train", "test")}
        for phase, _, label, method, target, headers, body in cases(root, "ecml"):
            if not target.startswith("/"):
                skipped[phase] += 1
                continue
            row = {"target": target, "method": method, "content_type": headers.get("content-type", ""),
                   "body": body.decode("utf-8"), "positive": label}
            streams[phase].write(json.dumps(row)+"\n")
    return skipped


def replay(home, directory):
    config.init_home(home, {"mode": "observe", "defender": {"providers": []}})
    engine = Engine(home)
    try:
        trial = web_install.prepare(engine, "transfer", directory/"test", calibrate=directory/"train")
        status = {"evidence": trial["evidence"], "eligible": bool(trial["proof"])}
        if not trial["proof"]:
            return status
        require(not engine._web_profile)
        web_install.change(engine, trial["proof"])
        engine.store.close()
        engine = Engine(home)
        require(edge.snapshot(engine)["format"] == 2)
        positive = clean = 0
        for _, _, _, event, pos, _ in web_install._records(directory/"test", b"0"*32, labeled=True):
            result = engine.evaluate(event)
            require(not result.blocked)
            if any(r.rule == RULE_ID for r in result.reasons):
                positive += int(pos)
                clean += int(not pos)
        require(positive == trial["evidence"]["additional"] and not clean)
        status["restart_gain"] = positive
        web_install.change(engine, trial["proof"], withdraw=True)
        status["withdrawn"] = not engine._web_profile
        return status
    finally:
        engine.store.close()


def run(root):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        skipped = files(root, directory)
        return {"excluded_non_origin_form": skipped, "profile": replay(directory/"site", directory)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(run(parser.parse_args().root), sort_keys=True, indent=2))
