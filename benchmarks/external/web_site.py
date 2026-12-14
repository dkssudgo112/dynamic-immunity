"""Exercise trusted learning, independent validation, approval, restart and withdrawal on local CSIC data."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile

from dynamic_immunity import config, edge
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install as install
from dynamic_immunity.innate.web_profile import RULE_ID, require
from web_cases import cases


def inputs(root, folder):
    with ExitStack() as stack:
        outputs = {k: stack.enter_context((folder / k).open("w", encoding="utf-8")) for k in ("fit", "cal", "test")}
        for phase, _, positive, method, target, headers, body in cases(root, "csic"):
            if phase == "train":
                ref = hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body)
                phase = "cal" if ref.hexdigest()[:2] < "40" else "fit"
            record = {"method": method, "target": target, "body": body.decode("utf-8", "replace"),
                      "content_type": headers.get("content-type", ""), "positive": positive}
            outputs[phase].write(json.dumps(record)+"\n")


def run(folder, kind):
    home = folder / kind
    config.init_home(home, {"mode": "observe", "defender": {"providers": []}})
    engine = Engine(home)
    extra = [folder / "fit", folder / "cal"] if kind != "patterns" else []
    try:
        trial = install.prepare(engine, kind, folder / "test", *extra)
        require(not install.installed(engine))
        proof = trial["proof"]
        results = {"evidence": trial["evidence"], "eligible": bool(proof)}
        if not proof:
            return results
        install.change(engine, proof)
        engine.store.close()
        engine = Engine(home)
        require(edge.snapshot(engine)["format"] == 2)
        gains = old = false = 0
        with (folder / "test").open(encoding="utf-8") as f:
            for line in f:
                row = json.loads(line)
                event = http_event(row["method"], row["target"], {"content-type": row["content_type"]},
                                   row["body"], "192.0.2.1", dry_run=True)
                result = engine.evaluate(event)
                require(not result.blocked)
                if result.action not in ("deny", "decoy"):
                    continue
                if not row["positive"]:
                    false += 1
                elif any(r.rule == RULE_ID for r in result.reasons):
                    gains += 1
                else:
                    old += 1
        results["restart"] = {"additional": gains, "prior": old, "total_clean_hits": false}
        require(gains == trial["evidence"]["additional"] and old == trial["evidence"]["prior_positive"])
        install.change(engine, proof, withdraw=True)
        require(not engine._web_profile and edge.snapshot(engine)["format"] == 1)
        results["withdrawn"] = True
        return results
    finally:
        engine.store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        inputs(args.root, folder)
        return {kind: run(folder, kind) for kind in ("contract", "patterns", "context")}


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
