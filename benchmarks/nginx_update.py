"""Exercise a real nginx binary replacement in a private directory, with a simulated local approver.

Only the official upstream advisory page is downloaded. Supply two already verified
nginx executables. Neither is installed on the system and no listener is started.
"""
import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from dynamic_immunity import config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import monitor, nginx
from dynamic_immunity.outbox import Outbox


def exercise(old: Path, new: Path) -> dict:
    snapshot = nginx.fetch_page()
    with tempfile.TemporaryDirectory(prefix="isolated-nginx-") as folder:
        root = Path(folder)
        home = root / ".immunity"
        for name, binary in (("before", old), ("current", old), ("next", new)):
            shutil.copy(binary, root / name)
        (root / "logs").mkdir()
        (root / "nginx.conf").write_text("events { worker_connections 32; }\nhttp {}\n")
        current = str(root / "current")
        probe = {"binary": current}
        plan = {"command": [sys.executable, "-c", "import shutil; shutil.copy('next', 'current')"],
                "cwd": folder, "verify": [current, "-t", "-p", folder + "/", "-c", "nginx.conf"],
                "rollback": [sys.executable, "-c", "import shutil; shutil.copy('before', 'current')"],
                "watch": {"source": "nginx", "ecosystem": "nginx", "package": "nginx"}}
        config.init_home(home, {"feeds": {"nginx": probe}, "updates": {"test-update": plan}})
        engine = Engine.open(home)
        try:
            box = Outbox(home, engine.config, engine.store)
            worker = Defender(engine, Roster(engine.config, providers=[]), box)
            before = nginx.installed(probe)
            first = monitor.scan(engine, box, nginx_fetch=lambda: snapshot)
            if first["errors"] or len(box.pending()) != 1 or nginx.installed(probe) != before:
                raise RuntimeError("expected exactly one pending approval and the original binary")
            request = box.pending()[0]
            if not box.decide(request["id"], "approved", "simulated-operator", "isolated-test"):
                raise RuntimeError("test approval could not be recorded")
            worker.tick()
            receipt = engine.store.get("update_last", {})
            after = nginx.installed(probe)
            reviewed = nginx.parse(snapshot, after)
            remaining = [row for row in reviewed if row["fixed"]]
            if not receipt.get("verified") or remaining or after == before:
                raise RuntimeError("verification did not confirm a fixed release")
            return {"source": nginx.URL, "page_sha256": hashlib.sha256(snapshot.encode()).hexdigest(),
                    "before": before, "matched_fixable": sum(len(n["ids"]) for n in first["notices"] if n["fixed"]),
                    "after": after, "remaining_fixable": len(remaining),
                    "separate_manual_review": [row["id"] for row in reviewed if not row["fixed"]],
                    "approval": "simulated local decision", "verified": True, "system_install": False}
        finally:
            engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    args = parser.parse_args()
    print(json.dumps(exercise(args.old, args.new), indent=2))
