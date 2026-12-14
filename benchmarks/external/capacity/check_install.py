"""Recheck an installed offline command and quota advisor on alias-only input."""

from __future__ import annotations

import hmac
import json
import secrets
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

from auth_prepare import truth
from flow_independent import check

from dynamic_immunity.control.access_allocation import compare


def run(root):
    key = secrets.token_bytes(32)

    @lru_cache(maxsize=60000)
    def alias(kind, value):
        return hmac.digest(key, f"{kind}/{value}".encode(), "sha256").hex()

    with TemporaryDirectory(dir=root) as folder:
        dst = Path(folder) / "sample.jsonl"
        n = 0
        with dst.open("w") as f, (root / "replay/contacts.tsv").open() as src:
            for line in src:
                t, k, o, d, ok, fail = map(int, line.split())
                if t >= 30:
                    break
                item = {
                    "window": t,
                    "actor": alias("actor", k),
                    "origin": alias("host", o),
                    "destination": alias("host", d),
                    "successes": ok,
                    "failures": fail,
                }
                print(json.dumps(item, separators=(",", ":")), file=f)
                n += 1
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "dynamic_immunity",
                "access-review",
                str(dst),
                "--show-references",
            ],
            capture_output=True,
            timeout=480,
            check=True,
        )
        ordinary = json.loads(result.stdout)
        experimental = compare(dst, 31 * 28800, True)
        marker = Path(folder) / "marks.jsonl"
        labels, _ = truth(root, 0, 30)
        with marker.open("w") as out:
            for shift, actors in labels.items():
                for actor in actors:
                    print(
                        json.dumps({"window": shift, "actor": alias("actor", actor)}),
                        file=out,
                    )
        cmd = [
            sys.executable,
            "-I",
            "-m",
            "dynamic_immunity",
            "access-review",
            str(dst),
            "--compare-budget",
            "--markers",
            str(marker),
        ]
        marked = json.loads(subprocess.check_output(cmd, timeout=480))
        check(marked["comparison_only"] and marked["comparable_days"] == 9)
        check(marked["evaluation"]["total_marked"] == 72)
        check("references" not in str(marked))
        for x, y in zip(marked["shifts"], experimental["shifts"], strict=True):
            check(x["selected"] == y["selected"])
            for method, order in y["references"].items():
                truth_set = {alias("actor", a) for a in labels[x["window"]]}
                check(x["matches"][method] == len(truth_set.intersection(order)))
        check(not experimental["policy_changed"] and not ordinary["policy_changed"])
        check(len(experimental["shifts"]) == 30)
        for before, after in zip(
            ordinary["shifts"], experimental["shifts"], strict=True
        ):
            check(
                before["window"] == after["window"]
                and before["references"] == after["references"]["fixed"]
            )
        for i in range(1, 10):
            check(set(experimental["days"][i]["selected"].values()) == {30})
        print(
            "Installed reference order matched",
            n,
            len(experimental["shifts"]),
            "windows",
        )


if __name__ == "__main__":
    run(Path(sys.argv[1]))
