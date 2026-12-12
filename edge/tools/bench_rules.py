#!/usr/bin/env python3
"""How long the exact evaluator takes for the server rules that ship with the engine.

    PYTHONPATH=src python3.14 edge/tools/bench_rules.py [--repeat 200000]

The views are the engine's own (``http_event``) for an ordinary request, for the same request with
Korean text in it, and for one with a body. Each rule is evaluated ``--repeat`` times in one process;
the figure is nanoseconds for one ``Matcher::matches``, and the sum is what one request costs when
every rule is tried. Python's time for the same rules (``Rule.matches``) is printed beside it.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from dynamic_immunity import rules
from dynamic_immunity.events import http_event

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "edge" / "target" / "release" / "immunity-edge"
HEADERS = {"Host": "shop.example", "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36",
           "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-GB,en;q=0.9"}
REQUESTS = {
    "ASCII": ("GET", "/api/search?q=red+shoes&page=2&sort=price&category=winter_sale", HEADERS, b""),
    "Korean": ("GET", "/api/search?q=빨간+운동화+세일&page=2&sort=가격&category=겨울_할인", HEADERS, b""),
    "ASCII with a body": ("POST", "/api/orders/7f3a/items", {**HEADERS, "Content-Type": "application/json"},
                          json.dumps({"sku": "A-1042", "quantity": 2, "note": "leave at the door, ring twice", "gift": False}).encode()),
    "Korean with a body": ("POST", "/api/orders/7f3a/items", {**HEADERS, "Content-Type": "application/json"},
                           json.dumps({"sku": "A-1042", "quantity": 2, "note": "문 앞에 두고 벨을 두 번 눌러 주세요", "gift": False}, ensure_ascii=False).encode()),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repeat", type=int, default=200_000)
    args = parser.parse_args()
    server = json.loads((ROOT / "src" / "dynamic_immunity" / "innate" / "server.json").read_text(encoding="utf-8"))
    print(f"{len(server)} server rules, {sum(json.dumps(rule['match']).count('regex') for rule in server)} regular expressions; "
          f"{args.repeat} evaluations of each rule")
    for name, (method, target, headers, body) in REQUESTS.items():
        view = json.loads(json.dumps(http_event(method, target, headers, body, "203.0.113.7").view))
        lines = [json.dumps({"match": rule["match"], "view": view, "repeat": args.repeat, "trace": True}) for rule in server]
        done = subprocess.run([str(BINARY), "match"], input=("\n".join(lines) + "\n").encode(), capture_output=True, check=True)
        answers = [json.loads(line) for line in done.stdout.decode().split("\n")[:-1]]
        compiled = [rules.Rule.from_dict(rule) for rule in server]
        for rule, answer in zip(compiled, answers):
            assert answer["result"] == rule.matches(view), (rule.id, answer)
        rounds = max(1, args.repeat // 100)
        started = time.perf_counter()
        for _ in range(rounds):
            for rule in compiled:
                rule.matches(view)
        python = (time.perf_counter() - started) / rounds * 1e9
        total = sum(answer["ns"] for answer in answers)
        tiers = sorted({answer.get("tier", "-") for answer in answers})
        print(f"\n{name}: target {view['target']!r}, body of {len(view['body'])} characters")
        print(f"  all {len(server)} rules: {total} ns here ({total / len(server):.0f} ns a rule), {python:.0f} ns in Python; ways taken: {', '.join(tiers)}")
        slowest = sorted(zip(answers, server), key=lambda pair: -pair[0]["ns"])[:4]
        print("  slowest: " + ", ".join(f"{rule['id'].removeprefix('innate.srv.')} {answer['ns']} ns" for answer, rule in slowest))
    # A stream of requests that are all different: nothing is remembered from one to the next.
    words = ["빨간", "운동화", "세일", "겨울", "할인", "가격", "신발", "모자", "장갑", "코트"]
    for name, make in (("different ASCII requests", lambda i: f"/api/search?q=red+shoes+{i}&page={i % 9}&sort=price&category=winter_sale"),
                       ("different Korean requests", lambda i: f"/api/search?q={words[i % 10]}+{words[i // 10 % 10]}+{i}&page={i % 9}&sort=가격")):
        views = [json.loads(json.dumps(http_event("GET", make(i), HEADERS, b"", "203.0.113.7").view)) for i in range(500)]
        line = json.dumps({"rules": [rule["match"] for rule in server], "views": views, "repeat": max(1, args.repeat // 500)})
        done = subprocess.run([str(BINARY), "match"], input=(line + "\n").encode(), capture_output=True, check=True)
        answer = json.loads(done.stdout.decode())
        print(f"\n{name} (500, each seen once a round): all {len(server)} rules on one request: {answer['ns']} ns")
    return 0


if __name__ == "__main__":
    sys.exit(main())
