"""From raw CTU-13 media to exact decisions, with no imports from Dynamic Immunity.

Read only local, hash-pinned inputs. The research functions are interpreted arithmetically.
No eval, exec, general Python execution, provider, database, external model or stored count tables.
"""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal
from functools import lru_cache
import hashlib
import json
import operator
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results" / "network-review"
OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Gt: operator.gt,
    ast.Lt: operator.lt,
    ast.GtE: operator.ge,
    ast.LtE: operator.le,
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
}


def check(test):
    if not test:
        raise ValueError("source, program or independent replay differs")


def load(path):
    return json.loads(path.read_bytes())


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def arithmetic(code):
    check(len(code) <= 1800)
    body = ast.parse(code).body
    check(len(body) == 1 and isinstance(body[0], ast.FunctionDef) and body[0].name == "rank")

    def calc(node, variables):
        if isinstance(node, ast.Constant):
            check(type(node.value) is int and node.value.bit_length() <= 120)
            return node.value
        if isinstance(node, ast.Name):
            return variables[node.id]
        if isinstance(node, ast.Subscript):
            check(node.value.id == "counts" and type(node.slice.value) is int)
            return variables["counts"][node.slice.value]
        if isinstance(node, ast.BinOp):
            a, b = calc(node.left, variables), calc(node.right, variables)
            check(isinstance(a, int) and isinstance(b, int))
            result = OPS[type(node.op)](a, b)
            check(result.bit_length() <= 120)
            return result
        if isinstance(node, ast.Compare):
            check(len(node.ops) == 1)
            return OPS[type(node.ops[0])](calc(node.left, variables), calc(node.comparators[0], variables))
        if isinstance(node, ast.BoolOp):
            for part in node.values:
                v = calc(part, variables)
                if bool(v) == isinstance(node.op, ast.Or):
                    return v
            return v
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -calc(node.operand, variables)
        if isinstance(node, ast.Call):
            args = [calc(a, variables) for a in node.args]
            check(all(isinstance(a, int) for a in args))
            return {"min": min, "max": max, "abs": abs}[node.func.id](*args)
        raise ValueError("unsupported arithmetic")

    def block(lines, variables):
        for stmt in lines:
            if isinstance(stmt, ast.Assign):
                check(len(stmt.targets) == 1 and stmt.targets[0].id != "counts")
                variables[stmt.targets[0].id] = calc(stmt.value, variables)
            elif isinstance(stmt, ast.If):
                answer = block(stmt.body if calc(stmt.test, variables) else stmt.orelse, variables)
                if answer is not None:
                    return answer
            elif isinstance(stmt, ast.Return):
                check(len(stmt.value.elts) == 1)
                return calc(stmt.value.elts[0], variables)
            else:
                raise ValueError("unexpected statement")
        return None

    @lru_cache(maxsize=16000)
    def score(values):
        result = block(body[0].body, {"counts": values})
        check(type(result) is int and 0 <= result <= 1_000_000)
        return result

    return score


def records(path, meta):
    check(path.stat().st_size == meta["bytes"])
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    check(h.hexdigest() == meta["sha256"])
    with path.open("rt", encoding="ascii") as f:
        next(f)
        names = {}
        grouped = defaultdict(lambda: defaultdict(list))
        total = 0
        for raw in f:
            total += 1
            fields = raw.rstrip().split(",")
            if not fields[3].startswith("147.32."):
                continue
            start = datetime.fromisoformat(fields[0].replace("/", "-"))
            micro = int(Decimal(fields[1]) * 1_000_000)
            ending = (
                start.day * 86400
                + start.hour * 3600
                + start.minute * 60
                + start.second
                + (start.microsecond + micro) // 1_000_000
            )
            a = names.setdefault(fields[3], len(names))
            b = names.setdefault(fields[6], len(names))
            mark = fields[14].partition("-V")[0]
            y = {"flow=From-Botnet": 1, "flow=From-Normal": 2}.get(mark, 0)
            grouped[ending // 300][a].append(
                (ending, b, (fields[2], fields[7]), *map(int, fields[11:14]), micro // 1000, y)
            )
    return total, grouped


def reconstruct(groups):
    prior = {}
    for w in sorted(groups):
        current = groups.pop(w)
        prior = {key: g for key, g in prior.items() if key >= w - 6}
        peers = {a: {event[1] for event in events} for a, events in current.items()}
        use = Counter(dest for links in peers.values() for dest in links)
        for src, entries in current.items():
            n = len(entries)
            peer_set = peers[src]
            k = len(peer_set)
            times, targets, services, p, b, out, ms, y = zip(*entries)
            total = sum(b)
            sent = sum(out)
            history = [g[src] for g in prior.values() if src in g]
            known = set().union(*(pair[1] for pair in history))
            dests = Counter(targets)
            pairs = Counter(zip(targets, services))

            def pct(value):
                return value * 100 // n

            def peak(v):
                return pct(Counter(v).most_common(1)[0][1])

            def bits(value):
                return value.bit_length()

            result = [
                n,
                k,
                len(set(services)),
                len(pairs),
                pct(sum(s[0] == "tcp" for s in services)),
                pct(sum(s[0] == "udp" for s in services)),
                pct(sum(a > 0 and a == c for a, c in zip(b, out))),
                pct(p.count(1)),
                pct(sum(t < 1001 for t in ms)),
                pct(sum(v < 257 for v in b)),
                (sent * 100 // total if total else 0),
                peak(targets),
                peak(services),
                peak(b),
                pct(list(dests.values()).count(1)),
                len(set(times)),
                peak(times),
                max(times) - min(times),
                bits(n),
                bits(k),
                bits(sum(p)),
                bits(total),
                bits(total // n),
                bits(sum(p) // n),
                bits(sum(ms) // n),
                bits(sent // n),
                bits((total - sent) // n),
                len(history),
                prior.get(w - 1, {}).get(src, (0, None))[0],
                max([0] + [len(q) for _, q in history]),
                len(peer_set - known) * 100 // k,
                sum(a for a, _ in history) // max(1, len(history)),
                sum(use[v] for v in peer_set) // k,
                sum(use[v] == 1 for v in peer_set) * 100 // k,
                pct(len(set(b))),
                pct(pairs.most_common(1)[0][1]),
            ]
            yield (w, src, int(1 in y) + 2 * int(2 in y), tuple(min(255, v) for v in result))
        prior[w] = {a: (len(e), peers[a]) for a, e in current.items()}


def points(forest, x):
    result = 0
    for tree in forest:
        index = 0
        for _ in range(7):
            node = tree[index]
            if len(node) == 1:
                result += node[0]
                break
            index = node[2 + int(x[node[0]] > node[1])]
        else:
            raise ValueError("tree depth")
    return result


def replay(work, report):
    study = load(RESULTS / "frozen.json")
    forest = load(RESULTS / "trees.json")
    check(fingerprint(forest) == study["forest"] and fingerprint(study) == report["frozen"])
    programs = []
    for gen in study["turns"]:
        extra = [(arithmetic(t["code"]), t["cut"]) for t in gen["trials"] if t["id"] == gen["accepted"]]
        programs.append(extra)
    files = load(HERE / "flow_inputs.json")
    observed, checks = 0, 0
    for s in map(str, range(6, 13)):
        total, groups = records(work / "raw" / f"{s}.csv", files[s])
        rows = list(reconstruct(groups))
        evidence = report["inputs"][s].copy()
        fingerprint_expected = evidence.pop("sha256")
        check(evidence["total"] == total and fingerprint(dict(evidence, rows=rows)) == fingerprint_expected)
        observed += len(rows)
        expected = [report["controls"][label]["stats"][s] for label in ("anchor", "relaxed", "volume", "peers")]
        expected.extend(t["stats"][s] for t in report["generations"])
        decisions = [[] for m in expected]
        counts = [Counter() for m in expected]
        base = study["controls"]
        for w, a, y, x in rows:
            value = points(forest["trees"], x)
            hit = value > base["anchor"]["cut"]
            flags = [
                hit,
                value > base["relaxed"]["cut"],
                x[18] > base["volume"]["cut"],
                x[19] > base["peers"]["cut"],
            ]
            for program in programs:
                if program:
                    method, threshold = program[0]
                    hit = hit or method(x) > threshold
                flags.append(hit)
            for i, take in enumerate(flags):
                if take:
                    decisions[i].append((w, a))
                    counts[i][y] += 1
        for original, selected, cnt in zip(expected, decisions, counts, strict=True):
            check(original["decisions"] == fingerprint(sorted(selected)))
            check((original["tp"], original["fp"], original["unconfirmed"]) == (cnt[1], cnt[2], cnt[0] + cnt[3]))
            checks += 1
        print("verified capture", s, len(rows), flush=True)
    print("verified decisions", checks, "source windows", observed)


if __name__ == "__main__":
    replay(Path(sys.argv[1]), load(RESULTS / "audit.json"))
