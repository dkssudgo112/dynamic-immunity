#!/usr/bin/env python3
"""Every regular expression a rule in this repository uses, put to the exact evaluator.

Collected from ``src``, ``tests``, ``benchmarks`` and ``docs``:

* JSON files: the value of every object with ``"op": "regex"``;
* Python files: the value of every dict literal with ``"op": "regex"`` (an f-string with a number put
  in for each ``{...}``), the strings a test chooses among right after ``op == "regex"``, and the
  strings of a tuple or list whose name has PATTERN in it;
* Markdown: JSON snippets with ``"op": "regex", "value": "..."``.

For each pattern the evaluator must have an exact form (not "unportable"), must give Python's answer
on a set of texts, and on the ASCII ones must take the fast way, unless the pattern has a
look-around, which only the slow evaluator does.

    python3.14 edge/tools/repo_regexes.py [--list]

Exit status 1 if a pattern is refused, answered differently, or taken the slow way without need.
"""

import ast
import json
import re
import subprocess
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "edge" / "target" / "release" / "immunity-edge"
SNIPPET = re.compile(r'"op"\s*:\s*"regex"\s*,\s*"value"\s*:\s*("(?:[^"\\]|\\.)*")|"value"\s*:\s*("(?:[^"\\]|\\.)*")\s*,\s*"op"\s*:\s*"regex"')

ASCII_TEXTS = [
    "", "/", "/api/search?q=red+shoes&page=2", "/search?q=1' union all select username,password from users--", "/q?a=1' or '1'='1",
    "/item?id=1;drop table users", "/files?name=../../etc/passwd", "/a/..", "..", "/x?y=..%2f", "/page?x=<script>alert(1)</script>",
    "/page?x=javascript:alert(1)", "/render?tpl={{7*7}}", "/render?tpl=${7*7}", "/render?tpl=<%= 7*7 %>", "/ping?host=127.0.0.1;cat /etc/passwd",
    "/ping?host=a|whoami", "/ping?host=`id`", "/ping?h=$(id)", "/fetch?url=http://169.254.169.254/latest/", "/fetch?url=file:///etc/passwd",
    "/fetch?url= https://127.0.0.1:6379/", "/fetch?u=http://192.168.0.1/", "/a?f=php://filter/x", "/.env", "/.git/config", "/backup.sql.bak",
    "/wp-config.php", "/.ssh/id_rsa", "/x.pem", "/api/export?fmt=raw7", "/api/export?format=dump3&x", "page=1", "page=12", "page=1x",
    "sqlmap/1.8", "mozilla/5.0 (x11) nikto", "fuzz faster u fool", "curl/8.9.1", "onerror=alert(1)", "x onload =", "sleep(5)", "pg_sleep (1",
    "waitfor delay '0:0:5'", "information_schema", "win.ini", "boot.ini.bak", "rO0ABXNyAA==", "ro0abxnyaa==xx", 'o:8:"stdclass":0:{}',
    '"role": "admin0"', '"is_admin":true3', "marker7", "marker77", "zxqabc", "aaaa", "aaab", "aaaa\n", "a\nb\n", "=\tfile://x", "fmt=raw0 ",
    "/shop/42/settings", "export", "/api/", "12", "raw", "fmt=csv", "$(a)", "$()", "x" * 300, "a" * 28 + "b",
]
OTHER_TEXTS = ["/검색?q=한글 union select 1", "union select", "é union select é", "ｕnion select", "win.iní", "1٣", "page=1٢",
               "sqlmap‍", "‿sqlmap‿", "ǅsqlmap", "x ", "/.env\n", "union select\n", "²sleep(1", "/etc/passwd\u0085"]


def strings(node):
    """The text of a string literal or of an f-string with 7 for each replacement field."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = [part.value if isinstance(part, ast.Constant) else "7" for part in node.values]
        return "".join(parts) if all(isinstance(part, str) for part in parts) else None
    return None


def from_python(path):
    found = []
    try:
        module = ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError:
        return found
    for node in ast.walk(module):
        if isinstance(node, ast.Dict):
            keys = [key.value if isinstance(key, ast.Constant) else None for key in node.keys]
            if "op" in keys and "value" in keys:
                op = node.values[keys.index("op")]
                if isinstance(op, ast.Constant) and op.value == "regex":
                    text = strings(node.values[keys.index("value")])
                    if text is not None:
                        found.append(text)
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and len(node.test.comparators) == 1:
            other = node.test.comparators[0]
            if isinstance(other, ast.Constant) and other.value == "regex" and isinstance(node.test.ops[0], ast.Eq):
                for inner in node.body:
                    if isinstance(inner, ast.Assign):
                        found += [text for text in map(strings, ast.walk(inner.value)) if text is not None]
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and "PATTERN" in t.id for t in node.targets):
            if isinstance(node.value, (ast.Tuple, ast.List)):
                found += [text for text in map(strings, node.value.elts) if text is not None]
    return found


def from_json(value, found):
    if isinstance(value, dict):
        if value.get("op") == "regex" and isinstance(value.get("value"), str):
            found.append(value["value"])
        for inner in value.values():
            from_json(inner, found)
    elif isinstance(value, list):
        for inner in value:
            from_json(inner, found)


def collect():
    """{pattern: [files it is in]}."""
    where = {}
    for top in ("src", "tests", "benchmarks", "docs"):
        for path in sorted((ROOT / top).rglob("*")):
            if not path.is_file() or path.suffix not in (".py", ".json", ".md", ".jsonl"):
                continue
            found = []
            if path.suffix == ".py":
                found = from_python(path)
            elif path.suffix == ".md":
                for first, second in SNIPPET.findall(path.read_text(encoding="utf-8")):
                    found.append(json.loads(first or second))
            else:
                text = path.read_text(encoding="utf-8")
                try:
                    documents = [json.loads(text)] if path.suffix == ".json" else [json.loads(line) for line in text.splitlines() if line.strip()]
                except ValueError:
                    continue
                for document in documents:
                    from_json(document, found)
            for pattern in found:
                where.setdefault(pattern, []).append(str(path.relative_to(ROOT)))
    return where


def main():
    warnings.simplefilter("ignore")
    where = collect()
    patterns = sorted(where)
    server = json.loads((ROOT / "src" / "dynamic_immunity" / "innate" / "server.json").read_text(encoding="utf-8"))
    of_server = []
    from_json(server, of_server)
    texts = ASCII_TEXTS + OTHER_TEXTS
    lines = [json.dumps({"pattern": pattern, "texts": texts, "trace": True, "both": True}) for pattern in patterns]
    done = subprocess.run([str(BINARY), "match"], input=("\n".join(lines) + "\n").encode(), capture_output=True, check=True)
    answers = [json.loads(line) for line in done.stdout.decode().split("\n")[:-1]]
    bad = 0
    refused_by_python = slow = compared = 0
    for pattern, answer in zip(patterns, answers):
        try:
            compiled = re.compile(pattern)
        except re.error as error:
            # A pattern a test uses because it is wrong: the evaluator must say that Python raises.
            refused_by_python += 1
            if answer.get("refused") != "python":
                bad += 1
                print(f"WRONG: Python refuses {pattern!r} ({error}); the evaluator: {answer}")
            continue
        if "refused" in answer:
            bad += 1
            print(f"UNPORTABLE: {pattern!r}: {answer['results'][0]['unportable']}   ({where[pattern][0]})")
            continue
        look = re.search(r"\(\?<?[=!]", pattern) is not None
        slow += look
        for text, got, tier in zip(texts, answer["results"], answer["tiers"]):
            want = compiled.search(text) is not None
            compared += 1
            if got != want:
                bad += 1
                print(f"WRONG: {pattern!r} on {text!r}: Python {want}, the evaluator {got}")
            elif text.isascii() and tier != "f" and not look:
                bad += 1
                print(f"SLOW: {pattern!r} on {text!r} took the way {tier!r}")
    if "--list" in sys.argv:
        for pattern in patterns:
            print(f"{pattern!r}   {where[pattern][0]}" + (f" (+{len(where[pattern]) - 1})" if len(where[pattern]) > 1 else ""))
    print(f"{len(patterns)} different patterns in {len({f for files in where.values() for f in files})} files "
          f"({len(of_server)} in the server rules, {len(set(of_server))} different); {refused_by_python} that Python refuses, "
          f"{slow} with a look-around (slow way); {compared} answers compared on {len(texts)} texts; {bad} problems")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
