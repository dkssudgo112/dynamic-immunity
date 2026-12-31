"""Versions: when a published vulnerability names a package of the application, write down the version that ends it and ask.

    find     every place in the source where the version of the package is written
    better   the lowest version above it that OSV knows no vulnerability of
    draft    a branch in which only those numbers differ, and an approval request (``ops.patch`` merges it)

No model takes part, and nothing is installed. A version that is guarded by checksums or repeated in a lock file cannot be
changed by hand: only the package manager can, so the operator gets the command instead. Versions that stay within the same
major version go first, all in one request. The others may need changes of the code, so they get a request of their own.

One request is open at a time. A new vulnerability replaces it by one that covers both. What a person declined is not asked
again until another vulnerability names the package. What nobody answered within a week is.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from .. import weak_spots
from ..feeds import osv
from . import patch

KEY = "version_drafts"
PLAIN = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,4}")       # anything else has rules of its own for what comes after what
NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._-]{0,120}")
STEPS, DETAILS = 6, 400
RED = "the project's tests fail with the new versions"
LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")


def on(engine: Any) -> bool:
    return (engine.config.get("patch") or {}).get("versions") is True


def _order(version: str) -> tuple[int, ...]:
    """Where a plain version stands. Empty for one that is not plain. 1.2 and 1.2.0 are the same."""
    parts = [int(p) for p in version.split(".")] if PLAIN.fullmatch(version) else []
    return tuple(parts + [0] * (5 - len(parts))) if parts else ()


def _major(entry: dict[str, Any]) -> bool:
    """Whether the step may break something. Below 1.0 the second number says so."""
    old, new = _order(entry["from"]), _order(entry["to"])
    return old[0] != new[0] or old[0] == 0 and old[1] != new[1]


def _key(ecosystem: str, name: str, version: str) -> str:
    return json.dumps([ecosystem, name.lower(), version])


def find(root: Path) -> dict[str, list[Path]]:
    places: dict[str, list[Path]] = {}
    for ecosystem, name, version, path in osv.pins(root):
        here = places.setdefault(_key(ecosystem, name, version), [])
        if path not in here:
            here.append(path)
    return places


def _command(root: Path, path: Path, entry: dict[str, Any]) -> str:
    """How to change a version that is not just a number in a file. An empty string if it is."""
    name, to, file = entry["name"], entry["to"], path.name.lower()
    if file == "uv.lock":
        return f"uv lock --upgrade-package {name}=={to}"
    if file == "poetry.lock":
        return f"poetry update {name}"
    if file == "package-lock.json":
        return f"npm update {name}"
    if file == "package.json":
        folders = [path.parent, *(p for p in path.parent.parents if p == root or root in p.parents)]
        return f"npm install {name}@{to}" if any((folder / lock).exists() for folder in folders for lock in LOCKS) else ""
    if file.startswith("requirements"):
        try:
            return f"pip-compile --generate-hashes --upgrade-package {name}=={to}" if b"--hash" in path.read_bytes() else ""
        except OSError:
            return f"change {path.name}"
    return f"change {path.name}"


def better(ecosystem: str, name: str, version: str, fetch: Any = None) -> tuple[str | None, list[str]]:
    """The lowest version above this one without a known vulnerability, and the CVEs that it ends.

    An empty string means that nobody has published one, or that the versions of the package cannot be compared. None means
    that OSV could not be asked."""
    at, cves = version, []
    for _ in range(STEPS if _order(version) else 0):
        errors: list[str] = []
        rows = osv.query([{"name": name, "ecosystem": ecosystem, "version": at}], fetch, DETAILS, errors, include_fixes=True)
        if any(e not in ("OSV stale or mismatched advisory",) and "limit" not in e for e in errors):
            return None, []
        if any("limit" in e for e in errors) or any(osv.malicious_id(r) for r in rows):
            return "", []
        rows = [r for r in rows if "releases" in r]
        if not rows:
            return (at if at != version else ""), cves
        if at == version:
            cves = sorted({c for r in rows for c in [r["id"], *r.get("aliases", [])] if re.fullmatch(r"CVE-\d{4}-\d{4,}", c)})
        # One vulnerability can be fixed on several branches. The first fix above this version is the nearest.
        nearest = [min((v for v in r["releases"] if _order(v) > _order(at)), key=_order, default="") for r in rows]
        if "" in nearest:
            return "", []
        at = max(nearest, key=_order)
    return "", []


def _rewrite(text: str, file: str, name: str, old: str, new: str) -> str:
    if file.lower() == "package.json":
        return re.sub(r'("%s"\s*:\s*")%s(?=")' % (re.escape(name), re.escape(old)), lambda m: m[1] + new, text)
    lines = text.splitlines(keepends=True)
    for number, line in enumerate(lines):
        pin = osv._PIN.match(line)
        if pin and pin[1].lower() == name.lower() and pin[2] == old:
            lines[number] = line[:pin.start(2)] + new + line[pin.end(2):]
    return "".join(lines)


def _say(entry: dict[str, Any]) -> str:
    known = entry["cves"] or entry["ids"]
    return (f"{entry['name']} {entry['from']} -> {entry['to']} ({', '.join(known[:3])}{f' and {len(known) - 3} more' if len(known) > 3 else ''})"
            + (", another major version: read what changed" if _major(entry) else ""))


def _draft(engine: Any, outbox: Any, root: Path, wanted: list[dict[str, Any]], places: dict[str, list[Path]]) -> tuple[dict[str, Any] | None, str]:
    """A branch with the new numbers, and the question about it. Else the reason why there is none."""
    code, top = patch._git(root, "rev-parse", "--show-toplevel")
    if code != 0:
        return None, "the code is in no git repository that this account may use"
    repo, prefix = Path(top), patch._git(root, "rev-parse", "--show-prefix")[1]
    identifier = "fix-" + uuid.uuid4().hex[:8]
    branch, tree = f"immunity/{identifier}", Path(tempfile.mkdtemp(prefix="immunity-patch-")) / "tree"
    _, base = patch._git(repo, "rev-parse", "HEAD")
    if patch._git(repo, "worktree", "add", "-b", branch, str(tree), "HEAD")[0] != 0:
        return None, "no working copy of the code could be made"
    try:
        for entry in wanted:
            for path in places[_key(entry["ecosystem"], entry["name"], entry["from"])]:
                file = tree / prefix / path.relative_to(root)
                try:
                    text = "" if file.is_symlink() else file.read_bytes().decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                if not text:
                    continue
                file.write_bytes(_rewrite(text, file.name, entry["name"], entry["from"], entry["to"]).encode("utf-8"))
        patch._git(tree, "add", "-u")
        title = f"Raise {wanted[0]['name']} {wanted[0]['from']} to {wanted[0]['to']}" if len(wanted) == 1 else \
            f"Raise {len(wanted)} packages with published vulnerabilities"
        said = "\n".join("- " + _say(e) for e in wanted)
        if patch._git(tree, *patch.AUTHOR, *patch.HOOKS, "commit", "-m", f"{title}\n\n{said}\n\nPrepared by Dynamic Immunity; merge only after review.")[0] != 0:
            return None, patch._discard(repo, tree, branch, "the versions are not in a commit yet, so there is nothing to change")["error"]
        _, commit = patch._git(tree, "rev-parse", "HEAD")
        _, stat = patch._git(repo, "diff", "--stat", f"{base}..{commit}")
        settings, tests = engine.config.get("patch") or {}, "not configured"
        if settings.get("test_command"):
            tests = patch.NOT_RUN
            if weak_spots.tested_first(engine):
                if patch._test(settings["test_command"], tree, float(settings.get("timeout", 1800)))[0] != 0:
                    return None, patch._discard(repo, tree, branch, RED)["error"]
                patch._git(tree, "reset", "-q", "--hard")
                tests = "passed"
    except BaseException:
        patch._discard(repo, tree, branch, "")
        raise
    record = {"id": identifier, "repo": str(repo), "branch": branch, "worktree": str(tree), "base": base, "commit": commit,
              "weakness": title, "by": "versions", "tests": tests, "proof": "", "review": "", "rounds": 1, "stat": stat[-800:],
              "packages": [e["name"] for e in wanted], "created": time.time()}
    patch.ask(engine, outbox, record, title, (
        f"Branch {branch} in {repo.name}\nOnly version numbers change, and no model took part.\n{said[:900]}\nTests: {tests}\n"
        f"Review with: git diff {base[:10]}..{commit[:10]}\n"
        "The merge changes the file. " + ("patch.deploy_command runs after it and has to install the packages." if settings.get("deploy_command")
                                          else "Then install the packages and restart the service.")))
    return record, ""


def prepare(engine: Any, outbox: Any, matches: dict[tuple[str, str, str], list[str]], fetch: Any = None) -> dict[str, Any]:
    """Look at the packages that a feed check matched, and ask a person about the versions that end it."""
    root = weak_spots.source(engine)
    if root is None or not on(engine):
        return {"skipped": "nobody has said where the code is"}
    root, store = root.resolve(), engine.store
    places, patches = find(root), store.get("patches", {})
    book = {key: entry for key, entry in store.get(KEY, {}).items() if key in places}       # the rest is changed or gone
    for entry in book.values():
        became = patches.get(entry["patch"], {}).get("state")
        if entry["state"] == "asked" and became != "waiting for approval":
            entry["state"] = "new" if became in (None, "out of date", "expired", "merged") else "declined"        # merged, and the old number is back
    for (ecosystem, name, version), ids in sorted(matches.items()):
        key = _key(ecosystem, name, version)
        entry = book.get(key, {"ids": [], "state": "unknown"})
        if key not in places or not NAME.fullmatch(name) or entry["state"] != "unknown" and set(ids) <= set(entry["ids"]):
            continue
        to, cves = better(ecosystem, name, version, fetch)
        book[key] = entry = {"ecosystem": ecosystem, "name": name, "from": version, "to": to or "", "cves": cves, "patch": entry.get("patch", ""),
                             "ids": sorted({*ids, *entry["ids"]}), "state": "unknown" if to is None else "new" if to else "no fix"}
    for key, entry in book.items():         # what was in the way may be gone, and something else may be there now
        if entry["state"] in ("new", "by hand") and entry.get("why") != RED:
            entry["state"] = "by hand" if any(_command(root, path, entry) for path in places[key]) else "new"
    result: dict[str, Any] = {"packages": len(book)}
    fresh = [e for e in book.values() if e["state"] == "new"]
    easy = [e for e in fresh if not _major(e)]
    waiting = next((r for e in book.values() if (r := patches.get(e["patch"])) and r["state"] == "waiting for approval"), None)
    if easy and waiting:
        if outbox is not None and not outbox.withdraw(waiting.get("approval", "")):
            easy = []           # somebody has just answered. That comes first, and the next check sees to the rest
        else:
            patch.decline(engine, {"patch": waiting["id"]}, "replaced")
            waiting = None
            for entry in book.values():
                entry["state"] = "new" if entry["state"] == "asked" else entry["state"]
            easy = [e for e in book.values() if e["state"] == "new" and not _major(e)]
    wanted, problem = easy or ([] if waiting else fresh), ""
    if wanted:
        record, problem = _draft(engine, outbox, root, wanted, places)
        for entry in wanted:
            entry.update(state="asked", patch=record["id"]) if record else entry.update(state="by hand", why=problem)
        result.update({"patch": record["id"], "approval": record.get("approval")} if record else {"error": problem})
    hand = [e for e in book.values() if e["state"] == "by hand" and e.get("told") != e["to"]]
    if hand and outbox is not None:
        lines = []
        for entry in hand:
            entry["told"] = entry["to"]
            how = [c for path in places[_key(entry["ecosystem"], entry["name"], entry["from"])] if (c := _command(root, path, entry))]
            lines.append(f"{_say(entry)}: " + ("; ".join(dict.fromkeys(how)) or f"{entry.get('why') or 'change the number'}"))
        outbox.notify("patch", f"{len(hand)} package(s) need a new version that the guard cannot write", "\n".join(lines)[:1500], severity="warning")
    result["by_hand"] = len(hand)
    store.put(KEY, book)
    return result
