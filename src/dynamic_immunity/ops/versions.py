"""Versions: when a published vulnerability names a package of the application, write down the version that ends it and ask.

    find     every place in the source where the version of the package is written
    better   the lowest version above it that OSV knows no vulnerability of
    consult  a model reads whether the code uses what is vulnerable and whether the new version breaks it, and adapts the code
    draft    a branch with the new numbers and that change, and an approval request (``ops.patch`` merges it)

The version itself is a fact on record and not a model's choice: a model may remember one that does not exist or does not fix
it. What it says about the code is shown to the person as its opinion. Without a model, or without room in the day's budget,
the question goes out and says so: an update does not wait for an opinion. Nothing is installed. A version that is guarded by
checksums or repeated in a lock file cannot be changed by hand: only the package manager can, so the operator gets the command
instead. Versions that stay within the same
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

from .. import sources, weak_spots, work
from ..defender import prompts
from ..defender.providers import ProviderError, extract_json
from ..feeds import osv
from . import patch

KEY = "version_drafts"
PLAIN = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,4}")       # anything else has rules of its own for what comes after what
NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._-]{0,120}")
STEPS, DETAILS = 6, 400
FITS = ("The weakness is in the packages named here, and their new versions, which are written already, end it. The change adapts the code to\n"
        "them. Check whether the code works with the new versions and whether ordinary use stays as it was.\n\n")
TOUCHED = "a model changed files of git itself"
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


def better(ecosystem: str, name: str, version: str, fetch: Any = None) -> tuple[str | None, list[str], str]:
    """The lowest version above this one without a known vulnerability, the CVEs that it ends, and what is published about them.

    An empty string means that nobody has published one, or that the versions of the package cannot be compared. None means
    that OSV could not be asked."""
    at, cves, about = version, [], ""
    for _ in range(STEPS if _order(version) else 0):
        errors: list[str] = []
        rows = osv.query([{"name": name, "ecosystem": ecosystem, "version": at}], fetch, DETAILS, errors, include_fixes=True)
        if any(e not in ("OSV stale or mismatched advisory",) and "limit" not in e for e in errors):
            return None, [], ""
        if any("limit" in e for e in errors) or any(osv.malicious_id(r) for r in rows):
            return "", [], ""
        rows = [r for r in rows if "releases" in r]
        if not rows:
            return (at if at != version else ""), cves, about
        if at == version:
            about = "\n\n".join(f"{r['id']}: {r.get('summary', '')}\n{r.get('details', '')[:700]}" for r in rows)[:4000]
            cves = sorted({c for r in rows for c in [r["id"], *r.get("aliases", [])] if re.fullmatch(r"CVE-\d{4}-\d{4,}", c)})
        # One vulnerability can be fixed on several branches. The first fix above this version is the nearest.
        nearest = [min((v for v in r["releases"] if _order(v) > _order(at)), key=_order, default="") for r in rows]
        if "" in nearest:
            return "", [], ""
        at = max(nearest, key=_order)
    return "", [], ""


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


def _task(entries: list[dict[str, Any]]) -> str:
    from ..defender.tools import wrap
    return "\n\n".join(f"{e['name']} ({e['ecosystem']}): {e['from']} now, {e['to']} next.\n{wrap(e.get('about', ''), 4000)}" for e in entries) + "\n"


def _judge(entries: list[dict[str, Any]], text: str) -> str:
    """Keep what a model said about each package. Returns its own words."""
    try:
        start = [m.start() for m in re.finditer(r'\{\s*"packages"', text)]        # the last one: the answer may quote code before
        rows = {str(r.get("name", "")).lower(): r for r in extract_json(text[start[-1]:] if start else "").get("packages") or [] if isinstance(r, dict)}
    except (ProviderError, AttributeError, TypeError):
        rows = {}
    for entry in entries:
        row = rows.get(entry["name"].lower(), {})
        for key in ("used", "breaks"):
            entry[key] = row[key] if row.get(key) in ("yes", "no") else "unknown"
        entry["words"] = str(row.get("why", ""))[:500]
    return _words([e for e in entries if e["name"].lower() in rows])


def _words(entries: list[dict[str, Any]]) -> str:
    return "\n".join(f"{e['name']}: {e.get('words', '')}" for e in entries)


def _code(root: Path, places: dict[str, list[Path]]) -> str:
    """What an opinion is about: the code as it is committed, without the files that hold the versions."""
    code, listed = patch._git(root, "ls-tree", "-r", "-z", "HEAD", "--", ".")
    if code != 0:
        return str(sources.snapshot(root)[0]["mark"])
    held = {path.relative_to(root).as_posix() for paths in places.values() for path in paths}
    return work.trait(sorted(line for line in listed.split("\0") if line.partition("\t")[2] not in held))


def _read(entry: dict[str, Any], mark: str) -> bool:
    """Whether somebody has read this code for this step already, and changed nothing in it."""
    last = entry.get("read") or {}
    return last.get("mark") == mark and last.get("to") == entry["to"] and set(entry["ids"]) <= set(last.get("ids", [])) and not last.get("changed")


def consult(defender: Any, root: Path, entries: list[dict[str, Any]], *, edit: bool = False) -> tuple[str, str]:
    """Have a model read what the packages mean for the code in ``root``, and with ``edit`` adapt it. Who did, or why nobody
    did, and its own words."""
    from ..defender.loop import pack_files
    roster, task = defender.roster, _task(entries)
    for entry in entries:
        entry.pop("used", None)
        entry.pop("breaks", None)
    author = roster.patcher() if edit else None
    reader = author or roster.explorer()
    if reader is None and not roster.usable("survey"):
        return "No model has looked at the code: none that may read it is connected.", ""
    if not defender.spare("patch" if author else "survey") or not defender._spend():
        return "No model has looked at the code: the rest of today's budget is kept for attacks.", ""
    system = prompts.VERSION_SYSTEM % (prompts.VERSION_EDIT if author else "")
    try:
        if author:
            text = author.patch(system, task, root, timeout=int((defender.engine.config.get("patch") or {}).get("timeout", 1800)))
        elif reader:
            text = reader.explore(system, task, root, timeout=900)
        else:
            hidden = roster.gateway.private_paths() | {defender.engine.home.resolve()}
            reply = roster.ask("survey", system, task + "\nThese are files of the project.\n\n" + pack_files(root, 80_000, exclude=hidden), timeout=600)
            return f"{reply.provider} has read part of the code.", _judge(entries, reply.text)
    except ProviderError:
        return "No model has looked at the code: it could not be reached.", ""
    return f"{reader.name} has read the code.", _judge(entries, text)


def _opinion(entry: dict[str, Any]) -> str:
    said = {"yes": "the code uses what is vulnerable", "no": "the code does not seem to use what is vulnerable", "unknown": "whether the code uses what is vulnerable is not known"}
    after = {"yes": "the new version breaks something", "no": "nothing seems to break", "unknown": "whether something breaks is not known"}
    return f"; {said[entry['used']]}; {after[entry['breaks']]}" if "used" in entry else ""


def _adapt(defender: Any, repo: Path, tree: Path, base: str, link: bytes, wanted: list[dict[str, Any]], mark: str) -> tuple[str, str]:
    """Let a model adapt the code in the copy, and another one read that. What to tell the person, and the model's own words.
    Packages that were read against the same code before are not read again."""
    everything, wanted = wanted, [e for e in wanted if not _read(e, mark)]
    if not wanted:
        return f"{everything[0]['read']['by']} has read this code before, and nothing in it is different.", _words(everything)
    who, words, changed = _change(defender, repo, tree, base, link, wanted)
    if words:
        for entry in wanted:
            entry["read"] = {"mark": mark, "to": entry["to"], "ids": entry["ids"], "by": who.partition(" ")[0], "changed": changed}
    return who, _words(everything) if words else words


def _change(defender: Any, repo: Path, tree: Path, base: str, link: bytes, wanted: list[dict[str, Any]]) -> tuple[str, str, bool]:
    """The part of ``_adapt`` that costs something. Also whether the code was changed."""
    _, numbers = patch._git(tree, "rev-parse", "HEAD")
    _, held = patch._git(tree, "diff", "--name-only", "-z", f"{base}..{numbers}")
    author = defender.roster.patcher()
    who, words = consult(defender, tree, wanted, edit=True)
    if author is None or not words:
        # A model that was only to read, or whose answer nobody can read, leaves nothing behind.
        if patch._tampered(tree, link):
            raise ProviderError(TOUCHED)
        patch._git(tree, "reset", "-q", "--hard", numbers)
        patch._git(tree, "clean", "-fdq")
        return who, words, False
    objection = ""
    for last in (False, True):
        if patch._tampered(tree, link):
            raise ProviderError(TOUCHED)
        patch._git(tree, "checkout", "-q", numbers, "--", *filter(None, held.split("\0")))       # the versions stay what the record says
        patch._git(tree, "add", "-A")
        code, _ = patch._git(tree, *patch.AUTHOR, *patch.HOOKS, "commit", "-m", f"Adapt the code to the new versions\n\nDrafted by Dynamic Immunity ({author.name}); merge only after review.")
        _, commit = patch._git(tree, "rev-parse", "HEAD")
        if commit == numbers:
            return who + " It changed nothing else.", words, False
        if code != 0:
            break           # it read the objection and kept its change
        agreed, objection = patch._second_look(defender.roster, author.name, FITS + _task(wanted), repo, numbers, commit)
        if agreed is not False or last or not defender._spend():
            break
        try:
            author.patch(prompts.VERSION_SYSTEM % prompts.VERSION_EDIT, _task(wanted) + f"\nYour change is in the working copy. A reviewer objects:\n{objection}\n"
                         "Correct it if the objection is right.\n", tree, timeout=int((defender.engine.config.get("patch") or {}).get("timeout", 1800)))
        except ProviderError:
            patch._git(tree, "reset", "-q", "--hard", commit)
            break
    return f"{who} It also changed code so that it works with the new versions. Review: {objection[:300]}", words, True


def _draft(defender: Any, root: Path, wanted: list[dict[str, Any]], places: dict[str, list[Path]], *, ask_model: bool = True) -> tuple[dict[str, Any] | None, str]:
    """A branch with the new numbers, and the question about it. Else the reason why there is none."""
    engine, outbox = defender.engine, defender.outbox
    code, top = patch._git(root, "rev-parse", "--show-toplevel")
    if code != 0:
        return None, "the code is in no git repository that this account may use"
    repo, prefix = Path(top), patch._git(root, "rev-parse", "--show-prefix")[1]
    identifier = "fix-" + uuid.uuid4().hex[:8]
    branch, tree = f"immunity/{identifier}", Path(tempfile.mkdtemp(prefix="immunity-patch-")) / "tree"
    _, base = patch._git(repo, "rev-parse", "HEAD")
    if patch._git(repo, "worktree", "add", "-b", branch, str(tree), "HEAD")[0] != 0:
        return None, "no working copy of the code could be made"
    link = (tree / ".git").read_bytes()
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
        listed = "\n".join("- " + _say(e) for e in wanted)
        if patch._git(tree, *patch.AUTHOR, *patch.HOOKS, "commit", "-m", f"{title}\n\n{listed}\n\nPrepared by Dynamic Immunity; merge only after review.")[0] != 0:
            return None, patch._discard(repo, tree, branch, "the versions are not in a commit yet, so there is nothing to change")["error"]
        who, words = "No model has looked at the code: the first one changed files of git itself, so its work was thrown away.", ""
        if ask_model:
            try:
                who, words = _adapt(defender, repo, tree, base, link, wanted, _code(root, places))
            except ProviderError:
                patch._discard(repo, tree, branch, "")
                return _draft(defender, root, wanted, places, ask_model=False)
        else:
            for entry in wanted:
                entry.pop("used", None)
                entry.pop("breaks", None)
        wanted.sort(key=lambda e: e.get("used") != "yes")       # what matters most is read first
        said = "\n".join("- " + _say(e) + _opinion(e) for e in wanted)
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
        f"Branch {branch} in {repo.name}\n{said[:800]}\n{who}\nTests: {tests}\n"
        f"Review with: git diff {base[:10]}..{commit[:10]}\n"
        "The merge installs nothing. " + ("patch.deploy_command runs after it and has to install the packages." if settings.get("deploy_command")
                                          else "Then install the packages and restart the service.")), words[:1500])
    return record, ""


def _again(engine: Any, outbox: Any, record: dict[str, Any]) -> None:
    """Ask once more about a change that nobody answered, if it still fits. There is no need to write it a second time."""
    repo, asked = Path(record["repo"]), record.get("asked") or {}
    if asked and patch._git(repo, "rev-parse", "HEAD")[1] == record["base"] and patch._git(repo, "rev-parse", record["branch"])[1] == record["commit"]:
        patch.ask(engine, outbox, record, asked["title"], asked["body"], asked["untrusted"])


def prepare(defender: Any, matches: dict[tuple[str, str, str], list[str]], fetch: Any = None) -> dict[str, Any]:
    """Look at the packages that a feed check matched, and ask a person about the versions that end it."""
    engine, outbox = defender.engine, defender.outbox
    root = weak_spots.source(engine)
    if root is None or not on(engine):
        return {"skipped": "nobody has said where the code is"}
    root, store = root.resolve(), engine.store
    places, patches = find(root), store.get("patches", {})
    book = {key: entry for key, entry in store.get(KEY, {}).items() if key in places}       # the rest is changed or gone
    for number in {e["patch"] for e in book.values() if patches.get(e["patch"], {}).get("state") == "expired"}:
        _again(engine, outbox, patches[number])
    for entry in book.values():
        became = patches.get(entry["patch"], {}).get("state")
        if entry["state"] == "asked" and became != "waiting for approval":
            entry["state"] = "new" if became in (None, "out of date", "expired", "merged") else "declined"        # merged, and the old number is back
    for (ecosystem, name, version), ids in sorted(matches.items()):
        key = _key(ecosystem, name, version)
        entry = book.get(key, {"ids": [], "state": "unknown"})
        if key not in places or not NAME.fullmatch(name) or entry["state"] != "unknown" and set(ids) <= set(entry["ids"]):
            continue
        to, cves, about = better(ecosystem, name, version, fetch)
        book[key] = entry = {"ecosystem": ecosystem, "name": name, "from": version, "to": to or "", "cves": cves, "about": about, "patch": entry.get("patch", ""),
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
        record, problem = _draft(defender, root, wanted, places)
        for entry in wanted:
            entry.update(state="asked", patch=record["id"]) if record else entry.update(state="by hand", why=problem)
        result.update({"patch": record["id"], "approval": record.get("approval")} if record else {"error": problem})
    hand = [e for e in book.values() if e["state"] == "by hand" and e.get("told") != e["to"]]
    if hand and outbox is not None:
        who, words = consult(defender, root, hand)
        hand.sort(key=lambda e: e.get("used") != "yes")
        lines = [who]
        for entry in hand:
            entry["told"] = entry["to"]
            how = [c for path in places[_key(entry["ecosystem"], entry["name"], entry["from"])] if (c := _command(root, path, entry))]
            lines.append(f"{_say(entry)}{_opinion(entry)}: " + ("; ".join(dict.fromkeys(how)) or f"{entry.get('why') or 'change the number'}"))
        outbox.notify("patch", f"{len(hand)} package(s) need a new version that the guard cannot write", "\n".join(lines)[:1500], severity="warning", untrusted=words[:1500])
    result["by_hand"] = len(hand)
    store.put(KEY, book)
    return result
