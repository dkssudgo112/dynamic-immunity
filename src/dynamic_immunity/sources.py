"""Where the code of the application is, and what follows from knowing it.

The operator names the folder once, ``patch.source``. From then on, without another word:

    review      a connected model reads the code, and reads it again after it has changed (timer ``source``)
    drafts      it drafts fixes for what it found, and a person approves them (``patch.daily``, ``patch.from_review``)
    versions    packages with a published vulnerability get a drafted change of version (``patch.versions``)

The timer looks for a change by comparing the code with what was reviewed last. That costs nothing. A model is asked
only if something changed, and at most once a day.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Callable

from . import project, weak_spots
from .config import DIR_NAME, init_home

KEY = "source_review"
DAY, AGAIN = 86400, 21600       # between two reviews, and after one that failed
# These change while the application runs, so they say nothing about its code.
DATA = (".log", ".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite3", ".pid", ".lock.tmp", ".tmp", ".swp", ".pyc")
READ, LARGE = 64 << 20, 1 << 20


def fingerprint(root: Path) -> str:
    """What the code is right now. In a repository that is the commit and what was changed since; elsewhere, the files."""
    from .ops.patch import _git
    code, tree = _git(root, "rev-parse", "--verify", "-q", "HEAD:./")
    if code == 0 and tree:
        code, changes = _git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "HEAD", "--", ".")
        if code == 0:
            return "git:" + hashlib.sha256(f"{tree}\n{changes}".encode()).hexdigest()
    seen, left = hashlib.sha256(), READ
    for path in sorted(project.files(root, project.SKIP | {DIR_NAME})):
        if path.name.lower().endswith(DATA):
            continue
        try:
            size = path.stat().st_size
            seen.update(f"\0{path.relative_to(root).as_posix()}\0{size}\0".encode("utf-8", "surrogateescape"))
            if size <= LARGE and size <= left:
                seen.update(path.read_bytes())
                left -= size
        except OSError:
            continue
    return "files:" + seen.hexdigest()


def reviewed(engine: Any, root: Path, mark: str, ok: bool) -> None:
    """Remember what was read. After a review that failed, the code still counts as unread."""
    last = engine.store.get(KEY, {})
    engine.store.put(KEY, {"root": str(root), "ts": engine.clock(), "ok": ok,
                           "mark": mark if ok else last.get("mark", "") if last.get("root") == str(root) else ""})


def watch(defender: Any) -> dict[str, Any]:
    """Have the code reviewed if it is not what was reviewed last."""
    engine, root = defender.engine, weak_spots.source(defender.engine)
    if root is None:
        return {"skipped": "nobody has said where the code is"}
    if not engine.config["learning"]["enabled"] or not defender.roster.usable("survey"):
        return {"skipped": "no connected model may read source code"}
    root = root.resolve()
    last = engine.store.get(KEY, {})
    if last.get("root") == str(root):
        if engine.clock() - last["ts"] < (DAY if last["ok"] else AGAIN):
            return {"skipped": "reviewed a short while ago"}
        if last["mark"] == fingerprint(root):
            return {"unchanged": True}
    result = defender.survey(root, again=True)
    if result.get("new") and defender.outbox is not None:
        found = [s for s in weak_spots.listing(engine) if s["id"] in result["new"]]
        defender.outbox.notify("weak-spot", "The review of the code found %d new weak spot(s)" % len(found),
                               "'immunity spots show' tells more. " + ("Fixes are drafted next, and you will be asked about each."
                               if weak_spots.by_review(engine) else "'immunity spots repair' has a fix drafted."), severity="warning",
                               untrusted="\n".join("%s %s: %s" % (s["id"], s["page"], s["title"]) for s in found)[:1500])
    return result


# ── naming the folder ─────────────────────────────────────
def name(home: Path, folder: str) -> Path:
    """Write down where the code is. Raises ``ValueError`` if there is no such folder."""
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"{folder} is not a folder")
    init_home(home, {"patch": {"source": str(root)}})
    return root


def _prompt(label: str) -> str:
    print(label, file=sys.stderr, end=" ", flush=True)
    return input().strip()


def ask(what: str = "", prompt: Callable[[str], str] = _prompt) -> str:
    """The one question. An empty answer skips it. The caller makes sure that somebody sits at the terminal."""
    print("Where is the source code of the application to protect? With it, the guard checks the packages for published\n"
          "vulnerabilities (names and versions go to OSV.dev)" + (what and ",\n" + what) + ". Nothing is changed without your approval.",
          file=sys.stderr)
    while True:
        try:
            answer = prompt("Folder (empty: skip, 'immunity init --source FOLDER' does it later):")
        except EOFError:
            return ""
        if not answer or Path(answer).expanduser().is_dir():
            return answer
        print(f"{answer} is not a folder.", file=sys.stderr)


def outlook(engine: Any, roster: Any) -> str:
    """What the guard will do with the code, as things stand. Said once, after the folder was named."""
    settings, root = engine.config.get("patch") or {}, weak_spots.source(engine)
    if root is None:
        return ""
    timers = (engine.config.get("defender") or {}).get("timers") or {}
    lines = [f"Source code: {root}"]
    if settings.get("versions"):
        lines.append("  Packages are checked for published vulnerabilities, and you are asked about a change of version.")
    if not timers.get("source"):
        lines.append("  It is read when you run 'immunity survey'. 'immunity init --recommended' has it read after each change.")
    elif roster.usable("survey"):
        fixer = roster.patcher()
        lines.append("  %s reviews it now and after changes, at most once a day." % roster.usable("survey")[0].name)
        lines.append("  Fixes are not drafted: that needs a coding-agent CLI (claude or codex) with the role 'patch'." if fixer is None else
                     f"  {fixer.name} drafts fixes for what is found, and you are asked about each." if weak_spots.by_review(engine) else
                     "  Fixes are drafted when you ask for them: immunity spots repair")
    else:
        lines.append("  No connected model may read it. 'immunity ai edit PROFILE --roles ...,survey,patch --allow ...,source,workspace' permits it.")
    return "\n".join(lines)
