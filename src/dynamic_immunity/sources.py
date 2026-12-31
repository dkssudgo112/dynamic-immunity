"""Where the code of the application is, and what follows from knowing it.

The operator names the folder once, ``patch.source``. From then on, for as long as the worker runs:

    review      a connected model reads the code, and after a change it reads what changed (timer ``source``)
    drafts      it drafts fixes for what it found, and a person approves them (``patch.automatic``)
    versions    packages with a published vulnerability get a drafted change of version (``patch.versions``)

The timer compares the code with what was reviewed last. That costs nothing. A model is asked only if something changed, and
once nobody has changed it for a while (``patch.review_quiet_seconds``): whoever is in the middle of a change saves often.
No number limits the reviews. They leave a share of the day's budget to attacks (``Defender.spare``).
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from . import fleet, project, weak_spots
from .config import DIR_NAME, init_home

KEY = "source_review"
DAY, QUIET = 86400, 3600
# These change while the application runs, so they say nothing about its code.
DATA = (".log", ".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite3", ".pid", ".tmp", ".swp", ".pyc")
# Nothing in these for a reader. What the packages are is checked by ``feeds``.
SILENT = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg", ".woff", ".woff2", ".ttf", ".pdf", ".map", ".min.js", ".min.css",
          "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "uv.lock", "poetry.lock",
          "cargo.lock", "gemfile.lock", "composer.lock", "go.sum")
LARGE, FILES = 1 << 20, 3000        # of a file that is read for a folder without a repository, and how many are remembered
DIFF, NAMES = 60_000, 200           # a larger change is read as a whole project


def _git(root: Path, *args: str) -> str | None:
    """What git prints. Its warnings are left out: they would look like a change."""
    try:
        done = subprocess.run(["git", *args], cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def _since(root: Path, commit: str, *paths: str) -> str | None:
    """What is different from a commit, whether it was committed since or not."""
    return _git(root, "--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--relative", commit, "--", *(paths or (".",)))


def snapshot(root: Path, last: dict[str, Any] | None = None) -> tuple[dict[str, Any], str]:
    """What the code is right now, and what it is in the terms of ``last``: the same as ``last["mark"]`` if nothing is different.

    In a repository that is a commit and what is different from it. Committing what was reviewed already is no change then.
    Elsewhere it is the files, and one that looks as it did in ``last`` is not read again."""
    last = last or {}
    head = _git(root, "rev-parse", "--verify", "-q", "HEAD") if _git(root, "rev-parse", "--verify", "-q", "HEAD:./") else None
    if head and (own := _since(root, head.strip())) is not None:
        then = _since(root, last["commit"]) if last.get("commit") else None
        return {"commit": head.strip(), "mark": _digest(own)}, head.strip() + _digest(own) if then is None else _digest(then)
    known, files = last.get("files") or {}, {}
    for path in sorted(project.files(root, project.SKIP | {DIR_NAME})):
        if path.name.lower().endswith(DATA):
            continue
        try:
            stat, name = path.stat(), path.relative_to(root).as_posix()
            seen = known.get(name)
            files[name] = seen if seen and seen[:2] == [stat.st_size, stat.st_mtime_ns] else [
                stat.st_size, stat.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest()[:20] if stat.st_size <= LARGE else ""]
        except OSError:
            continue
    mark = _digest("\n".join(f"{name}\0{size}\0{digest}" for name, (size, _, digest) in files.items()))
    return {"mark": mark, "files": files if len(files) <= FILES else {}}, mark


def changed(root: Path, last: dict[str, Any], now: dict[str, Any]) -> tuple[list[str], str] | None:
    """The files that are not as they were at the last review, and the difference as far as it is known. None if that cannot be
    said or is too much, so that everything has to be read. No names if there is nothing in it for a reader."""
    def worth(name: str) -> bool:
        return not name.lower().endswith(SILENT) and not project.private(name.rsplit("/", 1)[-1])
    if now.get("commit") and last.get("commit"):
        listed = _git(root, "diff", "--name-only", "--relative", "-z", last["commit"], "--", ".")
        if listed is None:
            return None         # the commit is gone
        names = [n for n in listed.split("\0") if n and worth(n)]
        if len(names) > NAMES:
            return None
        text = _since(root, last["commit"], *names) if names else ""
        return None if text is None or len(text) > DIFF else (names, text)
    before, after = last.get("files"), now.get("files")
    if not before or not after:
        return None
    names = [n for n in sorted({*before, *after}) if worth(n) and (n not in before or n not in after or before[n][::2] != after[n][::2])]
    return None if len(names) > NAMES else (names, "\n".join(f"{n}: {'new' if n not in before else 'removed' if n not in after else 'changed'}" for n in names))


def reviewed(engine: Any, root: Path, now: dict[str, Any], ok: bool) -> None:
    """Remember what was read. After a review that failed the code still counts as unread, and each failure doubles the wait."""
    last = _last(engine, root)
    if ok:
        engine.store.put(KEY, {"root": str(root), "ts": engine.clock(), **now})
        return
    fails = last.get("fails", 0) + 1
    engine.store.put(KEY, {**last, "root": str(root), "fails": fails, "retry": engine.clock() + min(DAY, QUIET * 2 ** min(fails - 1, 5))})


def _last(engine: Any, root: Path) -> dict[str, Any]:
    last = engine.store.get(KEY, {})
    return last if last.get("root") == str(root) else {}


def quiet(engine: Any) -> float:
    said = (engine.config.get("patch") or {}).get("review_quiet_seconds", QUIET)
    return float(said) if type(said) in (int, float) and said >= 0 else float(QUIET)


def watch(defender: Any) -> dict[str, Any]:
    """Have the code reviewed if it is not what was reviewed last."""
    engine, root = defender.engine, weak_spots.source(defender.engine)
    if root is None:
        return {"skipped": "nobody has said where the code is"}
    if fleet.left_to_hub(engine, "source"):
        return {"skipped": "the hub does this"}
    if not engine.config["learning"]["enabled"] or not defender.roster.usable("survey"):
        return {"skipped": "no connected model may read source code"}
    root, clock = root.resolve(), engine.clock()
    last = _last(engine, root)
    if clock < last.get("retry", 0):
        return {"skipped": "the last review failed, so the next one waits a while"}
    (now, mark), change = snapshot(root, last), None
    if last.get("mark") == mark:
        return {"unchanged": True}
    if last.get("mark"):
        seen = last.get("seen") or {}
        if seen.get("mark") != mark:
            seen = {"mark": mark, "ts": clock, "since": seen.get("since", clock)}
            engine.store.put(KEY, {**last, "seen": seen})
        # Somebody who never stops is not waited for longer than a day.
        if clock - seen["ts"] < quiet(engine) and clock - seen["since"] < DAY:
            return {"waiting": "the code is being changed"}
        change = changed(root, last, now)
        if change is not None and not change[0]:
            reviewed(engine, root, now, True)
            return {"unchanged": True, "why": "only images, lock files or the like are different"}
    if not defender.spare("survey"):
        return {"waiting": "the rest of today's model budget is kept for attacks"}
    result = defender.survey(root, again=True, change=change)
    if result.get("new") and defender.outbox is not None:
        found = [s for s in weak_spots.listing(engine) if s["id"] in result["new"]]
        defender.outbox.notify("weak-spot", "The review of the code found %d new weak spot(s)" % len(found),
                               "'immunity spots show' tells more. " + ("Fixes are drafted next, and you will be asked about each."
                               if weak_spots.automatic(engine) else "'immunity spots repair' has a fix drafted."), severity="warning",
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
        lines.append("  %s reviews it now, and after a change what is different." % roster.usable("survey")[0].name)
        lines.append("  Fixes are not drafted: that needs a coding-agent CLI (claude or codex) with the role 'patch'." if fixer is None else
                     f"  {fixer.name} drafts fixes for what is found, and you are asked about each." if weak_spots.automatic(engine) else
                     "  Fixes are drafted when you ask for them: immunity spots repair")
    else:
        lines.append("  No connected model may read it. 'immunity ai edit PROFILE --roles ...,survey,patch --allow ...,source,workspace' permits it.")
    return "\n".join(lines)
