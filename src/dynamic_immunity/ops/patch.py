"""Code fixes: the AI drafts a patch, a person approves it, then it is merged.

    draft    a coding-agent CLI edits a separate git worktree on its own branch,
             the project's tests run there, the tests that came with the change have to
             fail without it, a second model reads the change, what any of them finds
             goes back to the author, and an approval request goes out with the summary,
             the diff statistics, the test results and the review
    apply    after approval: merge the branch, run the registered deploy command,
             and undo the merge if that command fails

The live checkout is never edited by a model. Until the patch is merged, the
temporary rule from the survey or the advisory keeps guarding the weak spot.
Drafts start by themselves once a client has shown a weakness (``weak_spots.repair``).

Configuration (all optional):

    "patch": {"test_command": ["pytest", "-q"], "deploy_command": ["systemctl", "restart", "app"],
              "timeout": 1800, "source": "/srv/app", "daily": 4}

``source`` is where the code is, if no survey said so. ``daily`` limits the repairs that start by themselves; 0 stops them.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from .. import notify, weak_spots
from ..defender import prompts
from ..defender.providers import ProviderError, Roster, extract_json
from ..engine import Engine

AUTHOR = ["-c", "user.name=Dynamic Immunity", "-c", "user.email=dynamic-immunity@users.noreply.github.com"]


ROUNDS = 3
WAIT = 7 * 86400        # a draft can be ready while nobody is at the desk
TEST_FILE = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__)/|(?:^|/)(?:test_[^/]*|[^/]*(?:_test|\.test|_spec|\.spec|Tests?))\.\w+$")
SOUND = re.compile(r"(?im)^\W*weak spot (\d+)\W+no weakness\W*(.*)$")


def _git(repo: Path, *args: str, timeout: float = 120) -> tuple[int, str]:
    try:
        done = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, errors="replace",
                              timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def _run(argv: list[str], cwd: Path, timeout: float) -> tuple[int, str]:
    try:
        done = subprocess.run([str(a) for a in argv], cwd=str(cwd), capture_output=True, text=True,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as exc:
        return 127, str(exc)
    return done.returncode, (done.stdout + done.stderr)[-1500:]


def _discard(repo: Path, worktree: Path, branch: str, error: str) -> dict[str, Any]:
    _git(repo, "worktree", "remove", "--force", str(worktree))
    _git(repo, "branch", "-D", branch)
    return {"ok": False, "error": error}


def _shown(repo: Path, base: str, commit: str, command: list[str], limit: float) -> bool | None:
    """Whether the tests that came with a change fail without it. None when that cannot be told.

    A test that passes on the old code as well shows nothing, however well the change reads.
    """
    _, names = _git(repo, "diff", "--name-only", "--diff-filter=AM", f"{base}..{commit}")
    tests = [n for n in names.splitlines() if TEST_FILE.search(n)]
    if not tests:
        return None
    with tempfile.TemporaryDirectory(prefix="immunity-patch-") as scratch:
        tree = Path(scratch) / "tree"
        if _git(repo, "worktree", "add", "--detach", str(tree), base)[0]:
            return None
        try:
            if _git(tree, "checkout", commit, "--", *tests)[0]:
                return None
            code, _ = _run(command, tree, limit)
        finally:
            _git(repo, "worktree", "remove", "--force", str(tree))
    return None if code in (124, 127) else code != 0


def _second_look(roster: Roster, author: str, task: str, repo: Path, base: str, commit: str) -> tuple[bool | None, str]:
    """Another model reads the change. It can object, never approve: that stays with the person."""
    _, diff = _git(repo, "diff", f"{base}..{commit}")
    _, names = _git(repo, "diff", "--name-only", "--diff-filter=AM", f"{base}..{commit}")
    files = "".join(f"\n--- {n} after the change\n{_git(repo, 'show', f'{commit}:{n}')[1]}" for n in names.splitlines()[:6])
    reply = roster.second_opinion(prompts.PATCH_REVIEW_SYSTEM, f"{task}\nThe change:\n{diff[:40000]}\n{files[:60000]}",
                                  exclude=author, timeout=600, role="survey")
    if reply is None:
        return None, "no second model answered"
    try:
        answer = extract_json(reply.text)
    except ProviderError:
        return None, f"{reply.provider} gave an unreadable answer"
    return answer.get("agree") is True, f"{reply.provider} {'agrees' if answer.get('agree') is True else 'objects'}: {str(answer.get('why', ''))[:600]}"


def listing(engine: Engine) -> list[dict[str, Any]]:
    patches = engine.store.get("patches", {})
    return [{k: v for k, v in p.items() if k != "worktree"} for p in patches.values()]


def draft(engine: Engine, roster: Roster, outbox: Any, repo: Path, weakness: int | None = 0, *,
          spots: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Have a coding agent fix one weak spot from the last survey, or all of them with None, on a branch of its own.

    ``spots`` are weak spots on record (``weak_spots``) instead, which may come from requests and not from the code.
    Failed tests, tests that show nothing and a second model's objection go back to the author before a person is asked.
    ``sound`` in the result says for which of them, by position, the author found the code in order. ``retry`` says that
    a failure had nothing to do with the weak spots.
    """
    repo = Path(repo).resolve()
    if spots is None:
        listed = (engine.store.get("self_profile") or {}).get("weaknesses") or []
        if not listed or weakness is not None and not 0 <= weakness < len(listed):
            return {"ok": False, "error": "no such weak spot; run 'immunity survey <path>' first"}
        chosen = listed if weakness is None else [listed[weakness]]
    else:
        chosen = spots
    code, top = _git(repo, "rev-parse", "--show-toplevel")
    if code != 0:
        return {"ok": False, "error": f"{repo} is not a git repository"}
    repo = Path(top)
    patcher = roster.patcher()
    if patcher is None:
        return {"ok": False, "error": "drafting a patch needs a coding-agent CLI (claude or codex) to be connected"}

    patch_id = "fix-" + uuid.uuid4().hex[:8]
    branch = f"immunity/{patch_id}"
    worktree = Path(tempfile.mkdtemp(prefix="immunity-patch-")) / "tree"
    _, base = _git(repo, "rev-parse", "HEAD")
    code, out = _git(repo, "worktree", "add", "-b", branch, str(worktree), "HEAD")
    if code != 0:
        return {"ok": False, "retry": True, "error": f"could not create a working copy: {out[-200:]}"}

    task, told = weak_spots.brief(roster, chosen, "patch"), weak_spots.brief(roster, chosen, "survey")
    settings = engine.config.get("patch") or {}
    limit = int(settings.get("timeout", 1800))
    tests, review, summary, commit, stat, wanted, rounds = "not configured", "only one model is connected", "", base, "", "", 0
    title = str(chosen[0].get("title") or "security weakness") if len(chosen) == 1 else f"{len(chosen)} weak spots"
    shown, sound = None, {}
    try:
        for rounds in range(1, ROUNDS + 1):
            try:
                said = patcher.patch(prompts.PATCH_SYSTEM, task + wanted, worktree, timeout=limit)
            except ProviderError as exc:
                if commit == base:
                    return dict(_discard(repo, worktree, branch, f"{patcher.name} could not draft the patch: {exc}"), retry=True)
                break  # The previous round stands, with its own test result and review.
            summary = said
            sound = {int(n) - 1: why.strip()[:300] for n, why in SOUND.findall(said) if 0 < int(n) <= len(chosen)}
            _git(worktree, "add", "-A")
            code, _ = _git(worktree, *AUTHOR, "commit", "-m", f"Fix: {title[:60]}\n\nDrafted by Dynamic Immunity "
                           f"({patcher.name}); merge only after review.")
            if code != 0:
                if commit == base:
                    return dict(_discard(repo, worktree, branch, f"{patcher.name} made no changes"), summary=summary[:600], sound=sound)
                break  # The author looked at the objection and kept the change. The person reads both.
            _, commit = _git(worktree, "rev-parse", "HEAD")
            _, stat = _git(repo, "diff", "--stat", f"{base}..{commit}")
            if settings.get("test_command"):
                test_code, tail = _run(settings["test_command"], worktree, float(limit))
                # What the tests wrote is not part of the fix. Left there, the next round would commit it.
                _git(worktree, "reset", "-q", "--hard")
                _git(worktree, "clean", "-fdq")
                shown = None
                tests = "passed" if test_code == 0 else f"FAILED (exit {test_code}): {tail[-300:]}"
                if test_code != 0:
                    review = "not reviewed because the tests failed"
                    wanted = f"\nYour change is in the working copy. The project's tests now fail:\n{tail}\nCorrect it.\n"
                    continue
                shown = _shown(repo, base, commit, settings["test_command"], float(limit))
                if shown is False and rounds < ROUNDS:
                    wanted = ("\nYour change is in the working copy. The tests you added also pass on the code as it was before, "
                              "so they do not show the weakness. Correct them.\n")
                    continue
            agreed, review = _second_look(roster, patcher.name, told, repo, base, commit)
            if agreed is not False:
                break
            wanted = f"\nYour change is in the working copy. A reviewer objects:\n{review}\nCorrect it if the objection is right.\n"
    except BaseException:
        _discard(repo, worktree, branch, "")
        raise

    if spots is not None and tests.startswith("FAILED"):
        # Nobody asked for this draft, so nobody is asked about one that breaks the application.
        return dict(_discard(repo, worktree, branch, f"the project's tests still fail after {rounds} rounds"), summary=summary[:600])
    proof = {True: "they fail without the change", False: "they pass without the change as well, so they show nothing",
             None: "none that could be tried without the change"}[shown]
    record = {"id": patch_id, "repo": str(repo), "branch": branch, "worktree": str(worktree), "base": base,
              "commit": commit, "weakness": title[:200], "by": patcher.name,
              "tests": tests, "proof": proof, "review": review, "rounds": rounds, "stat": stat[-800:], "state": "waiting for approval", "created": time.time()}
    patches = engine.store.get("patches", {})
    patches[patch_id] = record
    engine.store.put("patches", patches)
    approval = None
    if outbox is not None:
        body = (f"Branch {branch} in {repo.name}\nTests: {tests.split(':')[0]}\nTests that came with the change: {proof}\n"
                f"Review: {review[:400]}\nChanged files:\n{stat[-600:]}\n"
                f"Review with: git diff {base[:10]}..{commit[:10]}")
        approval = outbox.request_approval("patch", f"Merge the drafted fix for: {record['weakness'][:80]}", body,
                                           {"action": "patch", "patch": patch_id, "commit": commit},
                                           untrusted=summary[:1200], timeout_seconds=WAIT)
        record["approval"] = approval
        engine.store.put("patches", patches)
        if spots is None:
            weak_spots.asked(engine, [s.get("spot") for n, s in enumerate(chosen) if n not in sound], approval)
    return {"ok": True, "patch": patch_id, "branch": branch, "commit": commit, "tests": tests, "proof": proof, "review": review,
            "rounds": rounds, "stat": stat, "approval": approval, "sound": sound, "summary": summary[:1200]}


def decline(engine: Engine, payload: dict[str, Any]) -> None:
    """Remove the working copy of a draft that nobody wanted. Its branch stays."""
    patches = engine.store.get("patches", {})
    record = patches.get(str(payload.get("patch", "")))
    if record and record["state"] == "waiting for approval":
        _git(Path(record["repo"]), "worktree", "remove", "--force", record["worktree"])
        record["state"] = "not approved"
        engine.store.put("patches", patches)


def apply(engine: Engine, payload: dict[str, Any]) -> dict[str, Any]:
    """Merge an approved patch. Called only from the approval path."""
    patches = engine.store.get("patches", {})
    record = patches.get(str(payload.get("patch", "")))
    if not record:
        return {"done": False, "error": "no such patch"}
    repo = Path(record["repo"])
    _, head = _git(repo, "rev-parse", record["branch"])
    if head != payload.get("commit") or head != record["commit"]:
        return {"done": False, "error": "the branch changed after it was approved; review and approve again"}
    code, dirty = _git(repo, "status", "--porcelain", "--untracked-files=no")
    if code != 0 or dirty:
        return {"done": False, "error": "the checkout has uncommitted changes; commit or stash them, then approve again"}
    code, out = _git(repo, *AUTHOR, "merge", "--no-ff", "-m", f"Merge {record['branch']} (approved security fix)",
                     record["branch"])
    if code != 0:
        _git(repo, "merge", "--abort")
        return {"done": False, "error": f"merge failed and was aborted: {out[-300:]}"}
    result: dict[str, Any] = {"done": True, "patch": record["id"], "merged": record["branch"]}
    settings = engine.config.get("patch") or {}
    if settings.get("deploy_command"):
        deploy_code, tail = _run(settings["deploy_command"], repo, float(settings.get("timeout", 1800)))
        result["deploy"] = "ok" if deploy_code == 0 else f"failed (exit {deploy_code})"
        if deploy_code != 0:
            _git(repo, *AUTHOR, "revert", "-m", "1", "--no-edit", "HEAD")
            _run(settings["deploy_command"], repo, float(settings.get("timeout", 1800)))
            result.update(done=False, reverted=True, output_tail=tail[-400:])
    record["state"] = "merged" if result["done"] else "reverted after failed deploy"
    engine.store.put("patches", patches)
    _git(repo, "worktree", "remove", "--force", record["worktree"])
    notify.emit(engine.home, "patch", {"id": record["id"], "state": record["state"]})
    return result
