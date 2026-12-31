"""Code fixes: the AI drafts a patch, a person approves it, then it is merged.

    draft    a coding-agent CLI edits a separate git worktree on its own branch,
             the project's tests run there, the tests that came with the change have to
             fail without it, a second model reads the change, what any of them finds
             goes back to the author, and an approval request goes out with the summary,
             the diff statistics, the test results and the review
    apply    after approval: run the tests again if the code has moved on, merge the
             branch, run the registered deploy command, and undo the merge if that
             command fails

A draft that nobody asked for (``weak_spots.repair`` by itself, ``versions``) can go to
the person before its tests have run, so that nothing a model wrote is executed before
somebody has approved it. The tests then run between the approval and the merge, and
nothing is merged if they fail (``test_before_approval``).

The live checkout is never edited by a model. Until the patch is merged, the
temporary rule from the survey or the advisory keeps guarding the weak spot.
``weak_spots.repair`` drafts fixes for what clients have shown.

Configuration (all optional):

    "patch": {"test_command": ["pytest", "-q"], "deploy_command": ["systemctl", "restart", "app"],
              "timeout": 1800, "source": "/srv/app", "automatic": true, "versions": true, "test_before_approval": true}

``source`` is where the code is, if no survey said so. With ``automatic``, repairs start by themselves for what clients have
shown and for what a review of the code found. ``daily`` starts them for the former only, and is how many may start in a day;
next to ``automatic`` it is an upper limit. Without either, the operator starts them. ``versions`` prepares the new version of
a package with a published vulnerability.

The tests run code that a model wrote after it had read what a client sent. They get the environment of the guard without
what looks like a credential. A test that needs one gets it from the command: ["env", "DB_PASSWORD=test", "pytest", "-q"].
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .. import notify, weak_spots
from ..defender import prompts
from ..defender.providers import ProviderError, Roster, extract_json
from ..engine import Engine

AUTHOR = ["-c", "user.name=Dynamic Immunity", "-c", "user.email=dynamic-immunity@users.noreply.github.com"]


ROUNDS = 3
WAIT = 7 * 86400        # a draft can be ready while nobody is at the desk
TEST_FILE = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__)/|(?:^|/)(?:test_[^/]*|[^/]*(?:_test|\.test|_spec|\.spec|Tests?))\.\w+$")
SECRET = re.compile(r"(?i)^(?:DI|IMMUNITY)_|KEY|TOKEN|SECRET|PASS(?:WORD|WD|PHRASE)|_PWD$|CREDENTIAL|_AUTH|_DSN$|COOKIE|WEBHOOK")
LOGIN = re.compile(r"://[^/@\s]*:[^/@\s]+@")        # an address with a password in it
SOUND = re.compile(r"(?im)^\W*weak spot (\d+)\W+no weakness\W*(.*)$")
LEFT = re.compile(r"(?im)^\W*weak spot (\d+)\W+not fixed\W*(?:because\s+)?(.*)$")


def _git(repo: Path, *args: str, timeout: float = 120) -> tuple[int, str]:
    try:
        done = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, errors="replace",
                              timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def _run(argv: list[str], cwd: Path, timeout: float, env: dict[str, str] | None = None) -> tuple[int, str]:
    try:
        done = subprocess.run([str(a) for a in argv], cwd=str(cwd), capture_output=True, text=True,
                              errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as exc:
        return 127, str(exc)
    return done.returncode, (done.stdout + done.stderr)[-1500:]


def _test(command: list[str], cwd: Path, limit: float) -> tuple[int, str]:
    """Run the project's tests on code that a model wrote."""
    return _run(command, cwd, limit, {k: v for k, v in os.environ.items() if not SECRET.search(k) and not LOGIN.search(v)})


@contextmanager
def _copy(repo: Path, commit: str) -> Iterator[Path | None]:
    """A working copy of a commit for as long as the block runs. None if there is none to be had."""
    with tempfile.TemporaryDirectory(prefix="immunity-patch-") as scratch:
        tree = Path(scratch) / "tree"
        try:
            yield None if _git(repo, "worktree", "add", "--detach", str(tree), commit)[0] else tree
        finally:
            _git(repo, "worktree", "remove", "--force", str(tree))


def _discard(repo: Path, worktree: Path, branch: str, error: str) -> dict[str, Any]:
    if _git(repo, "worktree", "remove", "--force", str(worktree))[0] != 0:
        # Git does not remove a copy whose link to the repository was changed.
        shutil.rmtree(worktree, ignore_errors=True)
        _git(repo, "worktree", "prune")
    _git(repo, "branch", "-D", branch)
    return {"ok": False, "error": error}


NOT_RUN = "not run yet. They run after the approval, and the change is merged only if they pass"
HOOKS = ("-c", f"core.hooksPath={os.devnull}")      # a hook that lives in the project is code that the draft may have changed
SHOW, SHOW_NOTHING = "they fail without the change", "they pass without the change as well, so they show nothing"
UNTRIED, RED = "none that could be tried without the change", "not known, because the project's tests failed before the change too"


def _shown(repo: Path, base: str, commit: str, command: list[str], limit: float) -> str:
    """Whether the tests that came with a change fail without it.

    A test that passes on the old code as well shows nothing, however well the change reads.
    """
    _, names = _git(repo, "diff", "--name-only", "--diff-filter=AM", f"{base}..{commit}")
    tests = [n for n in names.splitlines() if TEST_FILE.search(n)]
    if not tests:
        return UNTRIED
    with _copy(repo, base) as tree:
        if tree is None or _git(tree, "checkout", commit, "--", *tests)[0]:
            return UNTRIED
        code, _ = _test(command, tree, limit)
    return SHOW_NOTHING if code == 0 else UNTRIED if code in (124, 127) else SHOW


def _green(repo: Path, base: str, command: list[str], limit: float) -> bool:
    """Whether the tests passed before the change. Where they failed already, one more failure is no sign of anything."""
    with _copy(repo, base) as tree:
        return tree is not None and _test(command, tree, limit)[0] == 0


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


def _tampered(worktree: Path, link: bytes) -> bool:
    """Whether a draft changed what git itself reads. Git runs programs that its configuration names, so a repository that an
    author made inside the working copy would have its code run before anybody has approved it."""
    try:
        if (worktree / ".git").is_symlink() or (worktree / ".git").read_bytes() != link:
            return True
    except OSError:
        return True
    return any(name.lower() == ".git" for base, dirs, files in os.walk(worktree) if Path(base) != worktree for name in dirs + files)


def _save(engine: Engine, record: dict[str, Any]) -> None:
    """Write one record back. A draft and the answer to an earlier one can be in progress side by side."""
    engine.store.update("patches", lambda patches: {**patches, record["id"]: record}, {})


def listing(engine: Engine) -> list[dict[str, Any]]:
    patches = engine.store.get("patches", {})
    return [{k: v for k, v in p.items() if k not in ("worktree", "asked")} for p in patches.values()]


def ask(engine: Engine, outbox: Any, record: dict[str, Any], title: str, body: str, untrusted: str = "") -> str | None:
    """Keep a drafted change and ask a person about it."""
    record.update(state="waiting for approval", asked={"title": title, "body": body, "untrusted": untrusted})
    if outbox is not None:
        record["approval"] = outbox.request_approval("patch", title, body, {"action": "patch", "patch": record["id"], "commit": record["commit"]},
                                                     untrusted=untrusted, timeout_seconds=WAIT)
    _save(engine, record)
    return record.get("approval")


def answered(engine: Engine, outbox: Any, payload: dict[str, Any], result: dict[str, Any]) -> None:
    """Tell what became of an approved change. If only the checkout was in the way, ask about the same change again."""
    record = engine.store.get("patches", {}).get(str(payload.get("patch", "")))
    if not record or outbox is None:
        return
    asked = record.get("asked") or {"title": f"Merge {record['branch']}", "body": "", "untrusted": ""}
    if result.get("done"):
        outbox.notify("patch", "Merged: " + asked["title"], "The change is in the code." + (" The deployment succeeded." if result.get("deploy") else
                      " No deploy command is registered, so deploying it is up to you."), severity="info")
    elif result.get("in_the_way"):
        result["again"] = ask(engine, outbox, record, asked["title"], "Approved, but not merged: " + result["error"] + "\n\n" + asked["body"].split("\n\n")[-1],
                              asked["untrusted"])
    else:
        # The end of a test run can hold anything, so it is no text of ours.
        why, _, tail = str(result.get("error") or "the deployment failed and the merge was taken back").partition(": ")
        outbox.notify("patch", "Not merged: " + asked["title"], why[:1].upper() + why[1:] + ".", severity="warning",
                      untrusted=(tail or result.get("output_tail", ""))[:1500])


def draft(engine: Engine, roster: Roster, outbox: Any, repo: Path, weakness: int | None = 0, *,
          spots: list[dict[str, Any]] | None = None, test: bool = True) -> dict[str, Any]:
    """Have a coding agent fix one weak spot from the last survey, or all of them with None, on a branch of its own.

    ``spots`` are weak spots on record (``weak_spots``) instead, which may come from requests and not from the code.
    Failed tests, tests that show nothing and a second model's objection go back to the author before a person is asked.
    Without ``test`` the project's tests wait for that person's approval, because they run what the author wrote.
    ``sound`` in the result says for which of them, by position, the author found the code in order, and ``unsolved`` which of them
    the author could not fix. ``retry`` says that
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
        return {"ok": False, "error": f"{repo} is not a git repository"
                                      + (" that this account may use" if "ownership" in top else "")}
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

    link = (worktree / ".git").read_bytes()
    task, told = weak_spots.brief(roster, chosen, "patch"), weak_spots.brief(roster, chosen, "survey")
    settings = engine.config.get("patch") or {}
    limit = int(settings.get("timeout", 1800))
    command = settings.get("test_command") if test else None
    tests, review, summary, commit, stat, wanted, rounds = "not configured", "", "", base, "", "", 0
    title = str(chosen[0].get("title") or "security weakness") if len(chosen) == 1 else f"{len(chosen)} weak spots"
    proof, sound, unsolved, green = UNTRIED, {}, {}, None
    try:
        for rounds in range(1, ROUNDS + 1):
            try:
                said = patcher.patch(prompts.PATCH_SYSTEM, task + wanted, worktree, timeout=limit)
            except ProviderError as exc:
                if commit == base:
                    return dict(_discard(repo, worktree, branch, f"{patcher.name} could not draft the patch: {exc}"), retry=True)
                break  # The previous round stands, with its own test result and review.
            summary = said
            if _tampered(worktree, link):
                return _discard(repo, worktree, branch, f"{patcher.name} changed files of git itself")
            sound, unsolved = ({int(n) - 1: why.strip()[:300] for n, why in line.findall(said) if 0 < int(n) <= len(chosen)} for line in (SOUND, LEFT))
            _git(worktree, "add", "-A")
            code, _ = _git(worktree, *AUTHOR, *HOOKS, "commit", "-m", f"Fix: {title[:60]}\n\nDrafted by Dynamic Immunity "
                           f"({patcher.name}); merge only after review.")
            if code != 0:
                if commit == base:
                    return dict(_discard(repo, worktree, branch, f"{patcher.name} made no changes"), summary=summary[:600], sound=sound, unsolved=unsolved)
                break  # The author looked at the objection and kept the change. The person reads both.
            _, commit = _git(worktree, "rev-parse", "HEAD")
            _, stat = _git(repo, "diff", "--stat", f"{base}..{commit}")
            review, proof = "", UNTRIED     # nobody has looked at this version yet
            if command:
                test_code, tail = _test(command, worktree, float(limit))
                # What the tests wrote is not part of the fix. Left there, the next round would commit it.
                _git(worktree, "reset", "-q", "--hard")
                _git(worktree, "clean", "-fdq")
                tests = "passed" if test_code == 0 else f"FAILED (exit {test_code}): {tail[-300:]}"
                if test_code != 0:
                    review = "not reviewed because the tests failed"
                    wanted = f"\nYour change is in the working copy. The project's tests now fail:\n{tail}\nCorrect it.\n"
                    continue
                proof = _shown(repo, base, commit, command, float(limit))
                if proof == SHOW:
                    green = _green(repo, base, command, float(limit)) if green is None else green
                    proof = SHOW if green else RED
                if proof == SHOW_NOTHING and rounds < ROUNDS:
                    wanted = ("\nYour change is in the working copy. The tests you added also pass on the code as it was before, "
                              "so they do not show the weakness. Correct them.\n")
                    continue
            agreed, review = _second_look(roster, patcher.name, told, repo, base, commit)
            if agreed is not False:
                break
            wanted = f"\nYour change is in the working copy. A reviewer objects:\n{review}\nCorrect it if the objection is right.\n"
        if not review:      # the author was asked for better tests and kept the change as it was
            _, review = _second_look(roster, patcher.name, told, repo, base, commit)
    except BaseException:
        _discard(repo, worktree, branch, "")
        raise

    if spots is not None and tests.startswith("FAILED"):
        # Nobody asked for this draft, so nobody is asked about one that breaks the application.
        return dict(_discard(repo, worktree, branch, f"the project's tests still fail after {rounds} rounds"), summary=summary[:600])
    if settings.get("test_command") and not test:
        tests, proof = NOT_RUN, "not tried yet"
    record = {"id": patch_id, "repo": str(repo), "branch": branch, "worktree": str(worktree), "base": base,
              "commit": commit, "weakness": title[:200], "by": patcher.name,
              "tests": tests, "proof": proof, "review": review, "rounds": rounds, "stat": stat[-800:], "created": time.time()}
    body = (f"Branch {branch} in {repo.name}\nTests: {tests.split(':')[0]}\nTests that came with the change: {proof}\n"
            f"Review: {review[:600]}\nChanged files:\n{stat[-400:]}\n"
            + (f"Not fixed by this change: {', '.join(chosen[n].get('id') or chosen[n].get('spot') or str(n + 1) for n in sorted(unsolved))}\n" if unsolved else "")
            + f"Review with: git diff {base[:10]}..{commit[:10]}")
    # What a model wrote after it had read a client's requests has no place among our own words.
    meant = [s for n, s in enumerate(spots or ()) if n not in sound and n not in unsolved] or spots or []
    asked = f"{len(meant)} weak spot(s)" if spots is not None else record["weakness"][:80]
    listed = "".join(f"{s['id']} {s['page']}: {s['title']}"[:200] + "\n" for s in meant)
    approval = ask(engine, outbox, record, f"Merge the drafted fix for: {asked}", body, (listed + summary)[:1500])
    if approval and spots is None:
        weak_spots.asked(engine, [s.get("spot") for n, s in enumerate(chosen) if n not in sound and n not in unsolved], approval)
    return {"ok": True, "patch": patch_id, "branch": branch, "commit": commit, "tests": tests, "proof": proof, "review": review,
            "rounds": rounds, "stat": stat, "approval": approval, "sound": sound, "unsolved": unsolved, "summary": summary[:1200]}


def decline(engine: Engine, payload: dict[str, Any], state: str = "not approved") -> None:
    """Remove the working copy of a draft that is not merged. Its branch stays."""
    record = engine.store.get("patches", {}).get(str(payload.get("patch", "")))
    if record and record["state"] == "waiting for approval":
        _git(Path(record["repo"]), "worktree", "remove", "--force", record["worktree"])
        record["state"] = state
        _save(engine, record)


def apply(engine: Engine, payload: dict[str, Any]) -> dict[str, Any]:
    """Merge an approved patch. Called only from the approval path."""
    record = engine.store.get("patches", {}).get(str(payload.get("patch", "")))
    if not record:
        return {"done": False, "error": "no such patch"}
    repo = Path(record["repo"])
    _, head = _git(repo, "rev-parse", record["branch"])
    if head != payload.get("commit") or head != record["commit"]:
        return {"done": False, "error": "the branch changed after it was approved; review and approve again"}
    code, dirty = _git(repo, "status", "--porcelain", "--untracked-files=no")
    if code != 0 or dirty:
        return {"done": False, "in_the_way": True, "error": "the checkout has uncommitted changes; commit or stash them, then approve again"}
    settings = engine.config.get("patch") or {}
    merge = (*AUTHOR, "merge", "--no-ff", "-m", f"Merge {record['branch']} (approved security fix)", record["branch"])
    untested = record["tests"] == NOT_RUN
    if settings.get("test_command") and (untested or _git(repo, "rev-parse", "HEAD")[1] != record["base"]):
        # An approval may come days later. The tests passed on the code as it was when the draft was written, or never ran.
        with _copy(repo, "HEAD") as tree:
            if tree is None and untested:
                return {"done": False, "in_the_way": True, "error": "no working copy could be made to run the tests in"}
            if tree is not None and not _git(tree, *merge)[0]:
                test_code, tail = _test(settings["test_command"], tree, float(settings.get("timeout", 1800)))
                if test_code != 0 and untested:
                    decline(engine, payload, "failed the tests")
                    return {"done": False, "tests_failed": True, "error": f"the project's tests fail with the change: {tail[-300:]}"}
                if test_code != 0:
                    decline(engine, payload, "out of date")
                    return {"done": False, "error": "the code has changed since the draft, and the project's tests fail on "
                                                    f"both together: {tail[-300:]}"}
    code, out = _git(repo, *merge)
    if code != 0:
        _git(repo, "merge", "--abort")
        decline(engine, payload, "out of date")
        return {"done": False, "error": f"merge failed and was aborted: {out[-300:]}"}
    result: dict[str, Any] = {"done": True, "patch": record["id"], "merged": record["branch"]}
    if settings.get("deploy_command"):
        deploy_code, tail = _run(settings["deploy_command"], repo, float(settings.get("timeout", 1800)))
        result["deploy"] = "ok" if deploy_code == 0 else f"failed (exit {deploy_code})"
        if deploy_code != 0:
            _git(repo, *AUTHOR, "revert", "-m", "1", "--no-edit", "HEAD")
            _run(settings["deploy_command"], repo, float(settings.get("timeout", 1800)))
            result.update(done=False, reverted=True, output_tail=tail[-400:])
    record["state"] = "merged" if result["done"] else "reverted after failed deploy"
    _save(engine, record)
    _git(repo, "worktree", "remove", "--force", record["worktree"])
    notify.emit(engine.home, "patch", {"id": record["id"], "state": record["state"]})
    return result
