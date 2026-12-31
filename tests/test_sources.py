"""What follows once the guard knows where the code is: reviews after a change, fixes that wait for a person, new versions."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config, sources, weak_spots
from dynamic_immunity.defender import setup
from dynamic_immunity.defender.providers import ProviderError
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import osv
from dynamic_immunity.ops import patch as fixes, versions
from dynamic_immunity.store import Store

from test_weak_spots import FIXED, Case, Coder, git


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


DAY = 86400
FOUND = {"title": "Name is joined to a folder", "file": "app.py", "line": 2, "page": "/read", "severity": "high", "cwe": "CWE-22",
         "why": "dot-dot leaves the folder", "fix": "take the base name", "rule": {"title": "dot-dot", "surface": "server", "match": {"all": [
             {"field": "route", "op": "eq", "value": "/read"}, {"field": "args", "op": "regex", "value": "\\.\\./"}]}}}


def finds(*weaknesses):
    return {"stack": "python", "routes": ["/read"], "weaknesses": [dict(w) for w in weaknesses]}


class Named(Case):
    """As in a new installation whose operator has named the folder."""

    def setUp(self):
        super().setUp()
        self.engine.config["patch"].update(config.NEW_HOME["patch"])
        self.engine.config["defender"]["timers"] = dict(config.NEW_HOME["defender"]["timers"])
        self.ran = self.repo.parent / "ran"
        self.outcome(0)

    def outcome(self, code):
        self.engine.config["patch"]["test_command"] = [sys.executable, "-c", "import sys; open(sys.argv[1], 'a').write('x'); sys.exit(%d)" % code, str(self.ran)]

    def turn(self, defender):
        """The timer for the source comes round, and then the minute's cycle."""
        defender.inbox.put("source", source="t%s" % self.clock.now)
        first = defender.tick(20)
        defender._queue_repair()
        return first, defender.tick(20)

    def change(self, name="app.py", text="# more\n"):
        with open(self.repo / name, "a") as out:
            out.write(text)


class Review(Named):
    def test_the_mark_follows_the_code_and_nothing_else(self):
        first = sources.fingerprint(self.repo)
        self.assertTrue(first.startswith("git:"))
        (self.repo / "app.log").write_text("a request came in\n")       # not in the repository
        (self.repo / "app.py").touch()
        self.assertEqual(sources.fingerprint(self.repo), first)
        self.change()
        edited = sources.fingerprint(self.repo)
        git(self.repo, "commit", "-qam", "more")
        self.assertEqual(len({first, edited, sources.fingerprint(self.repo)}), 3)
        self.assertNotEqual(sources.fingerprint(self.repo / "tests"), sources.fingerprint(self.repo))

    def test_a_folder_without_a_repository(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "app.py").write_text("a = 1\n")
            (root / "app.db").write_text("1")
            first = sources.fingerprint(root)
            (root / "app.py").touch()
            (root / "app.db").write_text("22")
            self.assertEqual(sources.fingerprint(root), first)
            (root / "app.py").write_text("a = 2\n")     # of the same length
            self.assertNotEqual(sources.fingerprint(root), first)

    def test_a_model_reads_the_code_once_and_again_only_after_a_change(self):
        coder = Coder([], [finds(), finds()])
        defender = self.defender(coder)
        ran = [sources.watch(defender) for _ in range(2)]
        self.assertEqual((ran[0]["by"], ran[1]), ("coder", {"skipped": "reviewed a short while ago"}))
        self.clock.now += DAY
        self.assertEqual(sources.watch(defender), {"unchanged": True})
        self.change()
        self.assertEqual(sources.watch(defender)["by"], "coder")
        self.change()
        self.clock.now += DAY / 2
        self.assertIn("skipped", sources.watch(defender))       # a second change on the same day waits
        self.assertEqual(len(coder.tasks), 2)

    def test_a_review_that_failed_is_tried_again_later(self):
        coder = Coder([], [])
        coder.explore = lambda *a, **k: "I would rather not say"
        defender = self.defender(coder)
        self.assertIn("error", sources.watch(defender))
        self.assertIn("skipped", sources.watch(defender))
        self.clock.now += sources.AGAIN
        self.assertIn("error", sources.watch(defender))         # although nothing changed

    def test_a_review_by_hand_counts(self):
        defender = self.defender(Coder([], [finds()]))
        defender.survey(self.repo)
        self.clock.now += DAY
        self.assertEqual(sources.watch(defender), {"unchanged": True})

    def test_nothing_is_read_without_a_folder_or_a_model(self):
        self.assertIn("skipped", sources.watch(self.defender()))
        del self.engine.config["patch"]["source"]
        self.assertIn("skipped", sources.watch(self.defender(Coder())))

    def test_the_next_reviewer_hears_what_is_on_record_and_its_rules_are_not_written_twice(self):
        other = dict(FOUND, title="Order of anybody", page="/order", cwe="CWE-639", rule=None)
        coder = Coder([], [finds(FOUND), finds(FOUND, other)])
        defender, told = self.defender(coder), self.told()
        first = sources.watch(defender)
        self.assertEqual((len(first["new"]), len(first["rules"])), (1, 1))
        self.change()
        self.clock.now += DAY
        second = sources.watch(defender)
        self.assertEqual((len(second["new"]), second["rules"]), (1, []))
        self.assertNotIn("Name is joined", coder.tasks[0])
        self.assertIn("- app.py: Name is joined to a folder", coder.tasks[1])
        self.assertEqual([w["title"] for w in self.engine.store.get("self_profile")["weaknesses"]], ["Order of anybody", "Name is joined to a folder"])
        self.assertEqual(len(told), 2)

    def test_an_installation_from_before_reads_nothing_by_itself(self):
        self.engine.config["defender"].pop("timers")
        defender = self.defender(Coder())
        defender.setup()
        self.assertNotIn("source", {t["name"] for t in defender.inbox.timers()})
        self.engine.config["patch"] = {"source": str(self.repo), "daily": 4}
        weak_spots.learn(self.engine, [dict(FOUND)], "m")
        self.assertEqual((weak_spots.due(self.engine), osv.configured(self.engine)), ([], []))


class Fixes(Named):
    FIX = ("Weak spot 1: fixed", {"app.py": FIXED})

    def test_from_a_folder_to_a_question_and_from_the_answer_to_the_code(self):
        defender = self.defender(Coder([self.FIX], [finds(FOUND)]))
        first, then = self.turn(defender)
        self.assertEqual(first["handled"][0]["aside"]["by"], "coder")
        self.assertTrue(then["handled"][0]["result"]["patch"]["ok"])
        asked = self.box.pending()[0]
        self.assertIn("Tests: not run yet", asked["body"])
        self.assertFalse(self.ran.exists())             # nothing that the model wrote has run
        self.assertEqual((self.spot()["state"], git(self.repo, "log", "--oneline", "main").count("\n")), ("waiting", 1))
        told = self.told()
        self.assertTrue(self.answer(defender)["done"])
        self.assertEqual((self.ran.read_text(), self.spot()["state"], (self.repo / "app.py").read_text()), ("x", "repaired", FIXED))
        self.assertIn("The change is in the code", told[0])

    def test_an_approved_fix_that_fails_the_tests_is_not_merged(self):
        self.outcome(1)
        defender = self.defender(Coder([self.FIX], [finds(FOUND)]))
        self.turn(defender)
        told, head = self.told(), git(self.repo, "rev-parse", "HEAD")
        result = self.answer(defender)
        self.assertTrue(result["tests_failed"])
        self.assertEqual((git(self.repo, "rev-parse", "HEAD"), git(self.repo, "worktree", "list").count("\n")), (head, 0))
        self.assertEqual((self.spot()["state"], self.spot()["tried"][-1]["result"]), ("known", "failed the project's tests"))
        self.assertIn("The project's tests fail with the change", told[0])
        self.assertEqual(weak_spots.due(self.engine), [])       # nobody pays for the same draft again

    def test_a_checkout_in_use_brings_the_same_question_back(self):
        defender = self.defender(Coder([self.FIX], [finds(FOUND)]))
        self.turn(defender)
        self.change("tests/test_app.py")
        for _ in range(2):
            result = self.answer(defender)
            self.assertEqual((result["done"], self.spot()["state"], self.spot()["tried"][-1]["approval"]), (False, "waiting", result["again"]))
            self.assertTrue(self.box.pending()[0]["body"].startswith("Approved, but not merged: the checkout has uncommitted changes"))
            self.assertEqual(self.box.pending()[0]["body"].count("Branch immunity/"), 1)
        git(self.repo, "commit", "-qam", "done")
        self.assertTrue(self.answer(defender)["done"])
        self.assertEqual(self.spot()["state"], "repaired")

    def test_what_the_author_left_open_is_not_called_repaired(self):
        header = dict(FOUND, title="Identity from a header", page="/loans", cwe="CWE-290", severity="low", rule=None)
        said = "Weak spot 1: fixed\n**Weak spot 2:** not fixed, because nothing here can check who sent it."
        defender = self.defender(Coder([(said, {"app.py": FIXED})], [finds(FOUND, header)]))
        told = self.told()
        self.turn(defender)
        states = {s["title"]: s for s in weak_spots.listing(self.engine)}
        asked, left = self.box.pending()[0], states["Identity from a header"]
        self.assertEqual((asked["title"], left["state"], left["id"] in asked["body"]), ("Merge the drafted fix for: 1 weak spot(s)", "known", True))
        self.assertTrue(self.answer(defender)["done"])
        self.assertEqual({s["title"]: s["state"] for s in weak_spots.listing(self.engine)},
                         {"Name is joined to a folder": "repaired", "Identity from a header": "known"})
        self.assertIn("nothing here can check", weak_spots.listing(self.engine, ("known",))[0]["tried"][0]["result"])
        self.assertTrue(any("could not close this" in t for t in told))
        self.assertEqual(weak_spots.due(self.engine), [])

    def test_the_tests_come_first_where_the_operator_says_so_and_by_hand(self):
        self.engine.config["patch"]["test_before_approval"] = True
        defender = self.defender(Coder([self.FIX], [finds(FOUND)]))
        self.turn(defender)
        self.assertIn("Tests: passed", self.box.pending()[0]["body"])
        self.engine.config["patch"]["test_before_approval"] = False
        self.answer(defender, "denied")
        result = weak_spots.repair(self.defender(Coder([self.FIX])), [self.spot()])
        self.assertEqual(result["patch"]["tests"], "passed")

    def test_no_program_of_the_project_runs_while_a_fix_is_drafted(self):
        git(self.repo, "config", "core.hooksPath", ".hooks")
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED})], [finds(FOUND)])
        write = coder.patch

        def with_hook(system, prompt, cwd, **more):
            (Path(cwd) / ".hooks").mkdir()
            hook = Path(cwd) / ".hooks/pre-commit"
            hook.write_text("#!/bin/sh\necho x >> '%s'\n" % self.ran.as_posix())
            hook.chmod(0o755)
            return write(system, prompt, cwd, **more)
        coder.patch = with_hook
        self.turn(self.defender(coder))
        self.assertEqual((len(self.box.pending()), self.ran.exists()), (1, False))

    def test_a_draft_that_reaches_for_git_itself_is_thrown_away(self):
        for name in (".git", "sub/.git/config", "sub/.GIT"):
            with self.subTest(name=name):
                coder = Coder([], [])

                def reach(system, prompt, cwd, **more):
                    (Path(cwd) / name).parent.mkdir(parents=True, exist_ok=True)
                    (Path(cwd) / name).unlink(missing_ok=True)      # Windows does not overwrite a hidden file
                    (Path(cwd) / name).write_text("gitdir: elsewhere\n")
                    return "Weak spot 1: fixed"
                coder.patch = reach
                weak_spots.learn(self.engine, [dict(FOUND, page="/" + name)], "m")
                result = fixes.draft(self.engine, self.defender(coder).roster, self.box, self.repo, spots=weak_spots.listing(self.engine)[-1:])
                self.assertIn("changed files of git itself", result["error"])
                self.assertEqual((self.box.pending(), git(self.repo, "branch", "--list", "immunity/*")), ([], ""))

    def test_a_few_at_a_time_the_worst_first_and_never_two_drafts(self):
        rows = [dict(FOUND, page="/p%d" % n, severity=s, rule=None) for n, s in enumerate(["low", "high", "medium", "critical", "low", "high"])]
        weak_spots.learn(self.engine, rows, "m")
        due = weak_spots.due(self.engine)
        self.assertEqual([s["severity"] for s in due], ["critical", "high", "high", "medium"])
        defender = self.defender(Coder([("fixed", {"app.py": FIXED})] * 2))
        self.assertTrue(weak_spots.repair(defender)["patch"]["ok"])
        self.assertEqual(weak_spots.due(self.engine), [])
        self.report(self.attack())          # what a client shows does not wait for that
        self.assertEqual([s["state"] for s in weak_spots.due(self.engine)], ["open"])

    def test_what_is_missing_for_a_draft_is_said_once_and_costs_no_try(self):
        weak_spots.learn(self.engine, [dict(FOUND)], "m")
        reader = Coder()
        reader.can_patch = False
        told, defender = self.told(), self.defender(reader)
        for _ in range(2):
            self.assertIn("coding-agent CLI", weak_spots.repair(defender)["error"])
        self.assertEqual((len(told), self.spot()["tried"], self.engine.store.get("weak_spot_repairs")), (1, [], None))
        self.assertTrue(weak_spots.repair(self.defender(Coder([self.FIX])))["patch"]["ok"])

    def test_without_a_folder_the_operator_hears_only_of_what_got_through(self):
        del self.engine.config["patch"]["source"]
        self.report(self.attack())
        told, defender = self.told(), self.defender(Coder())
        for _ in range(2):
            defender._queue_repair()
        self.assertEqual((len(told), defender.inbox.counts()), (1, {}))
        self.assertIn("immunity init --source", told[0])


def advisory(identifier, package, ecosystem="PyPI", *, ranges, cve=""):
    return {"id": identifier, "summary": "s", "aliases": [cve] if cve else [], "affected": [{
        "package": {"name": package, "ecosystem": ecosystem}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}, {"fixed": b}]} for a, b in ranges]}]}


class Published:
    """A stand-in for OSV that knows ranges of plain versions."""

    def __init__(self, *advisories):
        self.advisories, self.down, self.asked = list(advisories), False, 0

    def __call__(self, url, body=None):
        self.asked += 1
        if self.down:
            raise OSError("offline")
        if body is None:
            return next(a for a in self.advisories if a["id"] == url.rsplit("/", 1)[-1])
        at = versions._order
        return {"results": [{"vulns": [{"id": a["id"]} for a in self.advisories for hit in a["affected"]
                                       if (hit["package"]["name"], hit["package"]["ecosystem"]) == (q["package"]["name"], q["package"]["ecosystem"])
                                       and any(at(r["events"][0]["introduced"]) <= at(q["version"]) < at(r["events"][1]["fixed"]) for r in hit["ranges"])]}
                            for q in body["queries"]]}


JINJA = advisory("GHSA-aaaa", "jinja2", ranges=[("0.0", "2.11.3"), ("3.0", "3.1.3")], cve="CVE-2099-10001")
DJANGO = advisory("GHSA-bbbb", "django", ranges=[("0.0", "4.2.9")], cve="CVE-2099-10002")


class Versions(Named):
    def setUp(self):
        super().setUp()
        self.write("requirements.txt", "# web\r\nJinja2==3.1.2  # templates\r\nflask==2.0.1\r\ndjango==3.2.1; python_version > '3'\r\n")
        self.published = Published(dict(JINJA, affected=[dict(JINJA["affected"][0], package={"name": "Jinja2", "ecosystem": "PyPI"})]))
        self.worker = self.defender()

    def write(self, name, text, commit=True):
        (self.repo / name).parent.mkdir(exist_ok=True)
        (self.repo / name).write_bytes(text.encode())
        if commit:
            git(self.repo, "add", "-A")
            git(self.repo, "commit", "-q", "--allow-empty", "-m", name)

    def check(self):
        """The feed timer comes round."""
        self.clock.now += 3600
        with patch.object(osv, "_http", self.published):
            self.worker.inbox.put("feed", source="t%s" % self.clock.now)
            return self.worker.tick(20)["handled"][0].get("aside")

    def test_a_published_vulnerability_ends_in_a_new_version_that_a_person_approves(self):
        self.assertTrue(self.check()["approval"])
        asked = self.box.pending()[0]
        self.assertEqual(asked["title"], "Raise Jinja2 3.1.2 to 3.1.3")
        self.assertIn("Jinja2 3.1.2 -> 3.1.3 (CVE-2099-10001)", asked["body"])
        self.assertFalse(self.ran.exists())
        self.assertIsNone(self.check().get("approval"))         # asked once
        self.assertTrue(self.answer(self.worker)["done"])
        self.assertEqual((self.repo / "requirements.txt").read_bytes(),
                         b"# web\r\nJinja2==3.1.3  # templates\r\nflask==2.0.1\r\ndjango==3.2.1; python_version > '3'\r\n")
        self.assertEqual((self.check(), self.box.pending()), (None, []))

    def test_a_new_vulnerability_takes_the_place_of_the_question_and_a_big_step_waits_for_its_own(self):
        self.check()
        old = self.box.pending()[0]
        self.published.advisories += [advisory("GHSA-cccc", "flask", ranges=[("0.0", "2.0.4")]), DJANGO]
        self.check()
        asked = self.box.pending()
        self.assertEqual([a["title"] for a in asked], ["Raise 2 packages with published vulnerabilities"])
        self.assertEqual((self.box.get(old["id"])["status"], "django" in asked[0]["body"]), ("withdrawn", False))
        self.assertTrue(self.answer(self.worker)["done"])
        self.check()
        self.assertIn("django 3.2.1 -> 4.2.9 (CVE-2099-10002), another major version", self.box.pending()[0]["body"])
        self.assertTrue(self.answer(self.worker)["done"])
        self.assertIn(b"django==4.2.9;", (self.repo / "requirements.txt").read_bytes())

    def test_another_vulnerability_of_the_same_package_leaves_one_question(self):
        self.check()
        self.published.advisories.append(advisory("GHSA-dddd", "Jinja2", ranges=[("3.0", "3.1.6")]))
        self.check()
        self.assertEqual([a["title"] for a in self.box.pending()], ["Raise Jinja2 3.1.2 to 3.1.6"])
        self.assertEqual(len(git(self.repo, "worktree", "list").splitlines()), 2)

    def test_what_was_declined_is_asked_again_only_for_another_vulnerability(self):
        self.check()
        self.answer(self.worker, "denied")
        self.check()
        self.assertEqual(self.box.pending(), [])
        self.published.advisories.append(advisory("GHSA-dddd", "Jinja2", ranges=[("3.0", "3.1.6")]))
        self.check()
        self.assertEqual(self.box.pending()[0]["title"], "Raise Jinja2 3.1.2 to 3.1.6")

    def test_a_question_that_nobody_answered_comes_back(self):
        self.check()
        first = self.box.pending()[0]["id"]
        self.clock.now += fixes.WAIT
        self.worker.pump()
        self.worker.tick(20)
        self.assertEqual(self.box.get(first)["status"], "expired")
        self.check()
        self.assertEqual([a["title"] for a in self.box.pending()], ["Raise Jinja2 3.1.2 to 3.1.3"])

    def test_the_nearest_version_that_nothing_is_known_about(self):
        def after(version, *advisories):
            return versions.better("PyPI", "p", version, Published(*advisories))[0]
        branches = advisory("A-1", "p", ranges=[("1.0", "1.4.2"), ("2.0", "2.3.1")])
        self.assertEqual((after("2.1", branches), after("1.0.0", branches)), ("2.3.1", "1.4.2"))        # never back
        self.assertEqual(after("2.1", branches, advisory("A-2", "p", ranges=[("2.3", "2.3.4")])), "2.3.4")     # the fix has one of its own
        self.assertEqual(after("9.0", branches), "")
        self.assertEqual(after("2.1rc1", branches), "")
        self.assertEqual(after("2.1", advisory("A-3", "p", ranges=[("2.0", "2.10")])), "2.10")
        self.assertEqual(after("2.1", {**branches, "affected": [{"package": {"name": "p", "ecosystem": "PyPI"}, "ranges": [
            {"events": [{"introduced": "0"}, {"fixed": "9f" * 20}]}, {"events": [{"introduced": "0"}, {"fixed": "3.0"}]}]}]}), "3.0")
        malicious = advisory("MAL-2099-1", "p", ranges=[("0.0", "9.0")])
        self.assertEqual(after("2.1", malicious), "")
        down = Published(branches)
        down.down = True
        self.assertIsNone(versions.better("PyPI", "p", "2.1", down)[0])

    def test_nobody_is_asked_while_osv_is_away_and_the_next_check_makes_up_for_it(self):
        fetch, calls = self.published, []

        def once(url, body=None):
            calls.append(url)
            if len(calls) == 3:         # the check itself went through
                raise OSError("offline")
            return fetch(url, body)
        self.published = once
        self.check()
        self.assertEqual(self.box.pending(), [])
        self.check()
        self.assertEqual(len(self.box.pending()), 1)

    def test_a_lock_or_a_checksum_is_left_to_the_package_manager(self):
        told = self.told()
        cases = {"uv.lock": ('[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n', "uv lock --upgrade-package Jinja2==3.1.3"),
                 "poetry.lock": ('[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n', "poetry update Jinja2"),
                 "requirements-prod.txt": ("Jinja2==3.1.2 \\\n    --hash=sha256:00\n", "pip-compile --generate-hashes")}
        for name, (text, command) in cases.items():
            with self.subTest(name=name):
                self.write(name, text)
                self.engine.store.put(versions.KEY, {})
                told.clear()
                self.check()
                self.assertEqual((self.box.pending(), len([t for t in told if command in t])), ([], 1))
                self.check()
                self.assertEqual(len([t for t in told if command in t]), 1)
                (self.repo / name).unlink()

    def test_packages_for_node(self):
        self.published = Published(advisory("N-1", "left", "npm", ranges=[("0.0", "1.2.4")]))
        told = self.told()
        self.write("web/package.json", '{\n  "dependencies": {"left": "1.2.3", "lefty": "1.2.3"}\n}\n')
        self.check()
        self.assertEqual(self.box.pending()[0]["title"], "Raise left 1.2.3 to 1.2.4")
        self.assertTrue(self.answer(self.worker)["done"])
        self.assertEqual((self.repo / "web/package.json").read_text(), '{\n  "dependencies": {"left": "1.2.4", "lefty": "1.2.3"}\n}\n')
        self.write("web/package.json", '{"dependencies": {"left": "1.2.3"}}')
        self.write("package-lock.json", "{}")           # one lock for the whole workspace
        self.check()
        self.assertEqual((self.box.pending(), [t for t in told if "npm install left@1.2.4" in t] != []), ([], True))

    def test_a_folder_without_a_repository_or_without_the_commit(self):
        told = self.told()
        self.write("requirements.txt", "Jinja2==3.1.1\n", commit=False)
        self.check()
        self.check()
        self.assertEqual((self.box.pending(), len([t for t in told if "not in a commit yet" in t])), ([], 1))
        git(self.repo, "commit", "-qam", "now it is")
        self.check()
        self.assertEqual(self.box.pending()[0]["title"], "Raise Jinja2 3.1.1 to 3.1.3")

    def test_tests_that_fail_first_keep_the_question_away(self):
        self.engine.config["patch"]["test_before_approval"] = True
        self.outcome(1)
        told = self.told()
        for _ in range(2):
            self.check()
        self.assertEqual((self.box.pending(), len([t for t in told if "tests fail with the new versions" in t]), self.ran.read_text()), ([], 1, "x"))

    def test_a_model_reads_only_the_worst_advisories_of_a_day_and_attacks_come_first(self):
        rows = [dict(advisory("CVE-2099-20%03d" % n, "flask", ranges=[("0.0", "2.0.4")]), database_specific={"severity": s})
                for n, s in enumerate(["LOW"] * 11 + ["CRITICAL"] * 11)]
        rows += [dict(row, id=row["id"].replace("CVE-2099-", "PYSEC-2099-"), aliases=[row["id"]]) for row in rows[-3:]]
        self.published = Published(*rows)
        read = []
        self.worker.vaccinate = lambda found: read.append(found["id"]) or {}
        self.worker.inbox.put("experience", source="something else")
        self.check()
        self.worker.tick(40)
        self.assertEqual((len(read), sum(int(r[-2:]) >= 11 for r in read)), (20, 11))
        self.assertEqual(len({r[-5:] for r in read}), 20)
        self.worker.inbox.put("advisory", {"id": "x"}, source="1")
        self.worker.inbox.put("incident", {"incident": "i"}, source="2")
        self.worker.inbox.acquire(self.worker.owner)
        self.assertEqual(self.worker.inbox.claim(self.worker.owner)["kind"], "incident")

    def test_the_first_notice_says_what_comes_next(self):
        told = self.told()
        self.check()
        self.assertTrue(any("you will be asked about that change" in t for t in told))


class Setting(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home, self.app = Path(folder.name).resolve() / "home", Path(folder.name).resolve() / "app"
        self.app.mkdir()

    def init(self, *args, answers=(), code=0):
        heard = iter(answers)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err, \
                patch("dynamic_immunity.operator.agent_session", return_value=False), \
                patch("sys.stdin.isatty", return_value=bool(answers)), patch("builtins.input", lambda *_: next(heard)):
            self.assertEqual(cli.main(["--home", str(self.home), "init", *args]), code)
        self.assertEqual(list(heard), [])
        return out.getvalue() + err.getvalue()

    def source(self):
        return (config.load(self.home).get("patch") or {}).get("source")

    def test_the_question_can_be_answered_or_skipped(self):
        said = self.init(answers=("n", str(self.app / "nowhere"), str(self.app)))
        self.assertIn("nowhere is not a folder", said)
        self.assertIn("Packages are checked", said)
        self.assertEqual(self.source(), str(self.app))
        self.assertEqual(config.load(self.home)["patch"]["daily"], 2)

    def test_skipped_it_is_named_later(self):
        self.assertIn("immunity init --source", self.init(answers=("n", "")))
        self.assertIsNone(self.source())
        self.init("--source", str(self.app))
        self.assertEqual(self.source(), str(self.app))

    def test_a_script_is_never_asked_and_a_wrong_folder_is_refused(self):
        self.init("--source", str(self.app / "nowhere"), code=2)
        self.init("--no-ai")
        self.assertIsNone(self.source())

    def wizard(self, *answers):
        self.init("--no-ai")
        engine = Engine(self.home, config=config.load(self.home), store=Store(":memory:"))
        heard = iter(answers)
        with patch.object(setup, "_ask", lambda label, default="": next(heard)), patch("sys.stdin.isatty", return_value=True), \
                contextlib.redirect_stderr(io.StringIO()):
            setup.wizard(engine)
        self.assertEqual(list(heard), [])
        return config.load(self.home)

    def test_the_folder_brings_the_permission_to_read_it(self):
        found = self.wizard("routed", "claude", "coder", "env:K", "", "triage,review", str(self.app), "notify", "9", "no", "no", "yes")
        gateway = found["defender"]["gateway"]
        self.assertEqual(gateway["routes"], {"triage": ["coder"], "review": ["coder"], "survey": ["coder"], "patch": ["coder"]})
        self.assertEqual((gateway["profiles"]["coder"]["allow"], found["patch"]["source"]), (["events", "source", "workspace"], str(self.app)))

    def test_without_a_folder_nothing_may_be_read(self):
        found = self.wizard("routed", "claude", "coder", "env:K", "", "triage", "", "notify", "9", "no", "no", "yes")
        self.assertEqual((found["defender"]["gateway"]["routes"], "source" in found["patch"]), ({"triage": ["coder"]}, False))

    def test_an_api_gets_room_for_a_long_answer(self):
        config.init_home(self.home, {"patch": {"source": str(self.app)}})
        found = self.wizard("routed", "openai", "api", "env:K", "m", "triage", "yes", "notify", "9", "no", "no", "yes")
        gateway = found["defender"]["gateway"]
        self.assertEqual((gateway["routes"], gateway["limits"]["max_output_tokens"]), ({"triage": ["api"], "survey": ["api"]}, setup.LONG))


if __name__ == "__main__":
    unittest.main()
