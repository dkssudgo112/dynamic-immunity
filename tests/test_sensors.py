import os
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import config as cfg
from dynamic_immunity import notify
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event, tool_event
from dynamic_immunity.sensors import canary
from dynamic_immunity.sensors.logtail import LogTail, clean_ip, feed
from dynamic_immunity.store import Store

BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "Accept": "text/html",
           "Accept-Language": "en-US", "Host": "app.test"}

SSH_LINES = [
    "Dec 11 10:15:01 web1 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2",
    "Dec 11 10:15:03 web1 sshd[1234]: Failed password for root from 2001:db8::1 port 51234 ssh2",
    "Dec  1 10:15:05 web1 sshd[1240]: Invalid user oracle from 198.51.100.23 port 40022",
    "2026-12-11T10:15:05.123456+09:00 web1 sshd-session[1240]: Invalid user git from 2001:db8:0:0::beef port 40022",
    "Dec 11 10:15:08 web1 sshd[1250]: message repeated 2 times: [ Failed password for root from 192.0.2.77 port 4000 ssh2]",
]
SSH_NOISE = [
    "Dec 11 10:15:09 web1 sshd[1260]: Accepted password for deploy from 192.0.2.10 port 51000 ssh2",
    "Dec 11 10:15:09 web1 sshd[1260]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)",
    "Dec 11 10:15:10 web1 app[77]: user said: sshd[1]: Failed password for root from 192.0.2.66 port 1 ssh2",
    "Dec 11 10:15:11 web1 CRON[88]: (root) CMD (run-parts /etc/cron.hourly)",
]
NGINX_LINES = [
    '203.0.113.9 - alice [11/Dec/2026:10:15:01 +0000] "POST /login HTTP/1.1" 401 153 "-" "Mozilla/5.0"',
    '198.51.100.7 - - [11/Dec/2026:10:15:02 +0000] "GET /admin HTTP/1.1" 403 548',
    '2001:db8::7 - - [11/Dec/2026:10:15:03 +0000] "GET /private HTTP/2.0" 401 0 "-" "curl/8.5.0"',
]
NGINX_NOISE = [
    '192.0.2.4 - - [11/Dec/2026:10:15:04 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"',
    '192.0.2.4 - - [11/Dec/2026:10:15:04 +0000] "GET /401 HTTP/1.1" 200 401 "-" "Mozilla/5.0"',
    '192.0.2.4 - - [11/Dec/2026:10:15:05 +0000] "GET /missing HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
]


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class SensorCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def make_engine(self, **overrides):
        home = self.tmp / ".immunity"
        config = cfg.init_home(home, overrides or None)
        store = Store(":memory:")
        self.addCleanup(store.close)
        return Engine(home, config=config, store=store, clock=Clock())


def append(path, *lines, end="\n"):
    with open(path, "ab") as handle:
        for line in lines:
            handle.write(line.encode("utf-8") + end.encode("utf-8"))


def failure(ip, user="root", second=1):
    return f"Dec 11 10:20:{second:02d} web1 sshd[2000]: Failed password for {user} from {ip} port 40000 ssh2"


class LogTailFollowing(SensorCase):
    def setUp(self):
        super().setUp()
        self.log = self.tmp / "auth.log"

    def test_starts_at_the_end_and_returns_only_new_matches(self):
        append(self.log, failure("203.0.113.1"), failure("203.0.113.2"))
        tail = LogTail(self.log, "sshd")
        self.assertEqual(tail.poll(), [])
        append(self.log, failure("203.0.113.3", user="deploy"), SSH_NOISE[0])
        found = tail.poll()
        self.assertEqual([(m["ip"], m["user"]) for m in found], [("203.0.113.3", "deploy")])
        self.assertEqual(found[0]["source"], "sshd")
        self.assertEqual(found[0]["path"], str(self.log))
        self.assertEqual(tail.poll(), [])

    def test_can_read_from_the_beginning(self):
        append(self.log, failure("203.0.113.1"), failure("203.0.113.2"))
        tail = LogTail(self.log, "sshd", start_at_end=False)
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.1", "203.0.113.2"])

    def test_unfinished_line_waits_for_its_newline(self):
        tail = LogTail(self.log, "sshd")
        line = failure("203.0.113.4")
        append(self.log, line[:40], end="")
        self.assertEqual(tail.poll(), [])
        append(self.log, line[40:])
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.4"])

    def test_starting_in_the_middle_of_a_line_skips_its_remainder(self):
        line = failure("203.0.113.4")
        append(self.log, line[:40], end="")
        tail = LogTail(self.log, r"from (?P<ip>[0-9.]+) port")
        append(self.log, line[40:], failure("203.0.113.5"))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.5"])

    def test_rotation_by_rename(self):
        append(self.log, failure("203.0.113.1"))
        tail = LogTail(self.log, "sshd")
        append(self.log, failure("203.0.113.2"))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.2"])
        os.replace(self.log, self.tmp / "auth.log.1")
        append(self.log, failure("203.0.113.3", second=30), failure("203.0.113.4", second=31),
               failure("203.0.113.5", second=32))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.3", "203.0.113.4", "203.0.113.5"])
        append(self.log, failure("203.0.113.6", second=33))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.6"])

    def test_rewritten_file_with_same_identity_is_read_from_the_start(self):
        # Same path and inode, at least as large as before: only the content gives the rotation away.
        append(self.log, failure("203.0.113.1", second=1))
        tail = LogTail(self.log, "sshd")
        with open(self.log, "wb") as handle:
            handle.write((failure("203.0.113.8", second=40) + "\n" + failure("203.0.113.9", second=41) + "\n")
                         .encode())
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.8", "203.0.113.9"])

    def test_truncation(self):
        append(self.log, failure("203.0.113.1"), failure("203.0.113.2"), failure("203.0.113.3"))
        tail = LogTail(self.log, "sshd")
        with open(self.log, "wb"):
            pass  # copytruncate
        self.assertEqual(tail.poll(), [])
        append(self.log, failure("203.0.113.4", second=50))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.4"])

    def test_missing_file_never_raises(self):
        tail = LogTail(self.log, "sshd")
        self.assertEqual(tail.poll(), [])
        append(self.log, failure("203.0.113.1"))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.1"])
        os.remove(self.log)
        self.assertEqual(tail.poll(), [])
        append(self.log, failure("203.0.113.2", second=2))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.2"])
        self.assertEqual(LogTail(self.tmp, "sshd").poll(), [])  # A directory is not a log.

    def test_line_length_is_bounded(self):
        tail = LogTail(self.log, "sshd", max_line=256)
        append(self.log, "x" * 300_000, failure("203.0.113.1"))
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.1"])
        # A long line that never ends is given up on, and following lines are still read.
        append(self.log, "y" * 5000, end="")
        self.assertEqual(tail.poll(), [])
        append(self.log, "y" * 5000, failure("203.0.113.2", second=2))
        found = tail.poll()
        self.assertEqual([m["ip"] for m in found], ["203.0.113.2"])
        self.assertLessEqual(len(found[0]["line"]), 512)

    def test_invalid_bytes_do_not_break_reading(self):
        tail = LogTail(self.log, "sshd")
        with open(self.log, "ab") as handle:
            handle.write(b"\xff\xfe garbage \x00\n" + failure("203.0.113.1").encode() + b"\r\n")
        self.assertEqual([m["ip"] for m in tail.poll()], ["203.0.113.1"])


class LogTailPatterns(SensorCase):
    def poll_lines(self, pattern, lines):
        log = self.tmp / "sample.log"
        tail = LogTail(log, pattern)
        append(log, *lines)
        return tail.poll()

    def test_sshd_preset(self):
        found = self.poll_lines("sshd", SSH_LINES + SSH_NOISE)
        self.assertEqual([(m["ip"], m["user"]) for m in found],
                         [("203.0.113.5", "admin"), ("2001:db8::1", "root"), ("198.51.100.23", "oracle"),
                          ("2001:db8::beef", "git"), ("192.0.2.77", "root")])

    def test_sshd_user_name_cannot_blame_another_address(self):
        forged = ("Dec 11 10:15:07 web1 sshd[1250]: Failed password for invalid user root from 203.0.113.99 "
                  "port 22 ssh2 from 198.51.100.5 port 4242 ssh2")
        found = self.poll_lines("sshd", [forged])
        self.assertEqual([m["ip"] for m in found], ["198.51.100.5"])

    def test_nginx_auth_preset(self):
        found = self.poll_lines("nginx-auth", NGINX_LINES + NGINX_NOISE)
        self.assertEqual([(m["ip"], m["user"], m["status"]) for m in found],
                         [("203.0.113.9", "alice", "401"), ("198.51.100.7", "", "403"), ("2001:db8::7", "", "401")])
        self.assertEqual(found[0]["request"], "POST /login HTTP/1.1")

    def test_custom_pattern(self):
        found = self.poll_lines(r"^auth fail ip=(?P<ip>\S+) who=(?P<user>\w+)",
                                ["auth fail ip=192.0.2.8 who=bob", "auth fail ip=not-an-address who=bob",
                                 "auth ok ip=192.0.2.9 who=bob"])
        self.assertEqual([(m["ip"], m["user"], m["source"]) for m in found], [("192.0.2.8", "bob", "custom")])
        with self.assertRaises(ValueError):
            LogTail(self.tmp / "x.log", r"auth fail (\S+)")

    def test_addresses_are_canonical(self):
        self.assertEqual(clean_ip("::ffff:203.0.113.77"), "203.0.113.77")
        self.assertEqual(clean_ip("2001:DB8:0:0::BEEF"), "2001:db8::beef")
        self.assertEqual(clean_ip("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(clean_ip("999.1.1.1"), "")


class FeedingTheEngine(SensorCase):
    def test_repeated_ssh_failures_quarantine_then_block_the_address_for_http_too(self):
        engine = self.make_engine()
        log = self.tmp / "auth.log"
        tail = LogTail(log, "sshd")
        append(log, *[failure("203.0.113.5", second=n) for n in range(4)], SSH_NOISE[0])
        stages = feed(engine, tail.poll())
        self.assertEqual(stages, ["normal", "watch", "watch", "quarantine"])

        admin = engine.evaluate(http_event("GET", "/admin/users", BROWSER, b"", "203.0.113.5"))
        self.assertEqual(admin.action, "deny", admin.explain())
        other = engine.evaluate(http_event("GET", "/admin/users", BROWSER, b"", "192.0.2.10"))
        self.assertEqual(other.action, "allow", other.explain())

        append(log, *[failure("203.0.113.5", second=10 + n) for n in range(3)])
        self.assertEqual(feed(engine, tail.poll())[-1], "blocked")
        home = engine.evaluate(http_event("GET", "/", BROWSER, b"", "203.0.113.5"))
        self.assertEqual(home.action, "deny")
        self.assertEqual(home.reasons[0].rule, "stage.blocked")

        events = engine.store.timeline("ip:203.0.113.5")
        self.assertEqual(events[0]["kind"], "host.auth_failure")
        self.assertIn("innate.host.auth-failure", events[0]["rules"])

    def test_ipv6_and_mapped_addresses_use_the_http_principal(self):
        engine = self.make_engine()
        matches = [{"ip": "::ffff:203.0.113.77", "user": "root"}] * 2 + [{"ip": "2001:DB8::1", "user": "root"}]
        feed(engine, matches)
        self.assertEqual(engine.store.principal("ip:203.0.113.77")["hits"], 2)
        self.assertEqual(engine.store.principal("ip:2001:db8::1")["hits"], 1)

    def test_ignored_and_unusable_addresses_are_not_reported(self):
        engine = self.make_engine(sensors={"ignore_ips": ["192.0.2.0/24", "2001:db8:aa::/48", "nonsense"]})
        matches = [{"ip": "192.0.2.10"}] * 6 + [{"ip": "2001:db8:aa::5"}, {"ip": "not-an-address"}, {}]
        self.assertEqual(feed(engine, matches), ["normal"] * 9)
        self.assertEqual(engine.store.principal("ip:192.0.2.10")["hits"], 0)
        self.assertEqual(feed(engine, [{"ip": "198.51.100.1"}] * 2), ["normal", "watch"])


class CanaryFiles(SensorCase):
    def test_plant_writes_decoys_with_honeytokens_and_registers_them(self):
        engine = self.make_engine()
        target = self.tmp / "srv" / "backups"
        planted = canary.plant(engine, target)
        self.assertEqual(sorted(p.name for p in planted), sorted(canary.DEFAULT_NAMES))
        tokens = engine.config["honeytokens"]
        for path in planted:
            self.assertTrue(path.is_absolute())
            text = path.read_text(encoding="utf-8")
            self.assertTrue(any(token in text for token in tokens), path.name)
            for real_shape in ("AKIA", "ghp_", "sk-", "xoxb-", "-----BEGIN"):
                self.assertNotIn(real_shape, text)
        self.assertEqual(sorted(engine.store.get("canaries")), sorted(str(p) for p in planted))
        state = engine.store.get("canary_state")
        self.assertEqual(set(state), {str(p) for p in planted})
        self.assertTrue(all(len(entry["sha256"]) == 64 and entry["mtime_ns"] for entry in state.values()))
        self.assertEqual(canary.check(engine), [])

    def test_plant_never_overwrites_a_file_that_is_not_a_canary(self):
        engine = self.make_engine()
        mine = self.tmp / "passwords-backup.txt"
        mine.write_text("my real notes\n", encoding="utf-8")
        planted = canary.plant(engine, self.tmp)
        self.assertEqual(mine.read_text(encoding="utf-8"), "my real notes\n")
        self.assertNotIn(mine, planted)
        self.assertNotIn(str(mine), engine.store.get("canaries"))
        self.assertEqual(len(planted), len(canary.DEFAULT_NAMES) - 1)
        self.assertEqual(canary.check(engine), [])

    def test_planting_again_changes_nothing(self):
        engine = self.make_engine()
        first = canary.plant(engine, self.tmp, ["old-keys.txt"])
        before = first[0].read_bytes(), engine.store.get("canary_state")
        second = canary.plant(engine, self.tmp, ["old-keys.txt"])
        self.assertEqual(first, second)
        self.assertEqual((second[0].read_bytes(), engine.store.get("canary_state")), before)
        self.assertEqual(engine.store.get("canaries"), [str(first[0])])
        with self.assertRaises(ValueError):
            canary.plant(engine, self.tmp, [os.path.join("..", "escape.txt")])

    def test_check_reports_modify_delete_and_replace_once_each(self):
        engine = self.make_engine()
        modified, deleted, replaced = canary.plant(engine, self.tmp)

        with open(modified, "a", encoding="utf-8") as handle:
            handle.write("tampered\n")
        os.remove(deleted)
        other = self.tmp / "other.txt"
        other.write_text("something else entirely\n", encoding="utf-8")
        os.replace(other, replaced)

        findings = canary.check(engine)
        self.assertEqual({f["path"]: f["change"] for f in findings},
                         {str(modified): "modified", str(deleted): "deleted", str(replaced): "replaced"})
        self.assertEqual(canary.check(engine), [])  # Each change is reported once.

        self.assertEqual(findings[0]["stage"], "blocked")
        self.assertEqual(engine.stage_of(engine.store.principal("host:local")), "blocked")
        event = engine.store.event(findings[0]["event_id"])
        self.assertEqual(event["kind"], "host.canary")
        self.assertIn("innate.host.canary", event["rules"])
        alerts = [a for a in notify.recent(engine.home) if a["kind"] == "canary"]
        self.assertEqual(sorted(a["change"] for a in alerts), ["deleted", "modified", "replaced"])

        deleted.write_text("put back by someone\n", encoding="utf-8")
        again = canary.check(engine)
        self.assertEqual([(f["path"], f["change"]) for f in again], [(str(deleted), "replaced")])

    def test_planting_reports_a_missing_canary_before_restoring_it(self):
        engine = self.make_engine()
        (path,) = canary.plant(engine, self.tmp, ["old-keys.txt"])
        os.remove(path)
        self.assertEqual(canary.plant(engine, self.tmp, ["old-keys.txt"]), [path])
        self.assertTrue(path.is_file())
        alerts = [a for a in notify.recent(engine.home) if a["kind"] == "canary"]
        self.assertEqual([(a["path"], a["change"]) for a in alerts], [(str(path), "deleted")])
        self.assertEqual(canary.check(engine), [])

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "needs unprivileged symlinks")
    def test_a_link_in_place_of_a_canary_is_reported_and_not_followed(self):
        engine = self.make_engine()
        (path,) = canary.plant(engine, self.tmp, ["old-keys.txt"])
        os.remove(path)
        os.symlink(self.tmp / "does-not-exist", path)
        self.assertEqual([f["change"] for f in canary.check(engine)], ["replaced"])

    def test_a_guarded_agent_reading_a_canary_is_stopped_by_the_engine(self):
        engine = self.make_engine()
        planted = canary.plant(engine, self.tmp)
        event = tool_event("s1", "Read", {"file_path": str(planted[0])}, agent_config=engine.config["agent"])
        decision = engine.evaluate(event)
        self.assertEqual(decision.action, "deny", decision.explain())
        self.assertIn("innate.agent.canary", [r.rule for r in decision.reasons])


if __name__ == "__main__":
    unittest.main()
