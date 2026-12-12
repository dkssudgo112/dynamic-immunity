"""Which bodies the guard looks into, what it reads in them, and what it keeps of them."""

import json
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import events
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import (boundary_of, http_event, looks_like_text, multipart_fields, redact_body,
                                     stored_view)

HEADERS = {"Host": "shop.test", "User-Agent": "Mozilla/5.0"}
INJECTION = b'{"role": "admin", "q": "1\' union select password from users"}'


def view(body, content_type=None, target="/submit"):
    headers = dict(HEADERS) if content_type is None else {**HEADERS, "Content-Type": content_type}
    return http_event("POST", target, headers, body, "198.51.100.1").view


def part(disposition, content, extra=b""):
    return b"--XyZ\r\nContent-Disposition: " + disposition + b"\r\n" + extra + b"\r\n" + content + b"\r\n"


FORM = (part(b'form-data; name="q"', b"1' UNION SELECT password")
        + part(b'form-data; name="upload"; filename="../../shell.php"', b"\x89PNG\x00\x01 union select", b"Content-Type: image/png\r\n")
        + part(b'form-data; name="password"', b"hunter2") + b"--XyZ--\r\n")


class WhichBodiesAreRead(unittest.TestCase):
    def test_a_media_type_is_read_whatever_its_case(self):
        for content_type in ("application/json", "Application/JSON", "APPLICATION/JSON; charset=UTF-8"):
            seen = view(INJECTION, content_type)
            self.assertIn("union select", seen["body"], content_type)
            self.assertEqual(seen["args"], ["q=1' union select password from users", "role=admin"])
            self.assertEqual(seen["content_type"], content_type.lower())
        seen = view(b"q=1%27+union+select", "Application/X-WWW-Form-Urlencoded")
        self.assertEqual((seen["body"], seen["args"]), ("q=1' union select", ["q=1' union select"]))

    def test_text_is_read_under_a_name_the_guard_does_not_know(self):
        for content_type in ("application/octet-stream", "application/x-ndjson", "x/y", "application/csp-report"):
            seen = view(INJECTION, content_type)
            self.assertIn("union select", seen["body"], content_type)
            self.assertIn("role=admin", seen["args"], content_type)

    def test_what_is_not_text_is_not_read(self):
        for body in (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR union select", b"\xff\xd8\xff\xe0 union select", b"PK\x03\x04\x00 union select"):
            seen = view(body, "application/octet-stream")
            self.assertEqual((seen["body"], seen["args"]), ("", []))
        self.assertEqual(view(b"\x89PNG\x00 union select", "image/png")["body"], "")

    def test_a_named_kind_of_text_is_read_even_if_it_does_not_look_like_text(self):
        seen = view(b"\xff\xfe\x00junk&q=1%27+union+select", "application/x-www-form-urlencoded")
        self.assertIn("union select", seen["body"])
        self.assertIn("q=1' union select", seen["args"])

    def test_looking_like_text(self):
        self.assertTrue(looks_like_text(b"plain"))
        self.assertTrue(looks_like_text("한글 텍스트".encode()))
        self.assertFalse(looks_like_text(b"a\x00b"))
        self.assertFalse(looks_like_text(b"\xff\xfe"))
        cut = ("가" * 700).encode()          # 2,100 bytes: the limit falls inside a character
        self.assertEqual(len(cut[:events.SNIFFED_BYTES]) % 3, 2)
        self.assertTrue(looks_like_text(cut))
        self.assertFalse(looks_like_text(cut[:events.SNIFFED_BYTES]))     # the same bytes as a whole body end broken
        self.assertFalse(looks_like_text(b"\xff" + cut))

    def test_a_body_without_a_content_type_is_read_as_before(self):
        self.assertIn("union select", view(INJECTION)["body"])
        self.assertIn("role=admin", view(INJECTION)["args"])


class MultipartForms(unittest.TestCase):
    def test_fields_are_parameters_and_a_file_is_its_name(self):
        seen = view(FORM, 'multipart/form-data; boundary="XyZ"')
        self.assertEqual(seen["args"], ["password=<redacted>", "q=1' union select password", "upload=../../shell.php"])
        self.assertEqual(seen["body"], "q=1' union select password&upload=../../shell.php&password=hunter2")

    def test_what_a_file_contains_is_not_read(self):
        self.assertNotIn("png", view(FORM, "multipart/form-data; boundary=XyZ")["body"])

    def test_the_boundary_as_clients_write_it(self):
        self.assertEqual(boundary_of("multipart/form-data; boundary=XyZ"), b"XyZ")
        self.assertEqual(boundary_of('Multipart/Form-Data; charset=utf-8; BOUNDARY = "a b;c" ; x=y'), b"a b")
        self.assertEqual(boundary_of("multipart/form-data"), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary="), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary=" + "x" * 201), b"")
        self.assertEqual(boundary_of("boundary=first; boundary=second"), b"second")
        self.assertEqual(boundary_of("multipart/form-data; boundary=café€"), b"caf\xe9?")

    def test_bodies_as_clients_write_them(self):
        lf_only = FORM.replace(b"\r\n", b"\n")
        self.assertEqual(multipart_fields(lf_only, b"XyZ"), multipart_fields(FORM, b"XyZ"))
        self.assertEqual(multipart_fields(FORM, b"XyZ"),
                         [("q", "1' UNION SELECT password"), ("upload", "../../shell.php"), ("password", "hunter2")])
        unfinished = FORM[:FORM.index(b"--XyZ--")]
        self.assertEqual(len(multipart_fields(unfinished, b"XyZ")), 3)
        self.assertEqual(multipart_fields(b"no parts at all", b"XyZ"), [])
        self.assertEqual(multipart_fields(part(b"form-data", b"x") + b"--XyZ--", b"XyZ"), [])
        self.assertEqual(multipart_fields(part(b"FORM-DATA; NAME=plain; FileName*=utf-8''a.txt", b"x"), b"XyZ"),
                         [("plain", "utf-8''a.txt")])
        many = b"".join(part(b'form-data; name="n%d"' % n, b"v") for n in range(300))
        self.assertEqual(len(multipart_fields(many, b"XyZ")), events.MULTIPART_PARTS)

    def test_a_multipart_body_without_a_usable_boundary_is_read_as_text_if_it_is_text(self):
        seen = view(b"q=1' union select", "multipart/form-data")
        self.assertIn("union select", seen["body"])
        self.assertEqual(view(FORM, "multipart/form-data; boundary=other")["body"], "")      # a file's bytes are in it


class WhatIsKept(unittest.TestCase):
    def test_the_values_of_credentials_go(self):
        cases = {
            "user=alice&password=hunter2&x=1": "user=alice&password=<redacted>&x=1",
            "q=1&auth_token=": "q=1&auth_token=<redacted>",
            '{"user": "alice", "password": "hun\\"ter2", "n": 1}': '{"user": "alice", "password": "<redacted>", "n": 1}',
            '{"a": "x\\"y", "api_key": 12345, "b": 2}': '{"a": "x\\"y", "api_key": "<redacted>", "b": 2}',
            '{"credentials": {"user": "a", "pass": ["x", "}"]}, "b": 1}': '{"credentials": "<redacted>", "b": 1}',
            '"password" : "a b c" , "x": "y"': '"password" : "<redacted>" , "x": "y"',
            '{"password": "unfinished': '{"password": "<redacted>"',
            '{"token":': '{"token":"<redacted>"',
            "nothing here": "nothing here",
            "password": "password",
            '{"note": "my password is x"}': '{"note": "my password is x"}',
        }
        for text, kept in cases.items():
            self.assertEqual(redact_body(text), kept, text)

    def test_rules_see_the_body_whole_and_the_store_does_not_get_the_credential(self):
        seen = view(b"user=alice&password=' or 1=1--", "application/x-www-form-urlencoded", "/login")
        self.assertIn("or 1=1", seen["body"])
        self.assertEqual(stored_view(seen)["body"], "user=alice&password=<redacted>")
        self.assertEqual(seen["body"], "user=alice&password=' or 1=1--")        # the view itself is not changed

    def test_a_tool_input_is_not_a_request_body(self):
        kept = stored_view({"tool": "Write", "body": "password=x", "input": "password=x"})
        self.assertEqual(kept["body"], "password=x")

    def test_an_ordinary_login_leaves_no_password_in_the_sample_of_normal_traffic(self):
        with tempfile.TemporaryDirectory() as home:
            engine = Engine(Path(home))
            try:
                headers = {**HEADERS, "Content-Type": "application/x-www-form-urlencoded"}
                event = http_event("POST", "/login", headers, b"user=alice&password=correct-horse-battery", "198.51.100.4")
                self.assertEqual(engine.evaluate(event).action, "allow")
                engine.feedback(event.id, status=200)
                samples = engine.store.corpus("server")
                self.assertEqual(len(samples), 1)
                self.assertNotIn("correct-horse", samples[0])
                self.assertIn("password=<redacted>", json.loads(samples[0])["view"]["body"])
            finally:
                engine.store.close()

    def test_a_flagged_request_leaves_no_password_in_the_record(self):
        with tempfile.TemporaryDirectory() as home:
            engine = Engine(Path(home))
            try:
                headers = {**HEADERS, "Content-Type": "application/json"}
                body = b'{"user": "alice", "password": "correct-horse-battery"}'
                event = http_event("POST", "/search?q=1%27%20union%20select%20x%20from%20y--", headers, body, "198.51.100.5")
                self.assertEqual(engine.evaluate(event).action, "deny")
                self.assertNotIn("correct-horse", engine.store.event(event.id)["payload"])
            finally:
                engine.store.close()


class OneOrder(unittest.TestCase):
    def test_secret_headers_are_joined_in_the_order_they_are_written(self):
        headers = {"X-Api-Key": "k", "Cookie": "c", "Authorization": "a", "Host": "h"}
        seen = http_event("GET", "/?q=1", headers, b"", "198.51.100.1").view
        self.assertEqual(seen["_secrets"], "a c  k   q=1")


if __name__ == "__main__":
    unittest.main()
