"""Which bodies the guard looks into, what it reads in them, and what it keeps of them."""

import json
import tempfile
import time
import unittest
from pathlib import Path

from dynamic_immunity import events
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import (boundary_of, http_event, looks_like_text, multipart_form, redact_body,
                                     split_target, stored_view)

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

    def test_what_is_not_text_is_read_too(self):
        # One stray byte must not be a way to have a body left unread: some applications forgive it.
        seen = view(b"a=\x00&q=1' union select password from users--", "application/octet-stream")
        self.assertIn("union select", seen["body"])
        seen = view(b'\xff{"q": "1\' union select"}', "application/octet-stream")
        self.assertIn("union select", seen["body"])
        self.assertNotEqual(view(b"\x89PNG\x00 anything", "image/png")["body"], "")

    def test_a_zero_byte_counts_in_text_and_not_in_what_is_no_text(self):
        picture = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00" + bytes(range(256)) * 4
        # An upload is an upload under any name: none at all, or the one a client sets by default.
        for content_type in ("image/png", None, "application/x-www-form-urlencoded", "text/plain", "application/octet-stream"):
            self.assertFalse(view(picture, content_type)["has_null"], content_type)
        # A zero byte that was written out counts in any text, with a stray byte or two in it; the
        # byte itself counts in text that is called text, or called nothing.
        for body, content_type in ((b'{"name": "a%00b"}', "application/json"), (b"name=a%00b", "application/octet-stream"),
                                   (b"\xffname=report.pdf%00.php", "application/octet-stream"),
                                   (b"name=report.pdf\x00.php&x=1", "application/x-www-form-urlencoded"), (b"name=a%00b", None),
                                   (b"name=report.pdf\x00.php", None)):
            self.assertTrue(view(body, content_type)["has_null"], body)
        # The messages of binary protocols are mostly readable strings with zero bytes in between.
        message = b"\x0a\x12alice@example.test\x12\x1dA sentence with some words.\x18\x00\x20\x2a\x00\x00\x01hello world"
        for content_type in ("application/grpc", "application/grpc-web+proto", "application/x-protobuf", "application/msgpack",
                             "application/cbor", "application/octet-stream"):
            self.assertFalse(view(message, content_type)["has_null"], content_type)

    def test_a_named_kind_of_text_is_read_even_if_it_does_not_look_like_text(self):
        seen = view(b"\xff\xfe\x00junk&q=1%27+union+select", "application/x-www-form-urlencoded")
        self.assertIn("union select", seen["body"])
        self.assertIn("q=1' union select", seen["args"])

    def test_looking_like_text(self):
        self.assertTrue(looks_like_text(b""))
        self.assertTrue(looks_like_text(b"plain"))
        self.assertTrue(looks_like_text("한글 텍스트\n\ttabs and lines\r\n".encode()))
        self.assertTrue(looks_like_text(("가" * 700).encode()))                # the limit falls inside a character
        self.assertTrue(looks_like_text(b"name=report.pdf\x00.php&x=1"))        # one zero byte does not make a form an image
        self.assertTrue(looks_like_text(b"\xff" + b"name=report.pdf%00.php"))
        self.assertFalse(looks_like_text(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00"))
        self.assertFalse(looks_like_text(bytes(range(256))))
        self.assertFalse(looks_like_text(b"\x00\xff name=a"))

    def test_a_body_without_a_content_type_is_read_as_before(self):
        self.assertIn("union select", view(INJECTION)["body"])
        self.assertIn("role=admin", view(INJECTION)["args"])


class MultipartForms(unittest.TestCase):
    def test_fields_are_parameters_and_a_file_is_its_name(self):
        seen = view(FORM, 'multipart/form-data; boundary="XyZ"')
        self.assertEqual(seen["args"], ["password=<redacted>", "q=1' union select password", "upload=../../shell.php"])
        self.assertEqual(seen["body"], "q=1' union select password&upload=../../shell.php&password=hunter2")

    def test_what_a_file_contains_is_not_read(self):
        self.assertEqual(multipart_form(FORM, b"XyZ")[1], "q=1' UNION SELECT password&upload=../../shell.php&password=hunter2")
        self.assertNotIn("png", view(FORM, "multipart/form-data; boundary=XyZ")["body"])

    def test_an_upload_is_not_refused_for_the_zero_bytes_in_the_file(self):
        self.assertFalse(view(FORM, "multipart/form-data; boundary=XyZ")["has_null"])
        with tempfile.TemporaryDirectory() as home:
            engine = Engine(Path(home))
            try:
                headers = {**HEADERS, "Content-Type": "multipart/form-data; boundary=XyZ"}
                picture = part(b'form-data; name="photo"; filename="a.png"', b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256)))
                for body, content_type in ((picture + b"--XyZ--\r\n", "multipart/form-data; boundary=XyZ"),
                                           (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256)) * 40, "image/png")):
                    event = http_event("POST", "/upload", {**HEADERS, "Content-Type": content_type}, body, "198.51.100.9")
                    decision = engine.evaluate(event)
                    self.assertEqual((decision.action, decision.reasons), ("allow", []), content_type)
            finally:
                engine.store.close()

    def test_a_zero_byte_in_what_the_form_says_is_still_one(self):
        field = part(b'form-data; name="file"', b"report.pdf%00.php") + b"--XyZ--\r\n"
        self.assertTrue(view(field, "multipart/form-data; boundary=XyZ")["has_null"])

    def test_a_part_is_a_file_only_if_it_is_one_however_its_header_is_read(self):
        content_type = "multipart/form-data; boundary=XyZ"
        certain = part(b'form-data; name="file"; filename="a.pdf"', b"report.pdf\x00.php") + b"--XyZ--\r\n"
        self.assertEqual((view(certain, content_type)["args"], view(certain, content_type)["has_null"]), (["file=a.pdf"], False))
        # Not every application knows ``filename*``, splits at the same semicolons or follows a backslash.
        # To one of them each of these is a field, so it is read as one, and its file name as well.
        for disposition in (b"form-data; name=\"file\"; filename*=utf-8''x", b'form-data; name="file"; x="a\\""; filename="b"',
                            b'form-data; name="file"; x="; filename=a"',
                            b'form-data; name="file"; filename="a"\r\nContent-Disposition: form-data; name="file"'):
            seen = view(part(disposition, b"report.pdf\x00.php") + b"--XyZ--\r\n", content_type)
            self.assertTrue(seen["has_null"], disposition)
            self.assertIn("file=report.pdf .php", seen["args"], disposition)

    def test_the_boundary_as_clients_write_it(self):
        self.assertEqual(boundary_of("multipart/form-data; boundary=XyZ"), b"XyZ")
        self.assertEqual(boundary_of('Multipart/Form-Data; charset=utf-8; BOUNDARY = "a b;c" ; x=y'), b"a b")
        self.assertEqual(boundary_of("multipart/form-data"), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary="), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary=" + "x" * 201), b"")
        self.assertEqual(boundary_of("boundary=first; boundary=second"), b"second")
        self.assertEqual(boundary_of("multipart/form-data; boundary=caf\u00e9\u20ac"), b"caf\xe9?")

    def test_bodies_as_clients_write_them(self):
        expected = [("q", "1' UNION SELECT password"), ("upload", "../../shell.php"), ("password", "hunter2")]
        self.assertEqual(multipart_form(FORM, b"XyZ")[0], expected)
        self.assertEqual(multipart_form(FORM.replace(b"\r\n", b"\n"), b"XyZ")[0], expected)
        self.assertEqual(multipart_form(FORM[:FORM.index(b"--XyZ--")], b"XyZ")[0], expected)       # no closing line
        self.assertEqual(multipart_form(b"preamble\r\n" + FORM + b"epilogue", b"XyZ")[0], expected)
        self.assertEqual(multipart_form(b"no parts at all", b"XyZ"), ([], ""))
        self.assertEqual(multipart_form(part(b"FORM-DATA; NAME=plain; FileName=a.txt", b"x"), b"XyZ")[0], [("plain", "a.txt")])

    def test_a_delimiter_is_a_line_of_its_own(self):
        # The same bytes inside a value are part of the value. Read as the closing line, they hid the next field.
        hidden = part(b'form-data; name="a"', b"x--XyZ--") + part(b'form-data; name="q"', b"1' union select") + b"--XyZ--\r\n"
        self.assertEqual(view(hidden, "multipart/form-data; boundary=XyZ")["args"], ["a=x--xyz--", "q=1' union select"])
        crowded = part(b'form-data; name="a"', b"x--XyZ" * 200) + part(b'form-data; name="q"', b"1' union select") + b"--XyZ--\r\n"
        self.assertIn("q=1' union select", view(crowded, "multipart/form-data; boundary=XyZ")["args"])

    def test_nothing_in_the_body_is_left_unread(self):
        content_type = "multipart/form-data; boundary=XyZ"
        # more parts than are taken apart: the rest is read as text
        many = b"".join(part(b'form-data; name="n%d"' % n, b"v") for n in range(250))
        seen = view(many + part(b'form-data; name="q"', b"1' union select") + b"--XyZ--\r\n", content_type)
        self.assertEqual(len(seen["args"]), events.MULTIPART_PARTS)
        self.assertIn("union select", seen["body"])
        # a part without a name, text before the first line, a line that is nearly a delimiter
        for body in (part(b"form-data", b"1' union select") + b"--XyZ--\r\n",
                     b"1' union select\r\n" + part(b'form-data; name="a"', b"b") + b"--XyZ--\r\n",
                     b"--XyZ junk\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' union select\r\n--XyZ--\r\n"):
            self.assertIn("union select", view(body, content_type)["body"], body)

    def test_a_file_name_that_says_nothing_makes_no_file(self):
        content_type = "multipart/form-data; boundary=XyZ"
        for disposition in (b'form-data; name="q"; filename', b'form-data; name="q"; filename=', b'form-data; name="q"; filename= '):
            seen = view(part(disposition, b"1' union select password") + b"--XyZ--\r\n", content_type)
            self.assertIn("q=1' union select password", seen["args"], disposition)
            self.assertIn("union select", seen["body"], disposition)
        named = view(part(b'form-data; name="q"; filename="a.txt"', b"1' union select") + b"--XyZ--\r\n", content_type)
        self.assertEqual(named["args"], ["q=a.txt"])

    def test_a_header_ends_at_the_first_empty_line_however_lines_end(self):
        content_type = "multipart/form-data; boundary=XyZ"
        for body in (b'--XyZ\r\nContent-Disposition: form-data; name="q"\n\n1\' union select\r\n\r\nx\r\n--XyZ--\r\n',
                     b'--XyZ\r\nContent-Disposition: form-data; name="q"\r\n\n1\' union select\r\n\r\nx\r\n--XyZ--\r\n',
                     b'--XyZ\nContent-Disposition: form-data; name="q"\n\r\n1\' union select\n\nx\n--XyZ--\n'):
            seen = view(body, content_type)
            self.assertTrue(seen["args"][0].startswith("q=1' union select"), seen["args"])

    def test_a_quoted_parameter_does_not_turn_a_field_into_a_file(self):
        trick = part(b'form-data; name="q"; x="\\"; filename="a"', b"1' or 1=1--") + b"--XyZ--\r\n"
        self.assertIn("q=1' or 1=1--", view(trick, "multipart/form-data; boundary=XyZ")["args"])
        named = part(b'form-data; name="a;b\\"c"; filename="x;y.php"', b"<?php") + b"--XyZ--\r\n"
        self.assertEqual(multipart_form(named, b"XyZ")[0], [('a;b"c', "<?php"), ('a;b"c', "x;y.php")])

    def test_a_multipart_body_without_a_usable_boundary_is_read_as_text(self):
        self.assertIn("union select", view(b"q=1' union select", "multipart/form-data")["body"])
        self.assertIn("union select", view(FORM, "multipart/form-data; boundary=other")["body"])

class WhatIsKept(unittest.TestCase):
    def test_the_values_of_credentials_go(self):
        cases = {
            "user=alice&password=hunter2&x=1": "user=alice&password=<redacted>",
            "q=1&auth_token=": "q=1&auth_token=<redacted>",
            # a decoded value may hold the characters that would end it: nothing after its start is kept
            "user=alice&password=correct&horse&battery": "user=alice&password=<redacted>",
            '{"user": "alice", "password": "correct&horse\\"battery", "n": 1}': '{"user": "alice", "password": <redacted>',
            '{"a": "x\\"y", "api_key": 12345, "b": 2}': '{"a": "x\\"y", "api_key": <redacted>',
            '"password" : "a b c" , "x": "y"': '"password" : <redacted>',
            "user[password]=x&z=1": "user[password]=<redacted>",
            # other notations
            "<login><user>alice</user><password>hunter2</password></login>": "<login><user>alice</user><password><redacted>",
            'mutation { login(user: "alice", password: "hunter2") { id } }': 'mutation { login(user: "alice", password: <redacted>',
            # the token that guards a form against forgery is none, and whole frameworks put it first
            "csrfmiddlewaretoken=abc&title=hello&password=x&y=2": "csrfmiddlewaretoken=abc&title=hello&password=<redacted>",
            "authenticity_token=abc&comment=hello": "authenticity_token=abc&comment=hello",
            "_token=abc&q=1": "_token=abc&q=1",
            "x-csrf-token=1&api_key=2&c=3": "x-csrf-token=1&api_key=<redacted>",
            # an element's value begins after its tag, whatever attributes the tag has
            '<password type="text">hunter2</password>': '<password type="text"><redacted>',
            "<a>1</a></password><b>2</b>": "<a>1</a></password><b>2</b>",
            '<user password="x" name="y">z</user>': '<user password=<redacted>',
            "<csrf_token>abc</csrf_token><q>1</q>": "<csrf_token>abc</csrf_token><q>1</q>",
            "<password" + " a" * 300 + ">hunter2": "<password<redacted>",
            # a word in a sentence names nothing
            "title=my secret recipe: salt&comment=hello": "title=my secret recipe: salt&comment=hello",
            "user=a&password = x&y=1": "user=a&password = <redacted>",
            "api_key[]=1&z=2": "api_key[]=<redacted>",
            # not a name that is given a value
            "nothing here": "nothing here",
            "password": "password",
            '{"note": "my password is x"}': '{"note": "my password is x"}',
            "q=the token, the secret": "q=the token, the secret",
        }
        for text, kept in cases.items():
            self.assertEqual(redact_body(text), kept, text)

    def test_rules_see_the_body_whole_and_the_store_does_not_get_the_credential(self):
        seen = view(b"user=alice&password=' or 1=1--", "application/x-www-form-urlencoded", "/login")
        self.assertIn("or 1=1", seen["body"])
        self.assertEqual(stored_view(seen)["body"], "user=alice&password=<redacted>")
        self.assertEqual(seen["body"], "user=alice&password=' or 1=1--")        # the view itself is not changed
        self.assertIn("user=alice", seen["args"])

    def test_a_password_with_an_ampersand_in_it_is_not_kept_in_part(self):
        for body, content_type in ((b"password=correct%26horse%26battery&user=alice", "application/x-www-form-urlencoded"),
                                   (b'{"password": "correct&horse%22battery"}', "application/json")):
            kept = stored_view(view(body, content_type, "/login"))["body"]
            self.assertNotIn("horse", kept, body)
            self.assertNotIn("battery", kept, body)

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


class Addresses(unittest.TestCase):
    def test_a_host_longer_than_any_host_is_read_as_a_path(self):
        started = time.perf_counter()
        path, query = split_target("http://a" + "\u0301\u0316" * 15000 + "/x?y=1")
        self.assertLess(time.perf_counter() - started, 0.05)        # normalizing it took a quarter of a second
        self.assertTrue(path.startswith("http://a"))
        self.assertEqual(query, "y=1")
        self.assertEqual(split_target("http://caf\u00e9.test/x?y=1"), ("/x", "y=1"))
        self.assertEqual(split_target("https://shop.test/a/b?c=d"), ("/a/b", "c=d"))


if __name__ == "__main__":
    unittest.main()
