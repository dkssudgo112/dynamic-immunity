"""Which bodies the guard looks into, what it reads in them, and what it keeps of them."""

import json
import tempfile
import time
import unittest
from pathlib import Path

from dynamic_immunity import events
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import (boundary_of, http_event, multipart_form, redact_body,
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

    def test_a_zero_byte_counts_in_what_is_called_text(self):
        picture = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00" + bytes(range(256)) * 4
        # An upload is made of zero bytes. Under its own name, or under none, they mean nothing.
        for content_type in ("image/png", None, "application/octet-stream", "application/pdf", "video/mp4"):
            self.assertFalse(view(picture, content_type)["has_null"], content_type)
        # What a client calls a form or text is read as that by the application, so it is here.
        for content_type in ("application/x-www-form-urlencoded", "text/plain", "application/json", "application/xml"):
            self.assertTrue(view(picture, content_type)["has_null"], content_type)
        # A zero byte that was written out counts in any body.
        for body, content_type in ((b'{"name": "a%00b"}', "application/json"), (b"name=a%00b", "application/octet-stream"),
                                   (b"\xffname=report.pdf%00.php", "application/octet-stream"), (b"name=a%00b", None),
                                   (b"\x89PNG\x00\x00 name=a%00b", "image/png"),
                                   (b"name=report.pdf\x00.php&x=1", "application/x-www-form-urlencoded"),
                                   (b"id=1\x00", "application/x-www-form-urlencoded"),
                                   (b'{"file": "a.php\\u0000.jpg"}', "application/json"),
                                   (b'\xef\xbb\xbf{"file": "a.php\\u0000.jpg"}', "application/json"),
                                   (b'{"file": "a.php\\\\\\u0000.jpg"}', "application/json"),
                                   (b' [{"file": "a.php\\u0000.jpg"}]', "text/plain")):
            self.assertTrue(view(body, content_type)["has_null"], body)
        self.assertFalse(view(b"name=report.pdf\x00.php", None)["has_null"])
        self.assertFalse(view(b"a regular expression: \\u0000", "text/plain")["has_null"])
        self.assertFalse(view(b'{"regex": "\\\\u0000"}', "application/json")["has_null"])      # a backslash, then "u0000"

    def test_what_a_body_looks_like_does_not_switch_the_rule_off(self):
        # Stray bytes in front of a field made the body "no text", and nothing in it counted.
        for body in (b"pad=\x01\x01\x01\x01&file=report.pdf%00.php", b"\x01" * 400 + b"&file=report.pdf\x00.php",
                     b"\xff\xfd" * 300 + b"&id=1%00"):
            self.assertTrue(view(body, "application/x-www-form-urlencoded")["has_null"], body)
        self.assertTrue(view(b'{"p": "\xff\xff\xff\xff", "file": "a%00.php"}', "application/json")["has_null"])

    def test_the_messages_of_binary_protocols_are_not_refused(self):
        # Mostly readable strings with zero bytes in between; a long string makes such a message look like text.
        message = (b"\x00\x00\x00\x00\x7b\x0a\x12alice@example.test\x12\x65" + b"A sentence with some words. " * 4
                   + b"\x18\x00\x20\x2a\x00\x00\x01hello world")
        for content_type in ("application/grpc", "application/grpc+proto", "application/grpc-web+proto", "application/x-protobuf",
                             "application/msgpack", "application/cbor", "application/octet-stream", None):
            self.assertFalse(view(message, content_type)["has_null"], content_type)
        # A frame around JSON has the length of the message in it, and that is zero bytes.
        framed = b"\x00\x00\x00\x00\x63" + b'{"user": "alice", "note": "' + b"x" * 60 + b'"}'
        for content_type in ("application/grpc+json", "application/grpc-web+json", "application/connect+json"):
            self.assertFalse(view(framed, content_type)["has_null"], content_type)
            self.assertIn("alice", view(framed, content_type)["body"], content_type)

    def test_a_body_that_is_not_sent_as_it_is(self):
        # Compressed, or in two bytes a character: zero bytes are what it is made of.
        zipped = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + bytes(range(256))
        headers = {**HEADERS, "Content-Type": "application/json", "Content-Encoding": "gzip"}
        self.assertFalse(http_event("POST", "/submit", headers, zipped, "198.51.100.1").view["has_null"])
        self.assertTrue(http_event("POST", "/submit", {**headers, "Content-Encoding": "identity"}, zipped, "198.51.100.1").view["has_null"])
        wide = '<?xml version="1.0"?><a>b</a>'.encode("utf-16")
        self.assertFalse(view(wide, "text/xml")["has_null"])
        self.assertFalse(view(wide[2:], "text/xml; charset=UTF-16LE")["has_null"])
        self.assertTrue(view(wide[2:], "text/xml")["has_null"])
        # A written zero byte still counts in all of them.
        self.assertTrue(http_event("POST", "/submit", headers, b"file=a%00.php", "198.51.100.1").view["has_null"])

    def test_a_named_kind_of_text_is_read_even_if_it_does_not_look_like_text(self):
        seen = view(b"\xff\xfe\x00junk&q=1%27+union+select", "application/x-www-form-urlencoded")
        self.assertIn("union select", seen["body"])
        self.assertIn("q=1' union select", seen["args"])

    def test_a_body_without_a_content_type_is_read_as_before(self):
        self.assertIn("union select", view(INJECTION)["body"])
        self.assertIn("role=admin", view(INJECTION)["args"])


class MultipartForms(unittest.TestCase):
    def test_fields_are_parameters_and_a_file_is_its_name(self):
        seen = view(FORM, 'multipart/form-data; boundary="XyZ"')
        self.assertEqual(seen["args"], ["password=hunter2", "q=1' union select password", "upload=../../shell.php"])
        self.assertEqual(stored_view(seen)["args"], ["password=<redacted>", "q=1' union select password", "upload=../../shell.php"])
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
            seen = view(part(disposition, b"report.pdf%00.php' union select") + b"--XyZ--\r\n", content_type)
            self.assertTrue(seen["has_null"], disposition)
            self.assertIn("union select", seen["body"], disposition)
            self.assertIn("file=report.pdf .php' union select", seen["args"], disposition)

    def test_a_file_is_one_only_as_clients_write_it(self):
        content_type = "multipart/form-data; boundary=XyZ"
        attack = b"1' union select password from users"
        # What browsers and HTTP libraries send, in the spellings they use.
        for disposition in (b'form-data; name="f"; filename="photo.png"', b"form-data; name=f; filename=photo.png",
                            b"form-data; name=f; filename=photo.png; filename*=utf-8''photo.png",
                            b'form-data; name="f"; filename="\xed\x95\x9c\xea\xb8\x80.png"', b'Form-Data;name="f";FileName="a.png"'):
            seen = view(part(disposition, b"\x89PNG\x00\x00" + attack, b"Content-Type: image/png\r\n") + b"--XyZ--\r\n", content_type)
            self.assertEqual((seen["has_null"], "union select" in seen["body"]), (False, False), disposition)
        # What one application reads as a file and another as a field. Each of these was read as a
        # file here and as a field by a framework, so the attack in it went unread.
        for disposition in (b'form-data; name="q"; filename= x', b'form-data; name="q"; filename =x', b'form-data; name="q"; filename="',
                            b'form-data; name="q"; filename=/x', b'form-data; name="q"; filename=(x)', b'form-data; name="q"; filename=\\',
                            b'form-data; name="q"; filename=""', b'form-data; name="q"; filename="x"; filename=""',
                            b'form-data; name="q"; filename=x; filename=', b"form-data; name=\"q\"; filename=\"x\"; filename*=utf-8''",
                            b'form-data; name="q"; filename="a;b"', b'form-data; name="q"; filename="a\\"b"',
                            b'form-data; name="q"; filename="x"; size=3', b'attachment; name="q"; filename="x"',
                            b'form-data; filename="x"'):
            seen = view(part(disposition, attack) + b"--XyZ--\r\n", content_type)
            self.assertIn("union select", seen["body"], disposition)
        for head in (b'Content-Disposition : form-data; name="q"\r\nContent-Disposition: form-data; name="q"; filename="x"',
                     b'Content-Disposition: form-data; name="q"; filename="x"\r\n Content-Disposition: form-data; name="q"',
                     b'Content-Disposition: form-data; name="q"; filename="x"\r\nContent-Disposition: form-data; name="q"',
                     b'X-A: b\rContent-Disposition: form-data; name="q"\r\nContent-Disposition: form-data; name="q"; filename="x"',
                     b'Content-Disposition: form-data; name="q"; filename="x"\nX-A: b',
                     b'Content-Disposition: form-data; name="q"; filename="x"\r\nno colon here'):
            seen = view(b"--XyZ\r\n" + head + b"\r\n\r\n" + attack + b"\r\n--XyZ--\r\n", content_type)
            self.assertIn("union select", seen["body"], head)

    def test_a_file_is_left_unread_only_in_a_form_that_is_plain_all_through(self):
        content_type = "multipart/form-data; boundary=XyZ"
        attack = b"1' union select password from users"
        upload = part(b'form-data; name="f"; filename="a.png"', attack, b"Content-Type: image/png\r\n")
        self.assertNotIn("union select", view(upload + b"--XyZ--\r\n", content_type)["body"])
        self.assertNotIn("union select", view(b"\r\n" + upload + b"--XyZ--", content_type)["body"])
        self.assertNotIn("union select", view(part(b'form-data; name="q"', b"x") + upload, content_type)["body"])       # cut before its end
        # A part whose header never ends owns the next part's content, to an application that reads
        # on to the next empty line: the file after it is that part's value there.
        for before in (b'--XyZ\r\nContent-Disposition: form-data; name="q"\r\nno empty line\r\n',
                       b'--XyZ\r\nContent-Disposition: form-data; name="q"\r\n \r\nx\r\n',
                       b'--XyZ\r\nno colon here\r\nContent-Disposition: form-data; name="q"\r\n\rx\r\n',
                       b'--XyZ\x0b\r\nContent-Disposition: form-data; name="q"\r\n',             # a delimiter to some, before the first one
                       b"something before the form\r\n"):
            self.assertIn("union select", view(before + upload + b"--XyZ--\r\n", content_type)["body"], before)
        # and so does a closing line that such a part swallowed
        after = b'--XyZ--\r\nContent-Disposition: form-data; name="g"; filename="b.png"\r\n\r\n' + attack + b"\r\n--XyZ--\r\n"
        swallowed = b'--XyZ\r\nContent-Disposition: form-data; name="q"\r\n \r\nx\r\n' + after
        self.assertIn("union select", view(swallowed, content_type)["body"])
        self.assertIn("union select", view(upload + b"--XyZ--\r\nnot empty", content_type)["body"])

    def test_a_zero_byte_in_what_may_be_a_file_is_no_sign(self):
        content_type = "multipart/form-data; boundary=XyZ"
        picture = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00"
        # File names that clients do write, and that are not plain: the upload is read, and not refused.
        for disposition in (b"form-data; name=\"f\"; filename*=utf-8''%ED%95%9C%EA%B8%80.png", b'form-data; name="f"; filename="a;b.png"',
                            b'form-data; name="f"; filename="a\\b.png"', b'form-data; name="f"; filename="a\\"b.png"'):
            seen = view(part(disposition, picture) + b"--XyZ--\r\n", content_type)
            self.assertEqual((seen["has_null"], "png" in seen["body"]), (False, True), disposition)
            written = view(part(disposition, b"report.pdf%00.php") + b"--XyZ--\r\n", content_type)
            self.assertTrue(written["has_null"], disposition)
        # In a part that names no file it is one, and a file name that is empty names none.
        for disposition in (b'form-data; name="f"', b'form-data; name="f"; filename=""', b'form-data; name="f"; filename',
                            b'form-data; name="f"; filename=', b"form-data; name=\"f\"; filename*=utf-8''"):
            self.assertTrue(view(part(disposition, b"report.pdf\x00.php") + b"--XyZ--\r\n", content_type)["has_null"], disposition)

    def test_a_header_that_is_not_plain_is_read_too(self):
        content_type = "multipart/form-data; boundary=XyZ"
        # An application that ends the header at CR CR reads the rest of it as the value.
        body = b'--XyZ\r\nContent-Disposition: form-data; name="q"\r\r1\' union select password\n\nx\r\n--XyZ--\r\n'
        self.assertIn("union select", view(body, content_type)["body"])
        plain = view(part(b'form-data; name="q"', b"x", b"X-Note: 1' union select\r\n") + b"--XyZ--\r\n", content_type)
        self.assertEqual(plain["body"], "q=x")

    def test_a_file_holds_nothing_that_could_be_a_delimiter(self):
        content_type = "multipart/form-data; boundary=XyZ"
        attack = b'Content-Disposition: form-data; name="q"\r\n\r\n1\' union select password\r\n'
        for delimiter in (b"\r--XyZ\r\n", b"\r\n--XyZ\x0b\r\n", b"\r\n--XyZ\x0c\r\n", b"\r\n--XyZ\r", b" --XyZ\r\n", b"\r\n--XyZ;\r\n"):
            body = part(b'form-data; name="f"; filename="a.png"', b"\x89PNG" + delimiter + attack) + b"--XyZ--\r\n"
            self.assertIn("union select", view(body, content_type)["body"], delimiter)
        # the last part that is taken apart holds the rest of the body: a file there is read
        many = b"".join(part(b'form-data; name="n%d"' % n, b"v") for n in range(199))
        body = many + part(b'form-data; name="f"; filename="a.png"', b"\x89PNG") + part(b'form-data; name="q"', b"1' union select") + b"--XyZ--\r\n"
        self.assertIn("union select", view(body, content_type)["body"])

    def test_a_part_that_names_an_encoding_is_read_decoded_as_well(self):
        content_type = "multipart/form-data; boundary=XyZ"
        import base64
        encoded = base64.b64encode(b"1' union select password from users")
        for content, how in ((encoded, b"base64"), (encoded[:20] + b"\r\n" + encoded[20:], b"BASE64"),
                             (encoded.rstrip(b"="), b"base64"), (b"1=27 union sel=\r\nect password from users", b"quoted-printable"),
                             (b"1=27 union select password", b"Quoted-Printable")):
            body = part(b'form-data; name="q"', content, b"Content-Transfer-Encoding: " + how + b"\r\n") + b"--XyZ--\r\n"
            seen = view(body, content_type)
            self.assertIn("q=1' union select password", " ".join(seen["args"]), how)
            self.assertIn(content.decode().replace("\r\n", " ").lower()[:12], seen["body"], how)      # and as it was sent
        for how in (b"binary", b"8bit", b"7bit"):
            body = part(b'form-data; name="f"; filename="a.png"', b"\x89PNG\x00", b"Content-Transfer-Encoding: " + how + b"\r\n") + b"--XyZ--\r\n"
            self.assertEqual(view(body, content_type)["args"], ["f=a.png"], how)
        self.assertEqual(events._decoded(b"Content-Transfer-Encoding: base64", b"!!!"), [b""])
        self.assertEqual(events._decoded(b"Content-Transfer-Encoding: base64", b"YQ"), [b"a"])
        self.assertEqual(events._decoded(b"Content-Transfer-Encoding: base64", b"YWJjZ"), [b"abc"])
        self.assertEqual(events._decoded(b"Content-Transfer-Encoding: quoted-printable", b"a=3db=zz=\n"), [b"a=b=zz"])

    def test_the_boundary_as_clients_write_it(self):
        self.assertEqual(boundary_of("multipart/form-data; boundary=XyZ"), b"XyZ")
        self.assertEqual(boundary_of('Multipart/Form-Data ; charset=utf-8; BOUNDARY="a b" ; x=y'), b"a b")
        for written in ("----WebKitFormBoundary7MA4YWxkTrZu0gW", "---------------------------735323031399963166993862150",
                        "------------------------d74496d66958873e", "0f2b9c6c-2c1d-4c7e-9d5a-7a4f8f6f1a11", "a'b+c_d-e.f"):
            self.assertEqual(boundary_of("multipart/form-data; boundary=" + written), written.encode(), written)
        self.assertEqual(boundary_of('multipart/form-data; boundary="==============7330845974216740156=="'),
                         b"==============7330845974216740156==")
        self.assertEqual(boundary_of("multipart/form-data"), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary="), b"")
        self.assertEqual(boundary_of("multipart/form-data; boundary=" + "x" * 201), b"")

    def test_a_boundary_that_can_be_read_in_two_ways_is_none(self):
        # Applications differ on each of these. Whichever the guard followed, a client could send the
        # parts the other way, so the body is read as text, whole.
        for written in ("multipart/form-data; boundary=A; boundary=B", "multipart/form-data; boundary=A; BOUNDARY=B",
                        "multipart/form-data; boundary =A", "multipart/form-data; boundary\t=A",
                        "multipart/form-data; boundary=A; boundary*=utf-8''B", "multipart/form-data; boundary*=utf-8''B",
                        "multipart/form-data; boundary=B A", "multipart/form-data; boundary = A", "multipart/form-data; boundary= A",
                        'multipart/form-data; boundary="a;b"', 'multipart/form-data; boundary="a "', 'multipart/form-data; boundary="a',
                        'multipart/form-data; boundary="a\\"b"', "multipart/form-data; boundary=caf\u00e9", "multipart/form-data; boundary=a/b",
                        "application/x-www-form-urlencoded; x=multipart/form-data; boundary=A",
                        "application/xml; x=multipart/form-data; boundary=A", "boundary=first; boundary=second",
                        'multipart/form-data; charset="x; boundary=B"; boundary=A', "multipart/mixed; boundary=A"):
            self.assertEqual(boundary_of(written), b"", written)
        hidden = b'--B\r\nContent-Disposition: form-data; name="q"\r\n\r\n1\' union select\r\n--B--\r\n'
        body = b'--A\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n' + hidden + b"\r\n--A--\r\n"
        for content_type in ("multipart/form-data; boundary=A; boundary=B", "multipart/form-data; boundary=B A"):
            self.assertIn("union select", view(body, content_type)["body"], content_type)
        # A body that is called a form in passing is read as what it is called first.
        seen = view(b"q=1%27+union+select", "application/x-www-form-urlencoded; x=multipart/form-data; boundary=A")
        self.assertIn("q=1' union select", seen["args"])

    def test_bodies_as_clients_write_them(self):
        expected = [("q", "1' UNION SELECT password"), ("upload", "../../shell.php"), ("password", "hunter2")]
        self.assertEqual(multipart_form(FORM, b"XyZ")[0], expected)
        # Lines that end in LF alone are not how clients write a form: every part is then read, the file too.
        loose = multipart_form(FORM.replace(b"\r\n", b"\n"), b"XyZ")[0]
        self.assertEqual([pair for pair in loose if pair[1] in dict(expected).values()], expected)
        self.assertIn("union select", dict(loose[1:2])["upload"])
        self.assertEqual(multipart_form(FORM[:FORM.index(b"--XyZ--")], b"XyZ")[0], expected)       # no closing line
        # With anything around the form it is not as clients write it: the file is read as well.
        around = multipart_form(b"preamble\r\n" + FORM + b"epilogue", b"XyZ")[0]
        self.assertEqual([pair for pair in around if pair[1] in dict(expected).values()], expected)
        self.assertIn("union select", dict(around[1:2])["upload"])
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
            "<login><user>alice</user><password>hunter2</password></login>": "<login><user>alice</user><password<redacted>",
            'mutation { login(user: "alice", password: "hunter2") { id } }': 'mutation { login(user: "alice", password: <redacted>',
            # the token that guards a form against forgery is none, and whole frameworks put it first
            "csrfmiddlewaretoken=abc&title=hello&password=x&y=2": "csrfmiddlewaretoken=abc&title=hello&password=<redacted>",
            "authenticity_token=abc&comment=hello": "authenticity_token=abc&comment=hello",
            "_token=abc&q=1": "_token=abc&q=1",
            "x-csrf-token=1&api_key=2&c=3": "x-csrf-token=1&api_key=<redacted>",
            # in markup the cut is at the name: where the value begins is for a reader of markup to say
            '<password type="text">hunter2</password>': "<password<redacted>",
            '<ns1:password xsi:type="xsd:string">hunter2</ns1:password>': "<ns1:password<redacted>",
            "<m:token m:kind='bearer'>abc123</m:token>": "<m:token<redacted>",
            "<a>1</a></soap:password><b>2</b>": "<a>1</a></soap:password><b>2</b>",
            # what looks like the start of an element need not be markup at all
            '{"filter": "age<token", "token": "hunter2", "sort": "a>b"}': '{"filter": "age<token<redacted>',
            "q=len<password&password=hunter2&next=a>b": "q=len<password<redacted>",
            # a name of several words
            "user=alice&password confirmation=hunter2&x=1": "user=alice&password confirmation=<redacted>",
            '{"secret answer": "fluffy", "n": 1}': '{"secret answer": <redacted>',
            "password again=hunter2": "password again=<redacted>",
            "user=a&password (again)=hunter2&x=1": "user=a&password (again)=<redacted>",
            "<a>1</a></password><b>2</b>": "<a>1</a></password><b>2</b>",
            '<user password="x" name="y">z</user>': '<user password=<redacted>',
            "<csrf_token>abc</csrf_token><q>1</q>": "<csrf_token>abc</csrf_token><q>1</q>",
            "<password" + " a" * 300 + ">hunter2": "<password<redacted>",
            # a word in a sentence that is given a value is cut as well: a word too few is the smaller fault
            "title=my secret recipe: salt&comment=hello": "title=my secret recipe: <redacted>",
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
