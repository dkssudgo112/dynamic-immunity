"""The Rust reader must read every request exactly as the Python reader does.

``immunity-edge view`` (``edge/src/reader.rs``) is ``http_event`` in Rust: the same principals and the
same view, for any request at all. This test puts twenty thousand requests to both: ordinary traffic,
attacks in several spellings, and requests made of what two readers are most likely to read
differently (percent sequences that are not UTF-8, character references of every kind, Unicode that
folds, combines or changes case in odd ways, every kind of white space, targets with a scheme and
broken addresses, parameters that are named like credentials in every place a parameter is sent,
bodies of every content type and of none the reader knows, uploads and the messages of
binary protocols with their zero bytes, bodies that are compressed or in two bytes a character, zero
bytes that are written out, multipart forms whose boundary or whose parts can be read in more than
one way, parts that name an encoding, files written as clients write them and not, runs of combining
marks, JSON that only Python accepts, headers sent twice). The two answers are compared as text, one
line a request, and must be identical.

The corpus is ``edge/tools/reader_corpus.py`` with a fixed seed; ``edge/tools/fuzz_reader.py`` runs the
same comparison over millions of requests.

The reference is Python 3.14 (Unicode 16.0.0), and the Rust reader follows it exactly. An older Python
reads a few requests differently, for reasons that have nothing to do with the Rust reader, and under
one those requests are left out (``reader_corpus.portable``):

* a character that is unassigned in the interpreter's Unicode data, which therefore knows no lower
  case, decomposition, combining class or digit value for it (Unicode 16.0.0 assigned 5,185), and
  three older characters that 16.0.0 changed: U+019B and U+0264 got an upper case, and U+1171E is no
  longer skipped by the final-sigma rule of ``str.lower()``;
* a target with a scheme (``http://``, ``ws://``, any), because ``urlsplit`` has checked the host
  differently from release to release;
* a JSON body nested more than a few hundred levels deep, which ends in ``RecursionError`` before
  Python 3.14 and is read to the end by 3.14 and by the Rust reader.

It needs the edge to be built (``cd edge && cargo build --release``) and is skipped otherwise.
"""

import json
import os
import re
import subprocess
import sys
import unicodedata
import unittest
from pathlib import Path

from dynamic_immunity import events

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "edge" / "tools"
BINARY = ROOT / "edge" / "target" / "release" / ("immunity-edge.exe" if os.name == "nt" else "immunity-edge")
SEED, COUNT = 20261212, 20000
REFERENCE = sys.version_info[:2] == (3, 14) and unicodedata.unidata_version == "16.0.0"


def tools():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    import reader_corpus
    return reader_corpus


def view(lines, *arguments):
    done = subprocess.run([str(BINARY), "view", *arguments], input="".join(line + "\n" for line in lines).encode("utf-8"),
                          capture_output=True, timeout=300)
    assert done.returncode == 0 and not done.stderr, done.stderr.decode("utf-8", "replace")[-2000:]
    answers = done.stdout.decode("utf-8").split("\n")       # not splitlines: U+2028 and its like are inside the lines
    assert answers.pop() == ""
    return answers


@unittest.skipUnless(BINARY.is_file(), "the edge is not built: cd edge && cargo build --release")
class TheRustReaderReadsWhatThePythonReaderReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        corpus = tools()
        cls.requests, cls.expected, cls.left_out = [], [], 0
        for request in corpus.requests(SEED, COUNT):
            line = corpus.python_line(request, events.http_event)
            if corpus.portable(request, line):
                cls.requests.append(request)
                cls.expected.append(line)
            else:
                cls.left_out += 1
        cls.answers = view([corpus.rust_input(request) for request in cls.requests])

    def test_one_answer_for_every_request(self):
        self.assertEqual(len(self.answers), len(self.requests))
        if REFERENCE:
            self.assertEqual((len(self.requests), self.left_out), (COUNT, 0))
        else:
            self.assertGreater(len(self.requests), COUNT * 0.6)

    def test_the_two_readers_give_the_same_lines(self):
        different = [(request, ours, theirs) for request, ours, theirs in zip(self.requests, self.answers, self.expected)
                     if ours != theirs]
        shown = []
        for request, ours, theirs in different[:3]:
            at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
            shown.append("%r\n  Rust:   %s\n  Python: %s" % ({**request, "body": request["body"][:300]},
                                                           ascii(ours[max(0, at - 60):at + 120]), ascii(theirs[max(0, at - 60):at + 120])))
        self.assertFalse(different, "%d of %d requests are read differently:\n%s" % (len(different), len(self.requests), "\n".join(shown)))

    def test_the_python_reader_could_read_them_all(self):
        self.assertFalse([line[:200] for line in self.expected if '"fp:unreadable"' in line])

    def test_the_requests_are_of_many_kinds(self):
        views = [json.loads(line)["view"] for line in self.expected]
        share = lambda test: sum(1 for request, seen in zip(self.requests, views) if test(request, seen)) / len(views)
        self.assertGreater(share(lambda request, seen: seen["args"]), 0.3)
        self.assertGreater(share(lambda request, seen: seen["body"]), 0.2)
        spelled = [json.loads(line) for line in self.expected]
        self.assertGreater(sum(1 for read in spelled if read["respelled"]) / len(spelled), 0.1)
        self.assertGreater(sum(1 for read in spelled if read["view"]["args"] and not read["respelled"]) / len(spelled), 0.1)
        self.assertGreater(share(lambda request, seen: seen["has_null"]), 0.05)
        self.assertGreater(share(lambda request, seen: seen["path"] != seen["path_clean"]), 0.01)
        self.assertGreater(share(lambda request, seen: not seen["path"].isascii() or not seen["query"].isascii()), 0.15)
        self.assertGreater(share(lambda request, seen: "\ufffd" in seen["path"] + seen["query"] + seen["body"]), 0.05)
        self.assertGreater(share(lambda request, seen: "json" in seen["content_type"] and len(seen["args"]) > len(seen["param_names"])), 0.02)
        self.assertGreater(share(lambda request, seen: len({name.lower() for name, _ in request["headers"]}) < len(request["headers"])), 0.1)
        # Which requests an older Python is given depends on its Unicode, and with them this share: 0.0044 to 0.0052.
        self.assertGreater(share(lambda request, seen: len(request["body"]) > 65536), 0.003)
        typed = lambda request: next((value for name, value in request["headers"] if name.lower() == "content-type"), "")
        text_name = lambda kind: any(name in kind for name in ("json", "x-www-form-urlencoded", "xml", "text/", "graphql"))
        self.assertGreater(share(lambda request, seen: seen["content_type"] != typed(request) and seen["body"]), 0.01)       # a type in capitals
        self.assertGreater(share(lambda request, seen: seen["content_type"] and not text_name(seen["content_type"]) and seen["body"]), 0.03)     # read as text all the same
        # Forms. One whose boundary every reader takes alike is taken apart. A file is left unread only
        # in a form that is plain all through: nothing before the first delimiter, every part plain
        # and without the marker in its content, nothing after the last part. In any other form
        # every part is read, a file without its zero bytes, and the header of a part that is not plain.
        def taken_apart(request, seen):
            """(the boundary, the parts, each as `_plain` reads it, the plain ones that are files, whether the form is plain all through)"""
            named = events.boundary_of(seen["headers"].get("content-type", "")) if request["body"] else b""
            parts = events.multipart_parts(request["body"][:65536], named) if named else []
            read = [events._plain(part) for part in parts[1:]]
            whole = bool(parts) and not parts[0].strip() and all(
                (part is not None and b"--" + named not in part[2]) or (at == len(read) - 1 and not parts[-1].strip()) for at, part in enumerate(read))
            return named, parts, read, [part for part in read if part is not None and events._is_a_file(part[0])], whole

        forms = [taken_apart(request, seen) for request, seen in zip(self.requests, views)]
        of_forms = lambda test: sum(1 for request, seen, taken in zip(self.requests, views, forms) if test(request, seen, *taken)) / len(views)
        form = lambda seen: "multipart/form-data" in seen["content_type"]
        boundary = lambda request, seen: events.boundary_of(seen["headers"].get("content-type", "")) if request["body"] else b""
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: parts and "=" in seen["body"]), 0.02)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: form(seen) and request["body"] and not named), 0.01)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: any(part is None for part in read)), 0.018)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: whole and files), 0.008)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: whole and any(b"\x00" in part[2] for part in files) and not seen["has_null"]), 0.004)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: files and not whole), 0.003)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: files and not whole and parts[0].strip()), 0.0005)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: files and not whole and any(part is None for part in read[:-1])), 0.001)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: files and not whole
                                    and any(part is not None and b"--" + named in part[2] for part in read)), 0.0006)
        # A part that is read although it names a file, and has a zero byte in it: the byte is no sign
        # if a name of the file is not empty, and it is one if every name is.
        names = lambda part: [part[0][key] for key in (b"filename", b"filename*") if key in part[0]]
        names_one = lambda part: any(name.split(b"'", 2)[2] if name.count(b"'") >= 2 else name for name in names(part))
        is_read = lambda part, whole: part is not None and names(part) and b"\x00" in part[2] and not (whole and events._is_a_file(part[0]))
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: not seen["has_null"]
                                    and any(is_read(part, whole) and names_one(part) for part in read)), 0.0005)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: seen["has_null"]
                                    and any(is_read(part, whole) and not names_one(part) for part in read)), 0.0005)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: parts and b"content-transfer-encoding:" in request["body"].lower()), 0.004)
        self.assertGreater(of_forms(lambda request, seen, named, parts, read, files, whole: len(parts) > 200), 0.0003)
        # A file name that says nothing, and a header that ends in a line feed and an empty line.
        self.assertGreater(share(lambda request, seen: form(seen) and re.search(rb"filename[ \t]*(=[ \t]*)?(;[^\r\n]*)?\r?\n", request["body"])), 0.002)
        self.assertGreater(share(lambda request, seen: form(seen) and re.search(rb"Content-Disposition[^\n]*\n\n", request["body"])), 0.002)
        # A zero byte counts in what a form says and in a body that is called text or a form and is
        # sent as it is. Under another name, under none and in a body that is encoded, only one that
        # was written out counts, the way JSON writes it included.
        zero = lambda request: b"\x00" in request["body"][:2048]
        packed = lambda seen: seen["headers"].get("content-encoding", "").strip(" \t").lower() not in ("", "identity")
        loose = lambda request, seen: bool(request["body"]) and not boundary(request, seen)
        self.assertGreater(share(lambda request, seen: loose(request, seen) and text_name(seen["content_type"]) and not packed(seen) and zero(request) and seen["has_null"]), 0.01)
        self.assertGreater(share(lambda request, seen: loose(request, seen) and not text_name(seen["content_type"]) and zero(request) and not seen["has_null"]), 0.02)
        self.assertGreater(share(lambda request, seen: loose(request, seen) and not text_name(seen["content_type"]) and seen["has_null"]), 0.025)
        self.assertGreater(share(lambda request, seen: loose(request, seen) and text_name(seen["content_type"]) and packed(seen) and zero(request) and not seen["has_null"]), 0.0004)
        self.assertGreater(share(lambda request, seen: text_name(seen["content_type"]) and zero(request) and not seen["has_null"]
                                 and seen["content_type"].split(";")[0].strip(" \t").startswith(("application/grpc", "application/connect+"))), 0.001)
        self.assertGreater(share(lambda request, seen: b"\\u0000" in request["body"][:4096] and seen["has_null"]), 0.003)
        self.assertGreater(share(lambda request, seen: "\u0301" * 30 in seen["path"] + seen["query"] + seen["body"]), 0.005)
        # A parameter that is named like a credential: rules see its value, and `_kept` has what is
        # written down in the place of the query, the target and the parameters.
        kept = lambda seen: seen.get("_kept") or {}
        self.assertGreater(share(lambda request, seen: kept(seen)), 0.05)
        self.assertGreater(share(lambda request, seen: kept(seen) and kept(seen)["query"] != seen["query"]), 0.02)
        self.assertGreater(share(lambda request, seen: kept(seen) and kept(seen)["query"] == seen["query"] and request["body"]), 0.02)
        self.assertGreater(share(lambda request, seen: any(told != written and ("'" in told or ".." in told)
                                                           for told, written in zip(seen["args"], kept(seen).get("args", [])))), 0.006)
        self.assertEqual(share(lambda request, seen: kept(seen) and (list(kept(seen)) != ["query", "target", "args"] or list(seen)[-1] != "_kept")), 0)
        if REFERENCE:
            scheme = tools().ABSOLUTE
            self.assertGreater(share(lambda request, seen: scheme.match(request["target"]) and not request["target"].lower().startswith("http")
                                     and seen["path"].startswith("/")), 0.003)

    def test_the_secret_headers_are_joined_in_the_order_they_are_written(self):
        sent = [["Cookie", "c"], ["X-Auth-Token", "t"], ["Authorization", "a"], ["Set-Cookie", "s"], ["X-Api-Key", "k"],
                ["Proxy-Authorization", "p"]]
        line = json.dumps({"method": "GET", "target": "/?q=1", "headers": sent, "ip": "203.0.113.7"})
        written = json.loads(view([line])[0])["view"]["_secrets"]
        self.assertEqual(written, "a c p k t s q=1")
        self.assertEqual(written, events.http_event("GET", "/?q=1", dict(map(tuple, sent)), b"", "203.0.113.7").view["_secrets"])

    def test_a_line_that_cannot_be_used_is_answered_with_an_error(self):
        answers = view(["", "[]", "{", '{"method": "GET", "target": "/"}', '{"method": "GET", "target": "/", "ip": "a", "headers": {}}',
                        '{"method": "GET", "target": "/", "ip": "a", "body_b64": "*"}', '{"method": "GET", "target": "/\\ud800", "ip": "a"}',
                        '{"method": "GET", "target": "/", "ip": "a"}'])
        self.assertEqual(len(answers), 8)
        for answer in answers[:7]:
            self.assertEqual(list(json.loads(answer)), ["error"], answer)
        self.assertEqual(list(json.loads(answers[7])), ["principals", "view", "respelled", "more"])


@unittest.skipUnless(REFERENCE, "the tables are generated from Python 3.14 with Unicode 16.0.0")
class TheTablesAreThoseOfTheReferenceInterpreter(unittest.TestCase):
    def test_generating_them_again_gives_the_committed_file(self):
        tools()
        import gen_tables
        self.assertEqual(gen_tables.render(gen_tables.collect()), gen_tables.TARGET.read_text(encoding="utf-8"),
                         "edge/src/py/tables.rs is not what edge/tools/gen_tables.py writes: run it and commit the file")


if __name__ == "__main__":
    unittest.main()
