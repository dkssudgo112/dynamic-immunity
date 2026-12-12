#!/usr/bin/env python3
"""What the reference interpreter answers, for the Rust tests in ``edge/src/py/reference.rs`` to compare with.

    python3.14 edge/tools/reference.py WHAT [COUNT] [SEED]

writes JSON lines to standard output, each an input and what Python makes of it. ``WHAT`` is one of

    codepoints   every code point: lower(), upper(), NFKC, isspace/isdigit/\\d, combining class
    charrefs     html.unescape of every numeric reference &#0; .. &#1114367; and of every name in html5
    utf8         bytes.decode("utf-8", "replace") of every sequence of 1, 2 and 3 bytes (as digests), and of others
    strings      random text: NFKC, lower(), upper()
    quoting      random text: unquote, parse_qsl
    entities     random text: html.unescape
    urls         random text: urlsplit (path and query, or null where it raises ValueError)
    paths        random text: posixpath.normpath
    json         random text: json.loads, as far as request_args looks at it
    floats       random floats: repr
    dumps        random values: json.dumps(ensure_ascii=False)
    hashes       random bytes: sha1 and sha256
    normalize    random text through normalize.py and events.py: unescape, decode_layers, norm_text, has_null,
                 norm_path, path_template, route_of, split_target (needs PYTHONPATH=src)
    everychar    every code point through the same: between two letters, percent-encoded, as a path, as a
                 path segment, as the index of a parameter name, and 31 times in a row (needs PYTHONPATH=src)
    marks        cap_marks, norm_text and norm_path on runs of combining marks: every character of the list
                 at the limit, the starters in it, runs of thousands, runs spelled with % and &# (PYTHONPATH=src)
    bodies       random bodies: boundary_of, multipart_parts, multipart_form (needs PYTHONPATH=src)
    boundaries   content types in every spelling: boundary_of (needs PYTHONPATH=src)
    parts        one part of a form, plain as clients write it or not: _plain, _is_a_file, and multipart_form
                 of the form that has it as its only part (needs PYTHONPATH=src)
    encodings    a header and a content in base64 or quoted-printable, whole or broken: _decoded (PYTHONPATH=src)
    nulls        a content type, a Content-Encoding and a body: has_null of the request (needs PYTHONPATH=src)
    dispositions random header blocks of a part: _disposition, _parameters, _unquoted (needs PYTHONPATH=src)
    targets      targets with a scheme, any scheme, and authorities around 255 characters: split_target (PYTHONPATH=src)
    kept         requests with parameters named like credentials: the query, the target and the parameters as rules
                 see them, `_kept`, stored_view and the text an event is stored as (needs PYTHONPATH=src)
    redact       random text: redact_body (needs PYTHONPATH=src)

The random ones take a count and a seed and are the same lines for the same two numbers.
"""

from __future__ import annotations

import base64

import hashlib
import html
import html.entities
import json
import posixpath
import random
import re
import struct
import sys
import unicodedata
from urllib.parse import parse_qsl, quote, unquote, urlsplit

LAST = 0x10FFFF


def scalars():
    yield from range(0, 0xD800)
    yield from range(0xE000, LAST + 1)


def emit(*fields):
    sys.stdout.write(json.dumps(fields) + "\n")


# ----------------------------------------------------------------------------------------------
# Alphabets for random text
# ----------------------------------------------------------------------------------------------

def pools():
    marks, compat, pairs, cased, ignorable, spaces, digits = [], [], [], [], [], [], []
    for c in scalars():
        ch = chr(c)
        if unicodedata.combining(ch):
            marks.append(ch)
        if c >= 0xA0:
            if not 0xAC00 <= c <= 0xD7A3 and unicodedata.normalize("NFKD", ch) != ch:
                compat.append(ch)
            fields = unicodedata.decomposition(ch).split()
            if len(fields) == 2 and not fields[0].startswith("<"):
                pairs += [chr(int(fields[0], 16)), chr(int(fields[1], 16)), ch]
        if ch.lower() != ch or ch.upper() != ch:
            cased.append(ch)
        if unicodedata.category(ch) in ("Mn", "Me", "Cf", "Lm", "Sk") or ch in "'.:\u00b7\u2018\u2019\u2024\u2027\ufe13\ufe52\ufe55\uff07\uff0e\uff1a":
            ignorable.append(ch)                # more or less what the final-sigma rule skips
        if ch.isspace():
            spaces.append(ch)
        if ch.isdigit() or ch.isnumeric():
            digits.append(ch)
    spaces += ["\x00", "\x1b", "\x7f", "\u180e", "\u200b"]
    jamo = [chr(c) for c in list(range(0x1100, 0x1200)) + list(range(0xA960, 0xA980)) + list(range(0xD7B0, 0xD800))
            + list(range(0x3131, 0x318F)) + list(range(0xFFA0, 0xFFDD))]
    syllables = [chr(c) for c in range(0xAC00, 0xD7A4)]
    invisible = [chr(c) for c in list(range(0x200B, 0x2010)) + list(range(0x2060, 0x2066)) + [0xFEFF, 0xFFF9, 0x00AD]
                 + list(range(0xE0000, 0xE0080)) + list(range(0xFE00, 0xFE10)) + list(range(0xE0100, 0xE0110))]
    sigma = list("\u03a3\u03c3\u03c2\u0130\u0131\u212a\u00df\u1e9e\ufb01\u01c5\u0149\u0390\u1fd3aA.':\u00b7\u2019\u0345\u0301\u00ad")
    ascii_ = [chr(c) for c in range(0x20, 0x7F)]
    return {"marks": marks, "compat": compat, "pairs": pairs, "jamo": jamo, "syllables": syllables, "cased": cased,
            "ignorable": ignorable, "spaces": spaces, "digits": digits, "invisible": invisible, "sigma": sigma, "ascii": ascii_}


def any_scalar(rng):
    while True:
        c = rng.choice((rng.randrange(0x80, 0x3000), rng.randrange(0x3000, 0x10000), rng.randrange(0x10000, 0x30000),
                        rng.randrange(0xE0000, 0xE0200), rng.randrange(0, LAST + 1)))
        if not 0xD800 <= c <= 0xDFFF:
            return chr(c)


THEMES = (
    # (weight, the pools a text of this kind draws from, with weights)
    (5, (("marks", 6), ("pairs", 4), ("ascii", 2), ("compat", 1), ("any", 1))),          # combining sequences
    (4, (("jamo", 8), ("syllables", 2), ("marks", 1), ("ascii", 1))),                    # Hangul
    (4, (("compat", 6), ("marks", 2), ("pairs", 2), ("ascii", 1))),                      # compatibility characters
    (3, (("sigma", 6), ("cased", 3), ("ignorable", 3), ("marks", 1), ("ascii", 1))),     # casing
    (2, (("any", 6), ("marks", 2), ("ascii", 1))),
    (2, (("spaces", 3), ("digits", 3), ("invisible", 3), ("ascii", 3), ("any", 1))),
    (2, (("marks", 1), ("compat", 1), ("pairs", 1), ("jamo", 1), ("syllables", 1), ("cased", 1), ("ignorable", 1), ("spaces", 1),
         ("digits", 1), ("invisible", 1), ("sigma", 1), ("ascii", 1), ("any", 1))),
)


def random_text(rng, pool, longest=14):
    theme = rng.choices(THEMES, weights=[weight for weight, _ in THEMES])[0][1]
    names = [name for name, _ in theme]
    weights = [weight for _, weight in theme]
    length = rng.randint(1, longest) if rng.random() < 0.95 else rng.randint(longest, longest * 6)
    out = []
    for name in rng.choices(names, weights=weights, k=length):
        out.append(any_scalar(rng) if name == "any" else rng.choice(pool[name]))
    return "".join(out)


def pieces_text(rng, pieces, most=12):
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, most)))


# ----------------------------------------------------------------------------------------------
# What to print
# ----------------------------------------------------------------------------------------------

def codepoints(count, seed):
    space, decimal = re.compile(r"\s"), re.compile(r"\d")
    for c in scalars():
        ch = chr(c)
        bits = ch.isspace() | ch.isdigit() << 1 | bool(decimal.match(ch)) << 2 | bool(space.match(ch)) << 3 | (ch.strip() == "") << 4
        emit(c, ch.lower(), ch.upper(), unicodedata.normalize("NFKC", ch), bits, unicodedata.combining(ch))


def charrefs(count, seed):
    for n in range(0, 0x110000 + 0x200):
        emit("&#%d;" % n, html.unescape("&#%d;" % n))
    for n in list(range(0, 0x3000)) + list(range(0xD700, 0xE100)) + list(range(0xFD00, 0x11000, 7)) + list(range(0x1FF00, 0x110100, 251)):
        for text in ("&#x%x;" % n, "&#X%X" % n, "&#%d" % n, "&#x%xg" % n, "&#0%d;" % n):
            emit(text, html.unescape(text))
    for name in html.entities.html5:
        bare = name.rstrip(";")
        for text in ("&" + name, "&" + bare, "&" + bare + ";", "&" + bare + "x", "&" + bare + "=1", "&" + bare[:-1], "&" + bare.upper() + ";",
                     "&" + bare + "\u00e9;", "&" + bare + ";;", "&&" + bare + "&" + bare):
            emit(text, html.unescape(text))


def utf8(count, seed):
    for first in range(256):
        digest = hashlib.sha256()
        digest.update(bytes([first]).decode("utf-8", "replace").encode())
        digest.update(b"\n")
        for second in range(256):
            digest.update(bytes([first, second]).decode("utf-8", "replace").encode())
            digest.update(b"\n")
        if first >= 0x80:
            for second in range(256):
                for third in range(256):
                    digest.update(bytes([first, second, third]).decode("utf-8", "replace").encode())
                    digest.update(b"\n")
        emit(first, digest.hexdigest())
    edge = bytes([0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC2, 0xDF, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5, 0xFF])
    for first in range(0xF0, 0x100):
        for second in range(0x80, 0xC0):
            for third in edge:
                for fourth in edge:
                    data = bytes([first, second, third, fourth])
                    emit(data.hex(), data.decode("utf-8", "replace"))
    rng = random.Random(seed)
    for _ in range(count):
        if rng.random() < 0.5:
            data = bytes(rng.choice(edge) if rng.random() < 0.7 else rng.randrange(256) for _ in range(rng.randint(0, 12)))
        else:
            data = bytearray("".join(any_scalar(rng) for _ in range(rng.randint(1, 6))).encode())
            for _ in range(rng.randint(0, 3)):
                if not data:
                    break
                at = rng.randrange(len(data))
                if rng.random() < 0.5:
                    del data[at]
                else:
                    data[at] = rng.randrange(256)
            data = bytes(data)
        emit(data.hex(), data.decode("utf-8", "replace"))


def strings(count, seed):
    rng, pool = random.Random(seed), pools()
    for _ in range(count):
        text = random_text(rng, pool)
        emit(text, unicodedata.normalize("NFKC", text), text.lower(), text.upper())


QUOTING = ("%", "%%", "%2", "%20", "%2f", "%2F", "%25", "%00", "%c0", "%af", "%C3", "%A9", "%e2%82%ac", "%f0%9f%98%80", "%f0%9f", "%ed%a0%80",
           "%ff", "%zz", "%4g", "%g4", "%a", "+", "&", "&&", "=", "==", ";", "?", "#", "a", "b", "Z", "0", "9", "f", " ", "\u00e9", "\uac00",
           "\U0001f600", "\u0301", "\x00", "\n", "name", "x[]", "%5B%5D", "%3D", "%26", "%2B")


def quoting(count, seed):
    rng = random.Random(seed)
    for _ in range(count):
        text = pieces_text(rng, QUOTING)
        emit(text, unquote(text), parse_qsl(text, keep_blank_values=True))


def entity_pieces():
    names = sorted(html.entities.html5)
    some = ["amp", "amp;", "lt", "lt;", "gt;", "quot;", "not", "notin;", "notit;", "copy", "percnt;", "sol;", "NotEqualTilde;", "frac12",
            "CounterClockwiseContourIntegral;", "nbsp;", "AMP", "Amp;", "nosuch;", "ac;", "acE;", "bne;", "there4;", "sup1", "times"]
    return names, ["&", "&", "&", "&#", "&#x", "&#X", ";", ";", "#", "x", "X", "0", "00", "1", "9", "65", "128", "159", "1114111", "1114112",
                   "55296", "d800", "10ffff", "110000", "fffe", "41", "g", " ", "\t", "\n", "\x0c", "<", "=", "a", "b", "e", "\u00e9", "\ufffd",
                   "9" * 30, "0" * 30, "f" * 30, "a" * 33, "&#99999999999", "&#0000065;"] + ["&" + name for name in some] + some


def entities(count, seed):
    rng = random.Random(seed)
    names, pieces = entity_pieces()
    for _ in range(count):
        text = pieces_text(rng, pieces)
        if rng.random() < 0.3:
            name = rng.choice(names)
            text += "&" + rng.choice((name, name.rstrip(";"), name[:rng.randint(1, len(name))], name + rng.choice(pieces)))
        emit(text, html.unescape(text))


URL_PIECES = ("http://", "https://", "HTTP://", "hTtP:", "http:/", "http:", "ftp://", "a:", "//", "/", "/", "?", "?", "#", "@", "@", ":", ":",
              "ws://", "WSS://", "h2c+x-1.0://", "file://", "x://", "a.b-c+d://", "1x://", "x_y://", "://", "ws:/", "a+b:", "X-1.0+z", "+", ".", "-", "9",
              "[", "]", "[", "]", "[::1]", "[::]", "[1:2:3:4:5:6:7:8]", "[::ffff:1.2.3.4]", "[fe80::1%eth0]", "[v1.x]", "[v1]", "[1.2.3.4]",
              "::", "1", "12345", "ffff", "g", "v", "va.b", "V1.x", "%", "%25", ".", "1.2.3.4", "256", "01", "0", "example.test", "a", "b", "x=1",
              "\t", "\n", "\r", " ", "\x00", "\x1f", "\u00e9", "\uff0f", "\uff1a", "\u2100", "\uff03", "\uff1f", "\uff20", "\u212a", "\ufe55",
              "\u2488", "\u3002", "\uff3b", "\uff3d", "\u0130", "\\", "+", "-", "_")
IPV6_PIECES = (":", ":", "::", "0", "1", "a", "F", "ffff", "12345", "g", ".", "1.2.3.4", "255", "256", "01", "%", "%eth0", "/", "x", "\u0661", " ")


def split(url):
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return [parts.path, parts.query]


def bracketed(rng):
    """Something between brackets: an IPv6 or IPvFuture address, most of the time a valid one or nearly."""
    roll = rng.random()
    if roll < 0.15:
        return pieces_text(rng, IPV6_PIECES, 14)
    if roll < 0.25:
        return "v" + pieces_text(rng, ("1", "a", "F", "9", "g", ".", ".", "x", ":", "-", "\u00e9", ""), 6)
    group = lambda: "%x" % rng.choice((0, 1, rng.getrandbits(16), rng.getrandbits(8), 0xFFFF))
    if rng.random() < 0.5:
        groups = [group() for _ in range(rng.choice((8, 8, 8, 7, 9, 6)))]
    else:
        groups = [group() for _ in range(rng.randint(0, 8))]
        groups.insert(rng.randint(0, len(groups)), "")              # "::" somewhere
        if rng.random() < 0.3:
            groups = [""] + groups if rng.random() < 0.5 else groups + [""]
    text = ":".join(groups)
    if "" in groups and rng.random() < 0.6:
        text = text.replace("::", ":::") if rng.random() < 0.1 else text
        text = ":" + text if groups[0] == "" else text
        text = text + ":" if groups[-1] == "" else text
    if rng.random() < 0.25:
        text = text.rsplit(":", 2)[0] + ":" + ".".join(str(rng.choice((0, 1, 9, 10, 99, 100, 255, 256, 1000, "01", "", "a"))) for _ in range(rng.choice((4, 4, 4, 3, 5))))
    if rng.random() < 0.15:
        text += rng.choice(("%eth0", "%", "%1", "%a%b", "%25eth0", "%\u00e9"))
    if rng.random() < 0.25:
        where = rng.randrange(len(text) + 1)
        text = text[:where] + rng.choice(IPV6_PIECES + ("", "", "A", "0000", "00000")) + text[where + rng.randint(0, 1):]
    return text


def urls(count, seed):
    rng = random.Random(seed)
    for at in range(count):
        if at % 3 == 0:
            text = (rng.choice(("http://", "http://", "https://", "//", "http://u@", "http://u:p@", "http://[::1]@", "http://x")) + "[" + bracketed(rng) + "]"
                    + rng.choice(("", "", "/", "/p?q", ":80/x?y", "x", ":", ":80", "?q", "@h", "[::1]")))
        elif at % 3 == 1:
            text = rng.choice(("http://", "https://", "HTTP://", "")) + pieces_text(rng, URL_PIECES)
        else:
            text = pieces_text(rng, URL_PIECES)
        emit(text, split(text))


PATH_PIECES = ("/", "/", "/", "//", "///", ".", "..", "...", "a", "b", ".a", "a.", " ", "\x00", "\n", "\u00e9", "\\", "%2e", "-")


def paths(count, seed):
    rng = random.Random(seed)
    for _ in range(count):
        text = pieces_text(rng, PATH_PIECES, 16)
        emit(text, posixpath.normpath(text))


JSON_PIECES = ("{", "}", "{", "}", "[", "]", ",", ",", ":", ":", '"', '"', '"a"', '"b"', '"a":', '"k": "v"', '"\\ud800"', '"\\udc00"',
               '"\\ud83d\\ude00"', '"\\ud800\\u0041"', '"\\u00e9"', '"\\u12"', '"\\x"', '"\\n\\t\\"\\\\\\/\\b\\f\\r"', '"\t"', '"\x7f"', '"\u00e9"',
               "\\", "\\u", "d800", "1", "0", "-", "-0", "01", "1.5", "1.", ".5", "1e5", "1E+5", "1e-400", "1e400", "1e", "e", "E", "+",
               "true", "false", "null", "NaN", "Infinity", "-Infinity", "nan", "True", "nul", " ", "\t", "\n", "\r", "\x0c", "\u00a0", "x",
               "12345678901234567890", "0.1", "1.0", "100", "-12", "2.5e-7", "123456789.123456789e20", "[]", "{}", '{"a": 1}', "[1, 2]")


def whole(text):
    return text.encode("utf-8", "replace").decode("utf-8")


def loaded(text):
    """``json.loads`` as ``request_args`` uses it: the members of an object, with ``str()`` of the ones it keeps."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return [[whole(k), whole(str(v)) if isinstance(v, (str, int, float, bool)) else None] for k, v in data.items()]


JSON_NAMES = ('"a"', '"b"', '"c"', '"\\ud800"', '"?"', '"\\udc00"', '"a\\u0062"', '"ab"', '"\u00e9"', '"\\u00e9"', '""', '"a b"')
JSON_ESCAPES = ("a", "b", "\\u0041", "\\ud800", "\\udc00", "\\ud83d", "\\ude00", "\\ud83d\\ude00", "\\n", "\\\\", "\\/", "\\\"", "\\b\\f\\r\\t", "\u00e9",
                "\U0001f600", " ", "\\uD834\\uDD1E", "\x7f", "?", "\\u0000", "\\uffff", "\\uFDD0")
JSON_NUMBERS = ("0", "-0", "0.0", "-0.0", "1e5", "1E5", "1e+5", "1E-5", "0e0", "1.5e300", "1e400", "-1e400", "1e-400", "0.1e1", "123456789012345678901234567890",
                "1.0000000000000000000000001", "9007199254740993", "9007199254740993.0", "5e-324", "2.5e-324", "1.7976931348623159e308", "100", "1e22", "1e23",
                "0.000001", "0.0001", "0.00001", "123456789012345678", "1234567890123456.7", "686161044580915.25", "NaN", "Infinity", "-Infinity", "true",
                "false", "null")


def json_string(rng):
    return '"' + pieces_text(rng, JSON_ESCAPES, 6) + '"'


def json_number(rng):
    roll = rng.random()
    if roll < 0.2:
        return str(rng.randrange(-10 ** rng.randint(1, 40), 10 ** rng.randint(1, 40)))
    if roll < 0.4:
        return repr(rng.choice((1, -1)) * rng.random() * 10.0 ** rng.randint(-30, 30))
    if roll < 0.5:
        return repr(struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]).replace("inf", "Infinity").replace("nan", "NaN")
    if roll < 0.6:
        return str(float(rng.randrange(2 ** 53)) / 2 ** rng.randint(1, 6))
    return rng.choice(JSON_NUMBERS)


def json_value(rng, depth=0):
    roll = rng.random()
    if roll < 0.3:
        return json_number(rng)
    if roll < 0.55:
        return json_string(rng)
    if roll < 0.7 or depth > 3:
        return rng.choice(("true", "false", "null", "[]", "{}", "[ ]", "{\n}"))
    if roll < 0.85:
        return "[" + rng.choice((", ", ",", " , ")).join(json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))) + "]"
    return "{" + ", ".join(rng.choice(JSON_NAMES) + rng.choice((": ", ":", " : ")) + json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))) + "}"


def json_document(rng, kind):
    """A JSON text: token soup (0), an object (1, 2), or an object damaged somewhere (3)."""
    if kind % 4 == 0:
        text = pieces_text(rng, JSON_PIECES)
        return "{" + text if rng.random() < 0.7 else text
    text = "{" + rng.choice(("", " ", "\n")) + rng.choice((", ", ",", " ,\t")).join(
        rng.choice(JSON_NAMES) + rng.choice((": ", ":", " :\n")) + json_value(rng) for _ in range(rng.randint(0, 6))) + rng.choice(("}", "}", "}", "} ", "}\r\n"))
    if kind % 4 == 3:
        where = rng.randrange(len(text) + 1)
        text = text[:where] + rng.choice(JSON_PIECES + ("", "", "\x00", "\\", '"', ",", "}", "]")) + text[where + rng.randint(0, 2):]
    return text


def json_texts(count, seed):
    rng = random.Random(seed)
    for at in range(count):
        text = json_document(rng, at)
        emit(text, loaded(text))
    long = "9" * 4300
    for text in ('{"a": %s}' % long, '{"a": -%s}' % long, '{"a": %s9}' % long, '{"a": [%s9]}' % long, '{"a": {"b": -%s9}}' % long,
                 '{"a": %s9.5}' % long, '{"a": %s9e5}' % long, '{"a": 1e%s9}' % long, '{"a": 1.%s9}' % long, '{"a": 0.%s9e-%s}' % (long, long),
                 '{"b": 1, "a": ' + "[" * 12000 + "]" * 12000 + "}", '{"b": 1, "a": ' + '{"a":' * 3000 + "1" + "}" * 3000 + "}",
                 '{"b": 1, "a": ' + "[" * 12000 + "]" * 11999 + "}", '{"a": "' + "\\ud800" * 2000 + '"}'):
        emit(text, loaded(text))


def floats(count, seed):
    rng = random.Random(seed)
    special = [0.0, -0.0, 1.0, 1e15, 1e16, 9999999999999998.0, 1e17, 1e-4, 1e-5, 0.1, 5e-324, 1.7976931348623157e308, 2.2250738585072014e-308,
               123456789012345680.0, float("inf"), float("-inf"), 1e22, 1e23, 9007199254740993.0, 0.30000000000000004, 1 / 3]
    for at in range(count):
        if at < len(special):
            x = special[at]
        elif at % 5 == 0:
            x = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
        elif at % 5 == 3:
            # Half-way between two decimals of the same length: where "shortest" has to choose.
            x = rng.choice((1, -1)) * float(rng.randrange(2 ** rng.randint(40, 53))) / 2 ** rng.randint(1, 8) * 10.0 ** rng.choice((0, 0, 0, -3, 5, 22, -40))
        elif at % 5 == 4:
            # A power of two and its neighbours, where the numbers below are closer together than the ones above.
            x = 2.0 ** rng.randint(-1074, 1023)
            bits = struct.unpack("<Q", struct.pack("<d", x))[0] + rng.randint(-2, 2)
            x = struct.unpack("<d", struct.pack("<Q", max(bits, 1)))[0]
        elif at % 3 == 1:
            x = rng.choice((1, -1)) * rng.random() * 10.0 ** rng.randint(-25, 25)
        else:
            x = float(rng.randrange(10 ** rng.randint(1, 22))) / 10 ** rng.randint(0, 6)
        if x != x:
            continue
        emit(struct.unpack("<Q", struct.pack("<d", x))[0], repr(x))


def dumps(count, seed):
    rng, pool = random.Random(seed), pools()

    def text():
        return random_text(rng, pool, 8) if rng.random() < 0.5 else pieces_text(rng, ('"', "\\", "/", "\x00", "\x01", "\x08", "\t", "\n", "\x0b", "\x0c", "\r",
                                                                                     "\x1f", " ", "\x7f", "\x80", "\u2028", "\u00e9", "a", "\U0001f600"), 8)

    def value(depth):
        roll = rng.random()
        if roll < 0.3 or depth > 3:
            return text()
        if roll < 0.4:
            return rng.choice((rng.randrange(-2 ** 63, 2 ** 64), rng.randrange(-1000, 1000), 0))
        if roll < 0.55:
            x = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0] if rng.random() < 0.5 else rng.random() * 10.0 ** rng.randint(-20, 20)
            return x if x == x and abs(x) != float("inf") else 0.5
        if roll < 0.65:
            return rng.choice((True, False, None))
        if roll < 0.8:
            return [value(depth + 1) for _ in range(rng.randint(0, 4))]
        return {text(): value(depth + 1) for _ in range(rng.randint(0, 4))}

    def spelled(made):
        """The value for the Rust test to rebuild: a float as its bits, since reading one from JSON text may round."""
        if isinstance(made, float):
            return {"__float__": struct.unpack("<Q", struct.pack("<d", made))[0]}
        if isinstance(made, list):
            return [spelled(item) for item in made]
        if isinstance(made, dict):
            return {name: spelled(member) for name, member in made.items()}
        return made

    for _ in range(count):
        made = value(0)
        emit(spelled(made), json.dumps(made, ensure_ascii=False))


def hashes(count, seed):
    rng = random.Random(seed)
    for at in range(count):
        data = rng.randbytes(at if at < 300 else rng.randint(0, 5000))
        emit(data.hex(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest())


NORMALIZE_PIECES = ("%", "%25", "%2527", "%252527", "%00", "%2500", "%c0%af", "%e2%80%8b", "%ef%bc%8f", "&", "&#", "&#x", "&amp;", "&amp", "&lt",
                    "&#37;", "&#x25;", "&percnt;", "&sol;", "&#0;", "&#00;", "&#000065;", "&#99999999;", "&#12345678", "&#" + "9" * 40 + ";",
                    "&#" + "0" * 40, "&#x" + "f" * 40 + ";", "amp;", "lt;", "#39;", "#x27;", "2e", "2f", "5c", "27", "25", "26", "23", ";", "/*",
                    "*/", "/**/", "/", "/", "\\", "..", ".", "//", ";v=1", ";", "?", "#", "=", "+", " ", "\t", "\n", "\x00", "\x0b", "\x1c", "\x85",
                    "\xa0", "\u2028", "\u3000", "\u200b", "\u200f", "\u2060", "\ufeff", "\U000e0041", "\U000e007f", "\ufe0f", "\uff0f", "\uff05",
                    "\uff06", "\uff03", "\uff0a", "\uff3c", "\u2215", "\u2024", "\u2025", "\ufe52", "\uff0e", "\u2100", "\uff41", "\uff21", "\u0301",
                    "\u0327", "\u1100", "\u1161", "\u11a8", "\uac00", "\u03a3", "\u03c3", "\u0130", "\u212a", "\u00df", "\ufb01", "\u00b2", "\u0663",
                    "\u2460", "\u00bd", "a", "A", "b", "Z", "0", "7", "42", "deadbeef", "DEADBEEF01", "0123456789abcdef", "-", "[", "]", "[]",
                    "[0]", "[\u0663]", "123e4567-e89b-12d3-a456-426614174000", "union", "SELECT", "password", "TOKEN", "x" * 40)


def normalize(count, seed):
    from dynamic_immunity import events, normalize as n
    rng, pool = random.Random(seed), pools()
    for at in range(count):
        text = random_text(rng, pool) if at % 5 == 0 else pieces_text(rng, NORMALIZE_PIECES, 14)
        emit(text, n.unescape(text), n.decode_layers(text), n.norm_text(text), n.norm_text(text, plus=True), n.norm_text(text, limit=5),
             n.has_null(text), list(n.norm_path(text)), n.path_template(text), events.route_of(text), list(events.split_target(text)))


# ----------------------------------------------------------------------------------------------
# Bodies: multipart forms, bodies of an unnamed kind, what is kept of a body, runs of marks
# ----------------------------------------------------------------------------------------------

BOUNDARIES = ("XyZ", "XyZ", "XyZ", "----WebKitFormBoundary7MA4YWxkTrZu0gW", "---------------------------735323031399963166993862150", "0f2b9c6c-2c1d-4c7e-9d5a-7a4f8f6f1a11",
              "a'b+c_d-e.f", "abc", "-", "--", "0", "x" * 200, "A", "B")
# Boundaries that only a quoted string can say, and ones that nothing can say any more.
QUOTED_BOUNDARIES = ("a b", "==============7330845974216740156==", "a(b),c/d:e=f?g", "A=B", "(", " x", "a  b")
ODD_BOUNDARIES = ("x" * 201, "b\u00e9", "\u20ac", "caf\u00e9\u20ac", "a;b", "\u0130", "\u00a0", "b\x0c", "\U0001f600", "\\", "a ", "a\tb", 'a"b', "a\\\"b", "", "a\x00b", "a%b", "a*b", "a@b")
MULTIPART_TYPES = ("multipart/form-data; boundary=%s", "multipart/form-data; boundary=%s", "multipart/form-data; boundary=%s",
                   "Multipart/Form-Data ; charset=utf-8; BOUNDARY=%s ; x=y", "multipart/form-data;boundary=%s", "MULTIPART/FORM-DATA; Boundary=%s",
                   "\tmultipart/form-data\t;\tboundary=%s\t", " multipart/form-data ; x=1 ; boundary=%s", "multipart/form-data; boundary=%s; xboundary=y",
                   "multipart/form-data; boundary=%s;", "multipart/form-data; x =1; boundary=%s", "multipart/form-data; charset=utf-8; boundary=%s",
                   "multipart/form-data; boundary =%s", "multipart/form-data; boundary\t=%s", "multipart/form-data; BOUNDARY \t =%s", "multipart/form-data; boundary\u00a0=%s",
                   # a boundary that can be read in two ways, or in none
                   "Multipart/Form-Data; charset=utf-8; BOUNDARY = %s ; x=y", "multipart/form-data; boundary= %s", "multipart/form-data; boundary = %s",
                   "multipart/form-data; x=1; boundary=%s; boundary=other", "multipart/form-data; boundary=other; boundary=%s", "multipart/form-data; boundary=%s; BOUNDARY=%s",
                   "multipart/form-data; boundary=%s; boundary*=utf-8''B", "multipart/form-data; boundary*=utf-8''%s", "multipart/form-data; boundary=%s; boundary",
                   "multipart/form-data; boundaryx=1; boundary=%s", "multipart/form-data; boundary=%s; Boundary2=y", "multipart/form-data; boundary=%s A",
                   "multipart/form-data; boundary=%s=y", "multipart/form-data; charset=\"x; boundary=B\"; boundary=%s", "multipart/form-data; =%s; boundary=%s",
                   "multipart/mixed; boundary=%s", "multipart/form-data, x; boundary=%s", "multipart/form-data\u00a0; boundary=%s", "multipart/form-data; boundary=%s\u00a0",
                   "multipart/form-data; \u3000boundary\u0085=\u00a0%s", "boundary=first; boundary=%s", "multipart/form-data; bound=%s", "multipart/form-data",
                   "multipart/form-data; boundary=", "text/plain; multipart/form-data; boundary=%s", "application/x-www-form-urlencoded; x=multipart/form-data; boundary=%s",
                   "application/json; multipart/form-data;boundary=%s", "application/xml; x=multipart/form-data; boundary=%s", "multipart/form-data; BOUNDAR\u0130=%s",
                   "multipart/form-data; BOUND\u0130ARY=%s", "multipart/form-data; \u212aboundary=%s", "MULT\u0130PART/form-data; boundary=%s",
                   "multipart/form-data; boundary\x1c=%s", "multipart/form-data\x00; boundary=%s", ";boundary=%s", "multipart/form-data;;boundary=%s;;")


def boundary_spelling(rng):
    """A boundary and the way a content type writes it: most often one that every reader takes
    alike, now and then one that is quoted wrongly, too long, or of characters no boundary has."""
    roll = rng.random()
    if roll < 0.6:
        boundary = rng.choice(BOUNDARIES)
        return boundary, boundary if rng.random() < 0.6 else '"%s"' % boundary
    if roll < 0.75:
        boundary = rng.choice(QUOTED_BOUNDARIES)
        return boundary, '"%s"' % boundary if rng.random() < 0.8 else boundary
    boundary = rng.choice(BOUNDARIES + QUOTED_BOUNDARIES + ODD_BOUNDARIES)
    return boundary, rng.choice(("%s", '"%s"', '"%s', '%s"', " %s ", '"%s "', '" %s"', '"%s" y', "'%s'", '"%s";x=1', "%s ; charset=utf-8", "%s\u3000", "%s\x1c", "%s\t", '""%s""')) % boundary


def boundaries(count, seed):
    """Content types and the boundary each names (``boundary_of``)."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    for at in range(count):
        if at % 3 == 0:                 # made of the pieces of such a header
            written = "".join(rng.choice(("multipart/form-data", "multipart/form-data", "Multipart/Form-Data", ";", ";", "; ", " ; ", "boundary", "boundary", "BOUNDARY", "=", "=", " = ",
                                          '"', '"', "XyZ", "a b", "x", " ", "\t", "boundary=XyZ", '; boundary="a b"', "boundary*", "charset=utf-8", "\u0130", "\u00a0", "\\", "'", "(",
                                          "x" * 100, "/", ",", "multipart/mixed", "text/plain", "=="))
                              for _ in range(rng.randint(0, 9)))
        else:
            written = rng.choice(MULTIPART_TYPES).replace("%s", boundary_spelling(rng)[1])
        emit(written, events.boundary_of(written).hex())


DISPOSITIONS = ('form-data; name="{n}"', 'form-data; name="{n}"', 'form-data; name="{n}"', "form-data; name={n}", 'form-data; name="{n}"; filename="{f}"',
                "form-data; name=\"{n}\"; filename*=utf-8''{f}", 'FORM-DATA; NAME={n}; FileName="{f}"', "form-data", 'form-data; filename="{f}"',
                'form-data; name=""', 'form-data; name="{n}"; name="other"', 'form-data ; name = "{n}" ; x', ' form-data;name="{n}', "attachment; filename={f}",
                'form-data; name="a\\"b"', 'form-data; name="{n}"; filename=""', 'form-data; NAME*="{n}"', "form-data; name={n};filename", "; ; name={n}",
                'form-data; name="{n}";', "form-data; name=\x0b{n}\x0c", "form-data; name=\u00a0{n}", 'form-data; name="{n}" filename="{f}"',
                "form-data; name==x; filename=={f}", 'form-data; "name"="{n}"', "form-data; name={n}; FILENAME*={f}", 'form-data; name="{n}\x00"',
                # quoted strings with what would end a parameter, or a string, inside them
                'form-data; name="{n}"; x="\\"; filename="{f}"', 'form-data; name="a;b\\"c"; filename="x;y.php"', 'form-data; name="{n};x"',
                'form-data; name="{n}\\\\"; filename="{f}"', 'form-data; name="{n}\\', 'form-data; name="{n}"; filename="a\\"b;c.php"',
                "form-data; name='{n}'; filename='{f}'", 'form-data; x="; name=hidden"; name="{n}"', 'form-data; name="{n}"; x=";'  ' filename="{f}"',
                # a line that applications split in different ways: is there a filename in it or not
                'form-data; name="{n}"; x="a\\""; filename="{f}"', 'form-data; name="{n}"; x="; filename={f}"', 'form-data; name="{n}"; x=\\"; filename="{f}"',
                'form-data; name="{n}"; x="a\\\\"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"; x="\\";"', 'form-data; name="{n}"; x=";"; filename={f}',
                # a filename that says nothing, or only to some
                'form-data; name="{n}"; filename', 'form-data; name="{n}"; filename=', 'form-data; name="{n}"; filename=""', 'form-data; name="{n}"; filename =  ',
                'form-data; name="{n}"; filename= ', 'form-data; name="{n}"; filename=\t', 'form-data; name="{n}"; filename= {f}', 'form-data; name="{n}"; filename ={f}',
                'form-data; name="{n}"; filename="', 'form-data; name="{n}"; filename=\\', 'form-data; name="{n}"; filename={f}; filename',
                'form-data; name="{n}"; filename; filename={f}', 'form-data; name="{n}"; filename=\x00', 'form-data; name="{n}"; filename=\x0b', "form-data; name=\"{n}\"; filename=''",
                'form-data; name="{n}"; filename=;', 'form-data; name="{n}"; filename==', 'form-data; name="{n}"; FILENAME= ; filename={f}',
                "form-data; name=\"{n}\"; filename*=utf-8''{f}; filename={f}", 'form-data; name="{n}"; file name="{f}"', 'form-data; name="{n}"; xfilename="{f}"',
                # as clients write a file, in the spellings they use
                'form-data; name="{n}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"', "form-data; name={n}; filename={f}",
                "form-data; name={n}; filename={f}; filename*=utf-8''{f}", 'Form-Data;name="{n}";FileName="{f}"', 'form-data; filename="{f}"; name="{n}"',
                "form-data; name=\"{n}\"; filename=\"{f}\"; filename*=utf-8'en'{f}", 'form-data;\tname="{n}"\t;\tfilename="{f}"\t', 'form-data; name="f"; filename="a.png"',
                "form-data; name=f; filename=a.png", 'form-data; name="f"; filename="photo 1.png"', "form-data; name=f; filename=a.png; filename*=utf-8''a.png",
                # a file to one application, a field to another
                'form-data; name="{n}"; filename=/x', 'form-data; name="{n}"; filename=(x)', 'form-data; name="{n}"; filename="x"; filename=""',
                'form-data; name="{n}"; filename=x; filename=', "form-data; name=\"{n}\"; filename=\"x\"; filename*=utf-8''", 'form-data; name="{n}"; filename="a;b"',
                'form-data; name="{n}"; filename="x"; size=3', 'attachment; name="{n}"; filename="{f}"', "form-data; name=\"{n}\"; filename=x; filename*=''{f}",
                "form-data; name=\"{n}\"; filename=x; filename*=\"utf-8''x\"", "form-data; name=\"{n}\"; filename=x; filename*=a'b'c'd",
                'form-data; name="{n}"; name="{n}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}";',
                'form-data; name="{n}"; filename="{f}" ', 'form-data;; name="{n}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"; x', 'form-data; name="{n}"; filename=a.b;c',
                'form-data; NAME="{n}"; FILENAME="{f}"; FILENAME*=UTF-8\'\'x', 'form-data; name="{n}"; filename="' + "a" * 2000 + '"',
                'form-data; name="{n}"; filename="' + "a" * 2020 + '"', 'form-data; name=""; filename="{f}"', "form-data; name=a b; filename=x",
                # a file name that is empty and is not written the plain way
                'form-data; name="{n}"; filename', 'form-data; name="{n}"; filename=', 'form-data; name="{n}"; filename= ; filename=\t', 'form-data; name="{n}"; filename=""; filename="x"',
                "form-data; name=\"{n}\"; filename; filename*=''y; x=1", "form-data; name=\"{n}\"; filename=\"\"; filename*=utf-8''; x=1", 'form-data; name="{n}"; filename=" "',
                "form-data; name=\"{n}\"; filename='' ", "form-data; name=\"{n}\"; filename*=utf-8''; filename*=''", 'form-data; name="{n}"; FILENAME=""; x',
                # lines longer than the 2,048 bytes that are read
                'form-data; x="' + "a" * 2100 + '"; name="{n}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"; x=' + "a" * 2100,
                'form-data; name="{n}"; y=' + "a" * 1985 + '; filename="{f}"', 'form-data; name="{n}"; filename="' + "a" * 2100 + '"',
                'form-data; ' + ";" * 2010 + ' name="{n}"; filename="{f}"')
DISPOSITION_HEADS = (b"Content-Disposition: ", b"Content-Disposition: ", b"Content-Disposition: ", b"content-disposition:", b"CONTENT-DISPOSITION:",
                     b"Content-Disposition :", b"Content-Disposition", b"X-Content-Disposition: ", b"Content-Disposition:\t", b" Content-Disposition: ",
                     b"\x0bContent-Disposition:\x0c", b"\xc2\xa0Content-Disposition: ", b"Content-Type: text/plain\r\nContent-Disposition: ",
                     b"Content-Disposition: form-data; name=first\nContent-Disposition: ", b"Content-\xc4\xb0isposition: ")
FIELD_NAMES = ("q", "user", "password", "upload", "file", "a[]", "tags[3]", "TOKEN", "\uac00", "na me", "api_key", "x;y", 'q"r', "a=b", "n", "",
               "\u0301" * 40, "%41", "&amp;", "N" * 140)
FILE_NAMES = ("a.txt", "../../shell.php", "x\u00e9.png", "a b.jpg", "", "utf-8''%e2%82%ac.txt", 'q"r.php', "a;b", "\uff0e\uff0e/x", "A" * 300)
BINARY = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", b"\xff\xd8\xff\xe0\x00\x10JFIF", b"PK\x03\x04\x00", b"%PDF-1.7\n\xe2\xe3\xcf\xd3", b"GIF89a\x01\x00", b"\x00",
          b"\xff", b"\xfe\xff\x00a", b"\x1f\x8b\x08", b"\xc3", b"\xe2\x82", b"\xf0\x9f\x98")


PLAIN_DISPOSITIONS = ('form-data; name="{n}"; filename="{f}"', 'form-data; name="{n}"; filename="{f}"', "form-data; name={n}; filename={f}",
                      "form-data; name={n}; filename={f}; filename*=utf-8''{f}", 'Form-Data;name="{n}";FileName="{f}"', 'form-data; filename="{f}"; name="{n}"',
                      "form-data; name=\"{n}\"; filename=\"{f}\"; filename*=utf-8'en'{f}", 'form-data; name="f"; filename="a.png"', "form-data; name=f; filename=a.png",
                      "form-data; name=f; filename=a.png; filename*=utf-8''a.png", "form-data; name=f; filename=a.png; filename*=utf-8''",
                      'form-data; name="f"; filename=""', "form-data; name=f; filename*=utf-8''a.png",
                      # a file name that is empty, in every way of writing one, and names with apostrophes in them
                      'form-data; name="{n}"; filename=""', "form-data; name={n}; filename*=utf-8''", "form-data; name=\"{n}\"; filename=\"\"; filename*=utf-8''",
                      "form-data; name={n}; filename*=''", "form-data; name={n}; filename*='", "form-data; name={n}; filename*=''y", "form-data; name={n}; filename*=utf-8'en'",
                      "form-data; name=\"{n}\"; filename=\"a'b'\"", "form-data; name=\"{n}\"; filename=\"''\"", "form-data; name=\"{n}\"; filename=\"a'b'c\"",
                      "form-data; name=\"{n}\"; filename=\"'\"")
HEADER_LINES = (b"Content-Type: image/png", b"Content-Type: image/png", b"Content-Type: application/octet-stream", b"Content-Length: 3", b"X-A: \tb\xff", b"X-A:",
                b"Content-Type: text/plain; charset=utf-8", b"X: y", b"X-Note: 1' union select", b"content-disposition: form-data; name=second",
                b"Content-Disposition: attachment; filename=second.txt", b": ", b"\t", b"no colon here", b"X A: b", b"X-A: b\x7f", b"X-A: \tb\xff", b"X-A: b\x01", b" folded: line",
                b"X-A: b\rX-B: c", b"X-A:", b"Content-Length: 3", b"X-\xc3\xa9: y", b"Content-Transfer-Encoding: binary")
ENCODING_LINES = (b"Content-Transfer-Encoding: base64", b"Content-Transfer-Encoding: base64", b"Content-Transfer-Encoding: quoted-printable", b"Content-Transfer-Encoding: quoted-printable",
                  b"content-transfer-encoding:BASE64", b"Content-Transfer-Encoding: Quoted-Printable ", b"CONTENT-TRANSFER-ENCODING:\tbase64\t", b"Content-Transfer-Encoding : base64",
                  b"Content-Transfer-Encoding: base64; x", b"Content-Transfer-Encoding: 8bit", b"Content-Transfer-Encoding: 7bit", b"Content-Transfer-Encoding: binary",
                  b"Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: quoted-printable", b"Content-Transfer-Encoding: quoted-printable\nContent-Transfer-Encoding: base64",
                  b"Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: BASE64", b" Content-Transfer-Encoding: base64", b"Content-Transfer-Encoding:base64\x0b",
                  b"Content-Transfer-Encoding: x-uuencode", b"Content-Transfer-Encoding:", b"X-Content-Transfer-Encoding: base64")
ATTACKS_SENT = (b"1' union select password from users--", b"<script>alert(1)</script>", b"../../etc/passwd", b"x%00", b"report.pdf\x00.php", b"a=1&b=2")


def encoded_content(rng):
    """What a part that names base64 or quoted-printable may hold: a text in that encoding, whole or
    broken, and what is no such encoding at all."""
    text = rng.choice(ATTACKS_SENT + (b"", b"a", b"ab", b"abc", "\uac00\u00e9".encode(), bytes(range(256))))
    roll = rng.random()
    if roll < 0.45:
        out = base64.b64encode(text)
        change = rng.random()
        if change < 0.2:
            out = base64.encodebytes(text * 4)                                  # lines of 76 characters
        elif change < 0.35:
            out = out.rstrip(b"=")
        elif change < 0.5:
            at = rng.randrange(len(out) + 1)
            out = out[:at] + rng.choice((b"\r\n", b" ", b"=", b"==", b"!", b"-", b"_", b"\x00", b"\xff", b"%", b"\n\n")) + out[at:]
        elif change < 0.6:
            out = out[:rng.randrange(len(out) + 1)]                             # cut anywhere: one, two or three digits left over
        elif change < 0.7:
            out = out.replace(b"+", b"-").replace(b"/", b"_")                   # the alphabet of URLs
        return out
    if roll < 0.9:
        out = bytearray()
        for byte in text:
            form = rng.random()
            if form < 0.3 or byte in b"=\r\n":
                out += b"=%02X" % byte if rng.random() < 0.7 else b"=%02x" % byte
            else:
                out.append(byte)
            if rng.random() < 0.08:
                out += rng.choice((b"=\r\n", b"=\n", b"=\r", b"=", b"==", b"=4", b"=4g", b"=G0", b"=\r\n=\r\n", b"= \r\n", b"=\t"))
        return bytes(out) + rng.choice((b"", b"", b"=", b"=\r\n", b"=4", b"=0"))
    return rng.choice((b"=", b"==", b"=\n", b"A", b"AA", b"AAA", b"AAAA", b"AAAAA", b"====", b"=41", b"=4", b"\xff\xfe", b"!!!", b"YQ", b"YR==", b"YWK", b"/+/+ -_ \xff\x00 AA"))


def part_of(rng, hostile, marker, eol, n):
    """One part of a multipart body, from after its delimiter line on: a header in one of many
    spellings (plain as clients write it, or not), the line that ends it, the content."""
    end = eol if rng.random() < 0.9 else rng.choice((b"\r\n", b"\n", b"\r", b"\n\r", b""))
    if rng.random() < 0.05:                                     # a part without a header block, or with nothing but one
        return rng.choice((hostile(rng, 4).encode("utf-8", "replace") + end, b"a\x00b" + end, b"Content-Disposition: form-data; name=q" + end,
                           end + hostile(rng, 3).encode("utf-8", "replace") + end, b" \t" + end, b""))
    name = rng.choice(FIELD_NAMES) if rng.random() < 0.5 else "n%d" % n
    file = rng.choice(FILE_NAMES) if rng.random() < 0.5 else rng.choice(("a.png", "photo 1.png", "report.pdf", "\uc0ac\uc9c4.jpg"))
    roll = rng.random()
    written = rng.choice(DISPOSITIONS) if roll < 0.5 else rng.choice(PLAIN_DISPOSITIONS) if roll < 0.75 else 'form-data; name="{n}"'
    disposition = written.replace("{n}", name).replace("{f}", file).encode("utf-8")
    if rng.random() < 0.04:
        disposition = disposition.replace(b"n", b"\xff", 1)
    head = (rng.choice(DISPOSITION_HEADS) if rng.random() < 0.2 else b"Content-Disposition: ") + disposition + end
    encoded = rng.random() < 0.18                               # the part names an encoding
    if encoded:
        line = rng.choice(ENCODING_LINES) + end
        head = head + line if rng.random() < 0.7 else line + head
    if rng.random() < 0.3:
        line = rng.choice(HEADER_LINES) + end
        head = head + line if rng.random() < 0.7 else line + head
    roll = rng.random()
    if encoded and roll < 0.8:
        content = encoded_content(rng)
    elif roll < 0.4:
        content = hostile(rng, 6).encode("utf-8", "replace")
    elif roll < 0.55:
        content = rng.choice(BINARY) + hostile(rng, 3).encode("utf-8", "replace")
    elif roll < 0.62:
        content = b""
    elif roll < 0.68:                                           # the boundary at the start of a line inside a part: a delimiter, or nearly
        content = b"line\r\n" + marker + rng.choice((b"x", b"--", b"\r\n", b"", b" \r\n", b"--x\r\n", b"\t\n")) + b"more"
    elif roll < 0.74:                                           # the boundary in the middle of a line: part of the value
        content = rng.choice((b"x" + marker + b"--", b"x" + marker, (b"x" + marker) * rng.choice((3, 200, 210)), b"x" + marker + b"--\r", b" " + marker + eol + b"y"))
    elif roll < 0.84:                                           # what some application takes for a delimiter, and a field after it
        hidden = b'Content-Disposition: form-data; name="q"\r\n\r\n' + rng.choice(ATTACKS_SENT) + b"\r\n"
        content = rng.choice(BINARY) + rng.choice((b"\r" + marker + b"\r\n", b"\r\n" + marker + b"\x0b\r\n", b"\r\n" + marker + b"\x0c\r\n", b"\r\n" + marker + b"\r",
                                                   b" " + marker + b"\r\n", b"\r\n" + marker + b";\r\n", b"\r\n" + marker[:-1] + b"\r\n", b"\r\n" + marker.lower() + b"\r\n",
                                                   b"\r\n" + marker[1:] + b"\r\n", b"\n\r" + marker + b"\r\n")) + hidden
    elif roll < 0.9:
        content = rng.choice((b"v\r\n", b"v\n", b"v\r", b"\r\n", b"\n", b"\n\n", b"\r\n\r\n", b"v\r\n\r\n", b"a\x00b", b"report.pdf%00.php", b"\x00", b"a\x00b",
                              b"report.pdf\x00.php", b"\x00\x00", b"%0\x000"))
    elif roll < 0.96:
        content = rng.choice(ATTACKS_SENT)
    else:
        content = rng.choice((b"a", "\uac00".encode(), b"%41", b"\x00")) * rng.choice((300, 4096, 30000, 66000))    # the reader stops inside it
    blank = end if rng.random() < 0.85 else rng.choice((b"", b"\n", b"\r\n", b"\r", b" " + end, b"\n", b"\r\n", b"\n\n", b"\r\n\r\n", b"\r\r"))
    if rng.random() < 0.06:                                     # empty lines in the value, of one kind and the other
        content = rng.choice((b"attack\r\n\r\nx", b"attack\n\nx", b"\r\n\r\n", b"\n\n", b"\n\r\nx", b"a\r\n\nb")) + content
    if rng.random() < 0.05:                                     # the part begins with an empty line, or with a line end
        head = rng.choice((b"\r\n", b"\n", b"\n\n", b"\r\n\r\n", b"\r", b" \r\n")) + head
    if rng.random() < 0.08:                                     # the lines of the header end in another way than the rest
        head = head.replace(b"\r\n", b"\n") if b"\r\n" in head else head.replace(b"\n", b"\r\n")
    return head + blank + content + (end if rng.random() < 0.9 else b"")


def plain_form(rng, hostile, marker):
    """A form as clients write one: fields and files, every part plain, lines that end in CR LF, a
    closing line. Then, half of the time, one thing that is not so: something before the first
    delimiter or after the last part, a part that is not plain before, between or after the others,
    what could be a delimiter to somebody in a field or in a file, a closing line in the middle."""
    def plain_part(n):
        roll = rng.random()
        if roll < 0.45:
            content = rng.choice(ATTACKS_SENT + (b"v", b"", b"a b", "\uac00".encode(), b"a\x00b"))
            return b'Content-Disposition: form-data; name="n%d"\r\n\r\n' % n + content + b"\r\n"
        # A file as clients name one; and, plainly written too, a name that is empty or that not every application knows.
        named = rng.choice((b'; filename="a.png"', b'; filename="a.png"', b'; filename="photo 1.png"', b"; filename=a.png", b'; filename="\xec\x82\xac\xec\xa7\x84.jpg"',
                            b"; filename=a.png; filename*=utf-8''a.png", b"; filename=a.png; filename*=utf-8''", b'; filename=""', b"; filename*=utf-8''%ED%95%9C.png",
                            b"; filename*=utf-8''", b"; filename=\"\"; filename*=utf-8''", b"; filename*=''y", b"; filename=\"a'b'\""))
        extra = rng.choice((b"", b"Content-Type: image/png\r\n", b"Content-Type: application/octet-stream\r\nContent-Length: 3\r\n", b"Content-Transfer-Encoding: base64\r\n"))
        return b'Content-Disposition: form-data; name="f%d"' % n + named + b"\r\n" + extra + b"\r\n" + rng.choice(BINARY + ATTACKS_SENT) + b"\r\n"

    pieces = [marker + b"\r\n" + plain_part(n) for n in range(rng.randint(1, 5))]
    before, after = b"", marker + b"--" + rng.choice((b"\r\n", b"\r\n", b""))
    roll = rng.random()
    if roll < 0.5:
        pass
    elif roll < 0.58:                   # before the first delimiter: something, or nothing but blanks
        before = rng.choice((b"preamble\r\n", b"x", b"\r\n", b" \t\r\n", b"\n", b"\x00\r\n", hostile(rng, 3).encode("utf-8", "replace") + b"\r\n"))
    elif roll < 0.66:                   # after the last part: something, or nothing but blanks
        after = marker + b"--\r\n" + rng.choice((b"epilogue", b"not empty\r\n", b" \t\r\n", b"\r\n", b"\n\n", b"\x00", b"x"))
    elif roll < 0.8:                    # a part that is not plain, before, between or after the others
        odd = rng.choice((b'Content-Disposition: form-data; name="q"\r\nno empty line\r\n', b'Content-Disposition: form-data; name="q"\r\n \r\nx\r\n',
                          b'no colon here\r\nContent-Disposition: form-data; name="q"\r\n\rx\r\n', b'Content-Disposition: form-data; name="q"\n\nx\n', b"",
                          b'Content-Disposition: form-data; name="q"; filename= x\r\n\r\nx\r\n', b"\r\n", b'Content-Disposition : form-data; name="q"\r\n\r\nx\r\n',
                          b'Content-Disposition: form-data; name="q"\r\n\r\n', b"x\r\n"))
        pieces.insert(rng.randint(0, len(pieces)), marker + rng.choice((b"", b"", b"", b"\x0b", b" ")) + b"\r\n" + odd)
    elif roll < 0.92:                   # what could be a delimiter to somebody, in a field or in a file; or something like it
        like = rng.choice((marker, marker, marker + b"--", b"\r" + marker + b"\r\n", marker[:-1], marker.lower() if marker.lower() != marker else marker.upper(), marker[1:], b"-" + marker))
        at = rng.randrange(len(pieces))
        pieces[at] = pieces[at][:-2] + b" " + like + b" y\r\n"
    else:                               # a closing line in the middle
        pieces.insert(rng.randint(0, len(pieces)), marker + b"--\r\n")
    return before + b"".join(pieces) + after


def multipart(rng, hostile):
    """A content type and a multipart body, and the boundary the body uses (most often the one the type names)."""
    boundary, spelled = boundary_spelling(rng)
    kind = rng.choice(MULTIPART_TYPES) if rng.random() < 0.3 else "multipart/form-data; boundary=%s"
    content_type = kind.replace("%s", spelled)
    used = boundary.encode("latin-1", "replace") if rng.random() < 0.92 else rng.choice((b"XyZ", b"other", boundary.encode("utf-8"), b""))
    if rng.random() < 0.35:
        return content_type, plain_form(rng, hostile, b"--" + used), used
    eol = rng.choice((b"\r\n", b"\r\n", b"\r\n", b"\r\n", b"\r\n", b"\n"))
    marker = b"--" + used

    def delimiter(end):
        """The line that starts a part: as it should be, or nearly."""
        if rng.random() < 0.9:
            return marker + end
        return marker + rng.choice((b" ", b"\t\t", b" \t ", b"--", b"-- \t", b" x", b"x", b"--x", b"-", b"\r", b"\x0b", b"--\r")) + end

    parts = []
    count = rng.choice((199, 200, 201, 260)) if rng.random() < 0.08 else rng.choice((0, 1, 2, 3, 3, 4, 5, 12))
    many = count > 100 and rng.random() < 0.7                   # two hundred ordinary fields, and what comes with and after the last that is taken apart
    for n in range(count):
        if many and n < count - 2:
            parts.append(marker + eol + b'Content-Disposition: form-data; name="n%d"' % n + eol + eol + b"v%d" % n + eol)
        elif many and n == count - 2:
            parts.append(marker + eol + b'Content-Disposition: form-data; name="f"; filename="a.png"' + eol + eol + rng.choice(BINARY) + eol)
        elif many:
            parts.append(marker + eol + b'Content-Disposition: form-data; name="q"' + eol + eol + rng.choice(ATTACKS_SENT) + eol)
        else:
            end = eol if rng.random() < 0.92 else rng.choice((b"\r\n", b"\n", b"\r", b"\n\r", b""))
            parts.append(delimiter(end) + part_of(rng, hostile, marker, eol, n))
    closing = rng.choice((marker + b"--" + eol, marker + b"--" + eol, marker + b"--" + eol, b"", marker + b"--", marker, marker + b"-- \t" + eol + b"epilogue\x00",
                          marker + b"--" + eol + marker + eol + b'Content-Disposition: form-data; name="late"' + eol + eol + b"x%00" + eol,
                          marker + eol + b'Content-Disposition: form-data; name="q"' + eol + eol + b"1' union select" + eol + marker + b"--" + eol))
    if parts and rng.random() < 0.05:
        parts.insert(rng.randrange(len(parts)), marker + b"--" + eol)                             # a closing line in the middle
    preamble = rng.choice((b"", b"", b"", b"", b"", b"", b"preamble" + eol, eol, b"--", b"x" + marker + eol, b"a\x00b" + eol, hostile(rng, 3).encode("utf-8", "replace") + eol,
                           b" \t" + eol, marker[:-1] + eol))
    return content_type, preamble + b"".join(parts) + closing, used


def parts(count, seed):
    """One part of a multipart body: whether it is written the plain way (``_plain``), whether that
    makes it a file (``_is_a_file``), and what the form says that has it as its only part."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    hostile = lambda rng, most: pieces_text(rng, NORMALIZE_PIECES + QUOTING, most)
    form = lambda read: [[list(field) for field in read[0]], read[1]]
    for at in range(count):
        eol = rng.choice((b"\r\n", b"\r\n", b"\r\n", b"\n"))
        part = part_of(rng, hostile, b"--XyZ", eol, at)
        if len(part) > 6000 and at % 16:
            part = part[:rng.choice((2000, 3000, 6000))]             # few long ones: each is printed in full
        plain = events._plain(part)
        said = None if plain is None else [plain[0][b"name"].hex(), *(plain[0][key].hex() if key in plain[0] else None for key in (b"filename", b"filename*")),
                                           plain[1].hex(), plain[2].hex()]
        emit(part.hex(), said, None if plain is None else events._is_a_file(plain[0]), form(events.multipart_form(b"--XyZ" + eol + part + b"--XyZ--" + eol, b"XyZ")),
             eol.hex())


def encodings(count, seed):
    """A header and a content: what the content is when decoded the way the header says (``_decoded``)."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    pieces = (b"A", b"Z", b"a", b"z", b"0", b"9", b"+", b"/", b"=", b"=", b"==", b"-", b"_", b" ", b"\r\n", b"\n", b"\r", b"\t", b"\x00", b"\xff", b"\xc3\xa9", b"!", b"%",
              b"=41", b"=4a", b"=4A", b"=4", b"=4g", b"=G0", b"=\r\n", b"=\n", b"=\r", b"= ", b"=00", b"=ff", b"=FF", b"=3D", b"=3d", b"MScg", b"YQ", b"YWJj", b"1=27 union",
              b"=\r\n=\r\n", b"===", b"=0D=0A", b"=\x00")
    for at in range(count):
        lines = [rng.choice(ENCODING_LINES + HEADER_LINES[:6]) for _ in range(rng.randint(0, 4))]
        head = rng.choice((b"\n", b"\r\n", b"\r\n", b"\r")).join(lines)
        content = encoded_content(rng) if at % 2 else b"".join(rng.choice(pieces) for _ in range(rng.randint(0, 24)))
        emit(head.hex(), content.hex(), [text.hex() for text in events._decoded(head, content)])


UNKNOWN_TYPES = ("application/octet-stream", "application/octet-stream", "application/x-ndjson", "x/y", "application/csp-report", "image/png",
                 "application/grpc", "application/grpc-web+proto", "application/msgpack", "application/cbor", "Application/GRPC", "application/x-thrift",
                 "application/pdf", "application/x-protobuf", "Application/Octet-Stream", "binary", "application/vnd.ms-excel", "audio/mpeg",
                 "\u0130mage/png", "application/x-yaml", "application/zip", "*/*", "multipart/form-data", "multipart/form-data; boundary=nothere")
MIXED_CASE_TYPES = ("Application/JSON", "APPLICATION/JSON; charset=UTF-8", "Application/X-WWW-Form-Urlencoded", "TEXT/PLAIN", "Text/Xml",
                    "APPLICATION/GRAPHQL", "application/JSON", "TEXT/\u03a3", "APPL\u0130CAT\u0130ON/JSON", "application/x-www-form-URLENCODED",
                    "Application/Vnd.Api+Json", "URLENCODED", "Json", "TEXT/", "X-WWW-FORM-URLENCODED; Json", "A\u03a3/JSON\u03a3", "\u212aml/XML")


MESSAGE_WORDS = (b"alice@example.com", b"The parcel arrived two days late and the box was open, please send a replacement.", b"id", b"name", b"comment", b"x",
                 b"ok", "\uc8fc\ubb38 \ubc88\ud638".encode(), b"https://shop.example/orders/42?tab=1", b"a" * 200, b"2026-12-12T10:00:00Z", b"", b"q=1' union select", b"report.pdf")
WRITTEN_ZEROS = (b"%00", b"%00", b"%2500", b"%252500", b"%25252500", b"&#0;", b"&#x0;", b"\\u0000", b"\\x00", b"%u0000", b"%0", b"%", b"0", b"00", b"%c0%80", b"\x00", b"\x00\x00")


def message(rng):
    """A message of a binary protocol: strings a reader could read, with length bytes, tags and zero
    bytes in between. Short strings make it mostly not text, long ones mostly text; now and then a
    zero byte is written out in it (``%00``), also across a zero byte that is there (``%0`` NUL ``0``)."""
    style = rng.randrange(5)
    out = bytearray()
    for number in range(rng.randint(1, 8)):
        word = rng.choice(MESSAGE_WORDS)
        if rng.random() < 0.12:
            word += rng.choice(WRITTEN_ZEROS) + rng.choice((b"", b"", b".php", b"\x00", b"0"))
        if style == 0:                      # protobuf: a tag, a length, the bytes; now and then a number
            out += bytes([(number + 1) << 3 | 2, len(word) & 0x7F]) + word
            if rng.random() < 0.4:
                out += bytes([(number + 9) << 3 & 0x7F, rng.choice((0, 0, 1, 42, 127))])
        elif style == 1:                    # MessagePack: a marker above 0x7f before every string, numbers with zero bytes
            out += (bytes([0xA0 | len(word)]) if len(word) < 32 else b"\xd9" + bytes([len(word) & 0xFF])) + word
            if rng.random() < 0.4:
                out += rng.choice((b"\x00", b"\xcb\x40\x29\x00\x00\x00\x00\x00\x00", b"\xcd\x00\x80", b"\xc0", b"\xc3"))
        elif style == 2:                    # CBOR
            out += (bytes([0x60 | len(word)]) if len(word) < 24 else b"\x78" + bytes([len(word) & 0xFF])) + word
            if rng.random() < 0.4:
                out += rng.choice((b"\x00", b"\xfb\x40\x29\x00\x00\x00\x00\x00\x00", b"\x19\x01\x00", b"\xf5"))
        elif style == 3:                    # strings that end in a zero byte, lengths of four bytes
            out += len(word).to_bytes(4, rng.choice(("big", "little"))) + word + b"\x00"
        else:                               # text with a zero byte here and there
            out += word + rng.choice((b"\x00", b"\x00", b" ", b"\n", b"&", b"=", b"\x00\x00\x00"))
    if rng.random() < 0.5:                  # the frame of gRPC: a flag and a length
        out[:0] = bytes([rng.choice((0, 0, 1))]) + len(out).to_bytes(4, "big")
    return bytes(out)


def sniffed(rng, hostile):
    """A body of the kind sent under a content type that says nothing: text, not text, or cut at the limit of what is looked at."""
    roll = rng.random()
    if roll < 0.06:                     # text in two or four bytes a character, with and without the mark that says so
        text = rng.choice(('<?xml version="1.0"?><a>b</a>', "id=1&file=a.php", '{"a": "b"}', "\uac00 text"))
        return rng.choice((b"", b"", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00", b"\xef\xbb\xbf", b"\xff", b"\x00\x00\xfe")) + text.encode(
            rng.choice(("utf-16-le", "utf-16-be", "utf-32-le", "utf-8", "utf-8"))) + rng.choice((b"", b"", b"%00", b"\x00"))
    if roll < 0.12:                     # a zero byte the way JSON writes it, in what begins like JSON and in what does not
        escape = b"\\" * rng.choice((0, 1, 1, 1, 2, 2, 3, 4, 5, 6, 7, 400, 401)) + rng.choice((b"u0000", b"u0000", b"u0000", b"U0000", b"u000", b"u00000", b"x00", b"u0001"))
        return (rng.choice((b"", b"", b" ", b"\t\r\n ", b"\x0b", b"\x00", b"x", b"\xef\xbb\xbf", b"\xef\xbb\xbf", b"\xef\xbb\xbf\xef\xbb\xbf \t", b" \xef\xbb\xbf", b"\xc2\xa0",
                            b"\xff\xfe", b"\xef\xbb"))
                + rng.choice((b"{", b"{", b"[", b"[{", b"(", b'"'))
                + rng.choice((b'"file": "a.php' + escape + b'.jpg"', b'"a": "' + escape + b'"', b'"a": "x' + escape + b" and " + escape + b'"', b'"a": 1', escape, b'"' + escape,
                              b'"\\\\": "' + escape + b'"'))
                + rng.choice((b"}", b"]", b"", b"}]", b"\x00}")))
    if roll < 0.24:
        return message(rng)
    if roll < 0.3:
        return hostile(rng, 10).encode("utf-8", "replace")
    if roll < 0.45:
        return json_document(rng, rng.randrange(1, 4)).encode("utf-8", "replace")
    if roll < 0.6:
        return rng.choice(BINARY) + hostile(rng, 4).encode("utf-8", "replace")
    if roll < 0.7:
        return hostile(rng, 4).encode("utf-8", "replace") + rng.choice(BINARY) + b" union select"
    if roll < 0.85:
        # A share of what text does not consist of: just under a tenth, a tenth, just over. Counted in
        # characters, of the first 2,048 bytes.
        unit = rng.choice(("a", "a", "\u00e9", "\uac00", "a=1&", " "))
        size = rng.choice((1, 2, 9, 10, 11, 19, 20, 21, 30, 100, 200, 1000, 2000, 2040, 2047, 2048, 2049, 2060, 3000))
        text = (unit * size)[:size]
        strange = max(0, len(text[:2048].encode()[:2048].decode("utf-8", "ignore")) // 10 + rng.choice((-2, -1, 0, 0, 1, 2)))
        chars = list(text)
        places = rng.sample(range(min(len(chars), 2048 // len(unit[:1].encode()))), min(strange, min(len(chars), 2048 // len(unit[:1].encode()))))
        body = bytearray()
        for at, ch in enumerate(chars):
            body += rng.choice((b"\x00", b"\x00", b"\x01", b"\x0b", b"\x0c", b"\x1f", b"\xff", b"\x80", b"\xef\xbf\xbd")) if at in places else ch.encode()
        return bytes(body) + rng.choice((b"", b"", b"", b"", b"&f=report.pdf%00.php", b"\x00", b"\xc3", b"\x7f\t\r\n"))
    # Around the 2,048 bytes that are looked at: a character on the line, a bad byte before or after it, a body that ends there.
    unit = rng.choice(("a", "\u00e9", "\uac00", "\U0001f600", "\u0301", '{"a": "'))
    body = bytearray(rng.choice((b"", b"a", b"ab", b"abc", b"{")) + (unit * 2200).encode())
    del body[rng.choice((2040, 2045, 2046, 2047, 2048, 2049, 2050, 2051, 2100, 5000, 5000)):]
    for _ in range(rng.choice((0, 0, 1, 1, 2))):
        at = rng.choice((0, 1, 100, 2040, 2043, 2044, 2045, 2046, 2047, 2048, 2049, 2052, 3000))
        if at < len(body):
            body[at] = rng.choice((0x00, 0xFF, 0x80, 0xC3, 0xE2, 0xF0, 0x41))
    return bytes(body)


def bodies(count, seed):
    from dynamic_immunity import events
    rng = random.Random(seed)
    hostile = lambda rng, most: pieces_text(rng, NORMALIZE_PIECES + QUOTING, most)
    form = lambda read: [[list(field) for field in read[0]], read[1]]
    for at in range(count):
        if at % 4:
            content_type, body, used = multipart(rng, hostile)
        else:
            content_type, body, used = rng.choice(UNKNOWN_TYPES + MIXED_CASE_TYPES + MULTIPART_TYPES).replace("%s", boundary_spelling(rng)[1]), sniffed(rng, hostile), b"XyZ"
        if len(body) > 6000 and at % 16:
            body = body[:rng.choice((2000, 2048, 3000, 6000))]      # few long ones: each is printed in full
        named = events.boundary_of(content_type)
        emit(content_type, named.hex(), body.hex(), used.hex(), [part.hex() for part in events.multipart_parts(body, used)] if used else None,
             form(events.multipart_form(body, used)) if used else None,
             form(events.multipart_form(body[:events.INSPECTED_BYTES], named)) if named else None)


NULL_TYPES = (None, None, "", "text/plain", "application/json", "application/x-www-form-urlencoded", "application/xml", "text/xml; charset=utf-8", "application/graphql",
              "Text/Plain", "APPLICATION/JSON", "application/vnd.api+json", "application/x-ndjson", "json", "text/", "application/grpc", "application/grpc-web+proto",
              "application/x-protobuf", "application/msgpack", "application/cbor", "application/octet-stream", "application/octet-stream", "x/y", "image/png", "text",
              "application/grpc+json", "application/grpc-web+json", "application/connect+json", "application/connect+proto", " application/grpc+json", "\tapplication/connect+json ;x",
              "Application/GRPC+JSON", "application/connect", "application/connectjson", "application/json; x=application/grpc", "x/application/grpc+json",
              "application/grpc; x=text/plain", "application/json; charset=utf-16", "text/xml; charset=UTF-16LE", "application/json; charset=utf-32", "text/plain; charset=ucs-2",
              "text/plain; charset=UCS-4", "text/plain; charset=utf-8", "text/plain; x=utf16", "application/json;charset=UTF-16", "TEXT/\u03a3", "\u212aml/XML",
              "multipart/form-data; boundary=XyZ", "multipart/form-data; boundary=XyZ", "multipart/form-data", "application/grpc; x=multipart/form-data; boundary=XyZ",
              "text/plain; x=multipart/form-data; boundary=XyZ", "multipart/form-data; boundary=XyZ; charset=utf-16")
CONTENT_ENCODINGS = (None,) * 24 + ("", "identity", "Identity", " IDENTITY\t", "gzip", "gzip", "br", "deflate", "identity, gzip", "x-gzip", "zstd",
                     "\u0130dentity", "identity\u00a0", "\tidentity ", "none", "IDENT\u0130TY")


def nulls(count, seed):
    """``has_null`` of a request with this content type, this Content-Encoding and this body: what is
    looked at for a zero byte depends on what the body is called and on whether it is sent as it is."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    hostile = lambda rng, most: pieces_text(rng, NORMALIZE_PIECES + QUOTING, most)
    for at in range(count):
        content_type = rng.choice(NULL_TYPES)
        encoding = rng.choice(CONTENT_ENCODINGS)
        roll = rng.random()
        if roll < 0.3:
            body = message(rng)
        elif roll < 0.55:
            body = sniffed(rng, hostile)
        elif roll < 0.68:
            body = multipart(rng, hostile)[1]
            body = body if len(body) < 3000 else body[:rng.choice((300, 3000))]
            if rng.random() < 0.6:
                content_type = "multipart/form-data; boundary=XyZ"
        elif roll < 0.85:                   # text of a length around the 4,096 characters that are looked at, zero bytes before, in and after them
            unit = rng.choice(("a", "a", "\u00e9", "\uac00", "a=1&"))
            text = (unit * 4200)[:rng.choice((10, 100, 2000, 4084, 4085, 4089, 4090, 4091, 4093, 4094, 4095, 4096, 4097, 4100))]
            body = (rng.choice((b"", b"", b"{", b" [", b"\n{")) + b"\x00" * rng.choice((0, 0, 1, 3, 100, 400)) + text.encode() + rng.choice(WRITTEN_ZEROS)
                    + rng.choice((b"", b".php", b"\x00")))
        else:                               # short texts with stray bytes in front, and a zero byte written out or not
            letters = rng.choice((5, 8, 9, 10, 11, 18, 19, 20, 21, 28, 29, 30, 31, 40))
            body = bytearray(b"a" * letters)
            for _ in range(rng.choice((0, 1, 1, 2, 3, 4))):
                body.insert(rng.randrange(len(body) + 1), rng.choice((0x00, 0x00, 0x01, 0xFF)))
            body = bytes(body) + rng.choice((b"", b"", b"%00", b"%2500", b"\x00", b"%0\x000", b"\\u0000"))
        headers = {} if content_type is None else {"Content-Type": content_type}
        if encoding is not None:
            headers["Content-Encoding"] = encoding
        emit(content_type, encoding, body.hex(), events.http_event("POST", "/x", headers, body, "203.0.113.7").view["has_null"])


DISPOSITION_PIECES = (b"Content-Disposition:", b"content-disposition: ", b"CONTENT-DISPOSITION:", b"Content-Disposition :", b"form-data", b"; ", b";", b";",
                      b"name", b"NAME", b"filename", b"FileName*", b"x", b"=", b"=", b" = ", b'"', b'"', b'"', b'\\"', b"\\", b"\\\\", b"a", b"q r", b"a.php",
                      b"\n", b"\r\n", b" ", b"\t", b"\x0b", b"\x0c", b"\xc2\xa0", b"\xff", b"\x00", b"'", b"utf-8''", b"%22", b'name="', b'; filename="',
                      b'x="\\"; filename="a"', b'name="a;b\\"c"', b"filename", b"filename", b"; filename", b"filename=", b'filename=""', b"filename*=", b"file name",
                      b"filename=x", b"filename= ", b"filename=\t;", b"; filename=a.php", b'FILENAME="a"', b"filename =", b"filename=\x0b", b"filename=;",
                      b"a" * 300, b";" * 300, b'"' + b"a" * 2040, b"Content-Disposition: form-data; name=n; filename=f\n", b"Content-Disposition: form-data; name=n\r\n")


def dispositions(count, seed):
    """Header blocks of a part, read the forgiving way: ``_disposition``, ``_parameters`` and ``_unquoted``."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    for at in range(count):
        head = b"".join(rng.choice(DISPOSITION_PIECES) for _ in range(rng.randint(0, 14)))
        if at % 2:
            head = rng.choice((b"Content-Disposition: form-data", b"Content-Type: x\r\ncontent-disposition:", b" \tCONTENT-DISPOSITION:attachment")) + head
        name, filenames = events._disposition(head)
        emit(head.hex(), None if name is None else name.hex(), [filename.hex() for filename in filenames],
             [parameter.hex() for parameter in events._parameters(head)], events._unquoted(b'"' + head).hex())


CREDENTIAL_NAMES = ("password", "password", "Password", "PASSWORD", "pass%77ord", "user[password]", "password[]", "api_key", "apiKey", "API_KEY", "access_token", "csrf_token",
                    "authenticity_token", "secret", "client_secret", "Authorization", "credential_id", "token", "token", "token[]", "token[3]", "tok%65n", "to\u212aen",
                    "\uff54\uff4f\uff4b\uff45\uff4e", "pass+word", "passw", "token+", "+token", "reset_token", "x-secret-y", "apikey", "passwd", "TOKEN", "\u0130token", "token\u00e9",
                    "pass%2577ord", "api%5Fkey", "to&#107;en", "secret%00", "PASSWD[]", "my.token.value", "tok%2565n", "tok%252565n", "tok%25252565n", "pass%E2%80%8Bword",
                    "PASS%57ORD", "pass%00word", "pass/**/word", "to\u0301ken", "x" * 123 + "token", "x" * 124 + "token", "x" * 125 + "token", "x" * 130 + "token", "%74oken[]",
                    "TOKEN\u0130", "\uff30\uff21\uff33\uff33\uff37\uff2f\uff32\uff24", "pass%C2%ADword", "pa%73sword%20", "to%EF%BD%8Ben", "&#x74;oken",
                    # around and beyond the 128 characters a name is cut to among the parameters: the word at, across and after the cut
                    "x" * 122 + "token", "x" * 126 + "token", "x" * 127 + "token", "x" * 128 + "token", "x" * 129 + "token", "x" * 300 + "password", "token" + "x" * 300,
                    "x" * 124 + "tok%2565n", "x" * 120 + "tok%2565n", "x" * 124 + "\uff54\uff4f\uff4b\uff45\uff4e", "x" * 122 + "tok%65n[]", "x" * 127 + "[token]",
                    "x" * 126 + "to&#107;en", "X" * 124 + "TOKEN", "x" * 120 + "pass%E2%80%8Bword", "x" * 124 + "pass%57ord", "x" * 16381 + "token", "\u00e9" * 124 + "token",
                    "x" * 125 + "+token", "x" * 124 + "to%6ben[3]")
ORDINARY_NAMES = ("q", "id", "page", "next", "user", "username", "name", "tab", "sort", "", " ", "a[]", "k%65y", "pass", "word", "tok", "en")
ATTACK_VALUES = ("1'+union+select+password+from+users--", "../../../etc/passwd", "'+or+1=1--", "x%00.php", "${jndi:ldap://203.0.113.1/a}", "%3Cscript%3Ealert(1)%3C/script%3E",
                 "1;select+pg_sleep(5)", "..%2f..%2fetc%2fpasswd", "un/**/ion+sel/**/ect", "{{7*7}}", "http://169.254.169.254/latest/meta-data/")
TOKEN_VALUES = ("P%40ss+w0rd%21", "9f8e7d6c5b4a39281706", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "aGVsbG8rd29ybGQvPT0%3D", "", "hunter2", "<redacted>", "%3Credacted%3E",
                "%3CREDACTED%3E", "a%26b", "x" * 300, "\uac00\u00e9", "1", "true", "s3cr3t+Value", "+spaced++out+", "&lt;redacted&gt;")
SCHEMES = ("ws://", "WSS://", "h2c+x-1.0://", "file://", "x://", "a.b-c+d://", "ftp://", "HTTP://", "https://", "1x://", "x_y://", "\u00e9x://", "://", "ws:/", "a+b:", "X-1.0+z://",
           " ws://", "ws\t://", "w\u212a://", "data:", "javascript://", "//")


def credential_pair(rng, hostile):
    name = rng.choice(CREDENTIAL_NAMES) if rng.random() < 0.55 else rng.choice(ORDINARY_NAMES)
    roll = rng.random()
    value = rng.choice(ATTACK_VALUES) if roll < 0.3 else rng.choice(TOKEN_VALUES) if roll < 0.8 else hostile(rng, 3)
    return name, value


def credential_request(rng, hostile):
    """A request with parameters that are named like credentials, in several spellings, with attacks
    and with ordinary tokens for values: in the query, in a form, in JSON, in the fields of a
    multipart form, or in two of these places. (target, content type or None, body)"""
    pairs = lambda most: [credential_pair(rng, hostile) for _ in range(rng.randint(1, most))]
    written = lambda pairs: rng.choice(("&", "&", "&", "&&", ";")).join(name + rng.choice(("=", "=", "=", "", "==")) + value for name, value in pairs)
    path = rng.choice(("/login", "/search", "/api/items", "/files", "/a/b/", "/", "/Reset", "/callback"))
    target = path + ("?" + written(pairs(4)) if rng.random() < 0.6 else "")
    if rng.random() < 0.05:
        target = rng.choice(SCHEMES) + "shop.example" + target
    roll = rng.random()
    if roll < 0.3:
        return target, None, b""
    if roll < 0.55:
        return target, rng.choice(("application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8", "Application/X-WWW-Form-Urlencoded")), written(
            pairs(5)).encode("utf-8", "replace")
    if roll < 0.8:
        members = {}
        for name, value in pairs(5):
            members[name] = rng.choice((value, value, value, rng.randrange(10 ** 6), True, None, 1.5, [value], {"token": value}))
        text = json.dumps(members, ensure_ascii=rng.random() < 0.5)
        return target, rng.choice(("application/json", "application/json; charset=utf-8", "text/plain", "application/vnd.api+json", None)), text.encode("utf-8", "replace")
    body = b""
    for name, value in pairs(4):
        extra = b"" if rng.random() < 0.85 else rng.choice((b'; filename="a.txt"', b"; filename=", b'; x="y"'))
        body += b'--XyZ\r\nContent-Disposition: form-data; name="' + name.encode("utf-8", "replace") + b'"' + extra + b"\r\n\r\n" + value.encode("utf-8", "replace") + b"\r\n"
    return target, "multipart/form-data; boundary=XyZ", body + b"--XyZ--\r\n"


def kept(count, seed):
    """Requests with parameters that are named like credentials: what rules see of the query, the
    target and the parameters, what is kept in their place (``_kept``), and the view as it is written
    down (``stored_view``, and the text an event is stored as)."""
    from dynamic_immunity import events
    from dynamic_immunity.engine import Engine
    rng = random.Random(seed)
    hostile = lambda rng, most: pieces_text(rng, NORMALIZE_PIECES + QUOTING, most)
    for at in range(count):
        target, content_type, body = credential_request(rng, hostile)
        headers = {} if content_type is None else {"Content-Type": content_type}
        event = events.http_event("POST", target, headers, body, "203.0.113.7")
        view = event.view
        stored = events.stored_view(view)
        emit(target, content_type, body.hex(), view["query"], view["target"], view["args"], view.get("_kept"), json.dumps(stored, ensure_ascii=False),
             Engine._payload(("server", "http.request", event.principals, stored)))


def targets(count, seed):
    """Absolute targets with authorities around the 255 characters a host may have: ``split_target``."""
    from dynamic_immunity import events
    rng = random.Random(seed)
    for _ in range(count):
        scheme = rng.choice(("http://", "http://", "https://", "HTTP://", "hTTps://", "http:/", "//", "", "http://u@", "ftp://", "http://[", "https://x/") + SCHEMES
                            + ("ws://u@", "x://[", "ws://x/", "a.b-c+d://[::1]:1", "x" * 300 + "://", "x://x://"))
        length = rng.choice((0, 1, 200, 254, 255, 256, 257, 300, 1000, 5000))
        roll = rng.random()
        if roll < 0.25:
            authority = "a" * length
        elif roll < 0.5:
            authority = "".join(rng.choice(("\u00e9", "\uac00", "\U0001f600", "\u0301")) if n == length // 2 else "a" for n in range(length))
        elif roll < 0.7:
            authority = (rng.choice(("\u00e9", "\u0301\u0316", "\uff0f", "\uac00.", "\u00e9:")) * length)[:length]
        else:
            authority = "".join(rng.choice(("a", "a", ".", ":", "@", "[", "]", "%", "-", "\u00e9", "\u0301", "\t", " ", "\uff1a")) for _ in range(length))
        rest = rng.choice(("", "/", "/x?y=1", "?q", "/a//b", "#f", "/x#f?g", "?a/b", "\\x", "/" + "\u00e9" * 300, "?" + "\u00e9" * 300, "//x",
                           "/http://" + "\u00e9" * 300, "#" + "\u00e9" * 300))
        target = scheme + authority + rest
        emit(target, list(events.split_target(target)))


REDACT_PIECES = ('"', '"', '"', '\\"', "\\", "\\\\", ":", ":", ": ", " : ", ",", ", ", "{", "}", "[", "]", "&", "&", "=", "=", " ", "password", "token",
                 "api_key", "secret", "passwd", "credential", "authorization", "apikey", "user", "name", "x", "1", "12345", "true", "null",
                 '"password"', '"password":', '"token": "', '"x": ', '"secret":[', '"credentials": {', "a b", "\u00e9", "\uac00", "\\\u00e9", "\\\uac00",
                 "\U0001f600", "\\\U0001f600", '"}', '"]', '{"', '["', "password=", "token=abc", "&password=", "<redacted>", "\n", "\t", "'", "\x00",
                 ">", "<", "</", "<password>", "</password>", "csrf", "xsrf", "authenticity", "_token", "_", "-", ".", "csrfmiddlewaretoken=", "x-csrf-token",
                 "authenticity_token=", "_token=", "(", ")", "password: ", "TOKEN", "Password", "passwor", "tokens", "secrets", "apikeys", "pass", "word")
REDACT_NAMES = ("password", "user_password", "token", "api_key", "secret", "user", "q", "note", "credentials", "authorization", "pass\\\"word", "na me",
                "x", "p\u00e4ssword", "\uac00token", "", "csrfmiddlewaretoken", "authenticity_token", "_token", "csrf_token", "x-xsrf-token", "my_token",
                "user[password]", "user[api_key][]", "password confirmation", "apikey", "passwd", "client_credential", "secret.key", "TOKEN", "a_token_b")
FORGERY_NAMES = ("csrfmiddlewaretoken", "csrf_token", "authenticity_token", "_token", "x-csrf-token", "xsrf-token", "__requestverificationtoken", "csrftoken",
                 "form[_token]", "anti_csrf_secret")


def redact_value(rng, depth=0):
    roll = rng.random()
    if roll < 0.35:
        return '"' + pieces_text(rng, ("a", "b c", '\\"', "\\\\", "\\", "\\\u00e9", "\\\U0001f600", "\u00e9", "}", "]", "{", ",", ":", "password", " ", "\\n", "token=", "secret:"), 5) + '"'
    if roll < 0.55:
        return rng.choice(("1", "12345", "-1.5e3", "true", "false", "null", "0", "tok en", "a,b", "x}y", ""))
    if roll < 0.75 or depth > 2:
        return rng.choice(("{}", "[]", '{"a": 1}', '["x", "}"]', '{"pass": ["x", "}"]}', "[[", "{{", '{"'))
    if roll < 0.9:
        return "[" + ", ".join(redact_value(rng, depth + 1) for _ in range(rng.randint(0, 3))) + "]"
    return "{" + ", ".join('"%s": %s' % (rng.choice(REDACT_NAMES), redact_value(rng, depth + 1)) for _ in range(rng.randint(0, 3))) + "}"


def redact_text(rng, kind):
    """A body as it is kept: a form, JSON, XML, a GraphQL document, with credentials and the names of anti-forgery tokens in it."""
    kind %= 11
    name = lambda: rng.choice(REDACT_NAMES)
    word = lambda: rng.choice(("v", "hunter2", "", "a b", '"x"', '{"token": 1}', "\u00e9", "the token, the secret", "my secret recipe: salt", "reset password>", "x=y"))
    if kind == 0:
        return pieces_text(rng, REDACT_PIECES, 14)
    if kind == 1:
        return "&".join(name() + rng.choice(("=", "=", "", "==", " = ", ": ")) + word() for _ in range(rng.randint(0, 5)))
    if kind == 2:
        return "{" + rng.choice((", ", ",", " , ")).join('"%s"%s%s' % (name(), rng.choice((": ", ":", " : ", "  :  ", " ", "")), redact_value(rng))
                                                      for _ in range(rng.randint(0, 5))) + "}"
    if kind == 3:           # the same, cut where it falls, as a body kept at 4,096 characters is, or damaged
        text = redact_text(rng, 2)
        cut = rng.randrange(len(text) + 1)
        return text[:cut] if rng.random() < 0.6 else text[:cut] + rng.choice(REDACT_PIECES) + text[cut + rng.randint(0, 2):]
    if kind == 4:           # XML
        tag = lambda: rng.choice(("user", "password", "token", "ns:password", 'password type="text"', "secret ", "note", "apikey", "csrf_token", "Password"))
        return "<login>" + "".join("<%s>%s</%s>" % (tag(), word(), tag().split(" ")[0]) for _ in range(rng.randint(0, 4))) + rng.choice(("</login>", "", "<password/>", "<token"))
    if kind == 5:           # GraphQL, bare and inside JSON
        arguments = ", ".join("%s%s%s" % (rng.choice(("user", "password", "token", "input", "apiKey", "secret", "csrfToken")), rng.choice((": ", ":", " : ", " = ")),
                                         rng.choice(('"hunter2"', "$password", "{password: \\\"x\\\"}", "5"))) for _ in range(rng.randint(0, 4)))
        document = "mutation { login(%s) { id token } }" % arguments
        return document if rng.random() < 0.5 else '{"query": "%s", "variables": {"%s": "x"}}' % (document.replace('"', '\\"'), name())
    if kind == 6:           # the names of anti-forgery tokens, a few or more than are passed over
        count = rng.choice((0, 1, 2, 3, 63, 64, 65, 70))
        names = FORGERY_NAMES if count < 60 else FORGERY_NAMES[:2] + FORGERY_NAMES[4:6]     # many of them: only such as are passed over
        pairs = ["%s%s=%s" % (rng.choice(names), rng.choice(("", "", str(n), "[]")), rng.choice(("v", "abc", ""))) for n in range(count)]
        if count < 60 or rng.random() < 0.3:
            pairs.insert(rng.randint(0, len(pairs)), name() + "=" + word())
        if rng.random() < 0.5:
            pairs.append(name() + rng.choice(("=", ": ", ">")) + "late")
        return rng.choice(("&", "&", ", ", " ")).join(pairs)
    if kind in (8, 9):      # elements: with and without attributes, their ends, tags that are long, names that are no credential's
        tags = ("password", "password", "token", "user", "user_password", "apikey", "secret-key", "ns:password", "wsse:password", "csrf_token", "_token",
                "ns1:password", "m:token", "soap:apikey", "a:b:password", ":password", " :password", "ns:csrf_token", "ns:_token", "a" * 63 + ":password", "a" * 64 + ":token",
                "a" * 65 + ":token", "\u00e9:password", "ns:user_password", "x.y:secret", "ns:\u00e9token",
                "x-xsrf-token", "authenticity_token", "note", "a.credential", "Password", "p\u00e4ssword", "\u00e9token", "tokens", "passwd[]", "[token]", "")
        attributes = ("", "", "", ' type="text"', " a", ' xsi:type="xsd:string"', " password='x'", ' token="t" id="1"', "/", " /", ' a="b>c"', "\u00e9", " \u00e9=\uac00",
                      " a" * 250, " a" * 255, " a" * 256, " a" * 300, " " + "\u00e9" * 509, " " + "\u00e9" * 510, " " + "\u00e9" * 511, " " + "\u00e9" * 600, " " + "\U0001f600" * 510,
                      "a" * 60, "a" * 64, "a" * 65, " " * 511, " " * 512)
        if kind == 9 and rng.random() < 0.5:        # many names of anti-forgery tokens, as elements, then a credential
            count = rng.choice((1, 3, 62, 63, 64, 65, 66, 70))
            forged = rng.choice(("csrf%d_token", "xsrf-token%d", "authenticity%d_token", "csrf%dsecret"))
            text = "".join("<%s%s>v%s" % (forged % n, rng.choice(("", "", " a")), rng.choice(("", "</%s>" % (forged % n)))) for n in range(count))
            return text + rng.choice(("<password>late</password>", "<q>late</q>", "token=late", "</token>late", '<password a="1">late', "<_token>x</_token><token>y", ""))
        out = [rng.choice(("", "", "<", "<?xml version=\"1.0\"?>", "<login>", "\u00e9", "a", "</", "/", "<<", "< ", "<\n"))]
        for _ in range(rng.randint(0, 5)):
            tag = rng.choice(tags)
            before = rng.choice(("", "", "", "x", "a" * 56, "a" * 57, "a" * 63, "a" * 64, "a" * 65, "user.", "-"))
            roll = rng.random()
            if roll < 0.55:
                out.append("<%s%s%s>%s</%s>" % (before, tag, rng.choice(attributes), word(), tag))
            elif roll < 0.7:
                out.append("</%s%s>%s" % (before, tag, rng.choice(("", "=1", ": x", ">", "x"))))
            elif roll < 0.8:
                out.append("<%s%s%s" % (before, tag, rng.choice(attributes)))                    # a tag that does not end
            elif roll < 0.9:
                out.append("%s%s%s%s" % (rng.choice(("<", "</", "< ", "<!--", "<![CDATA[", "&lt;")), tag, rng.choice(("=", ":", ">", " ", "")), word()))
            else:
                out.append("%s=%s&" % (tag, word()))
        text = "".join(out)
        return text if rng.random() < 0.85 else text[:rng.randrange(len(text) + 1)]
    if kind == 7:           # a name, then a quotation mark or none, blanks or none, and what gives it a value, or something else
        secret = rng.choice(("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential", "csrftoken", "_token"))
        return (rng.choice(("", "", "user=alice&", '{"user": "alice", "', "<login><", "title=my ", "'")) + rng.choice(("", "", "user_", "x-", "new[", "a.")) + secret
                + rng.choice(("", "", "", "s", "_confirmation", "[]", " confirmation", " recipe", "]", " again and again", "  twice", ", please", " a" * 30, " a" * 31, " a" * 32,
                              " (again)", "(s)", " ((x)) ", " ) (", " [again]", " {again}", "()", " (a)" * 15, " (a)" * 16, "(",
                              " " * 62, " " * 63, " " * 64, " and \u00e9", " a\"b", " (again)")) + rng.choice(("", "", '"', '"', "'", "'", '""', "'\"", "\"'"))
                + " " * rng.choice((0, 0, 0, 1, 1, 2, 5)) + rng.choice(("=", "=", ":", ":", ">", ">", "", "\t=", ";", "\u00a0=")) + rng.choice(("", "", " ", "  "))
                + word() + rng.choice(("", "", "&password=late", '", "token" : "late"')))
    # (kind 10) names that go on for about 64 characters before or after the word that makes them a credential's
    before = rng.choice(("x", "_", "a.", "[", "csrf", "\u00e9", " ", "a b", "X")) * rng.choice((1, 20, 60, 63, 64, 65, 66, 100))
    after = rng.choice(("x", "_", "[]", "x", "_", "\u00e9", ",", "X", "")) * rng.choice((0, 0, 1, 20, 60, 61, 62, 63, 64, 65, 66, 100))
    quote = rng.choice(("", "", '"', "'", '""', "'\"", '" "', "\u201d"))
    blanks = " " * rng.choice((0, 0, 1, 2, 3, 60, 63, 64, 65)) if rng.random() < 0.8 else rng.choice(("\t", " \t", "\u00a0", " x"))
    secret = rng.choice(("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential", "csrftoken", "passw", "tokentoken"))
    return (rng.choice(("", "a=1&", "\u00e9=1&")) + before[:rng.choice((len(before), 63, 64, 65))] + secret + after + quote + blanks
            + rng.choice(("=", "=", ":", ":", ">", ">", "", ";", "= ", "=>", ": ")) + word() + rng.choice(("", "&password=late", "&token: late")))


def redact(count, seed):
    from dynamic_immunity import events
    rng = random.Random(seed)
    for at in range(count):
        text = redact_text(rng, at)
        emit(text, events.redact_body(text))


def marks(count, seed):
    """``cap_marks``, and ``norm_text`` and ``norm_path`` on the same text: every character of the list at the limit, then mixtures."""
    from dynamic_immunity import normalize as n
    rng = random.Random(seed)
    ranges = [[int(end, 16) for end in (item.split("-") * 2)[:2]] for item in n._MARKS.split(",")]
    members = [chr(code) for first, last in ranges for code in range(first, last + 1)]

    def show(text):
        emit(text, n.cap_marks(text), n.norm_text(text), list(n.norm_path(text)))

    for first, last in ranges:                              # the edges of every range, and what stands next to them
        for code in sorted({first - 1, first, first + 1, last - 1, last, last + 1}):
            for length in (29, 30, 31, 32, 61):
                show("a" + chr(code) * length + "b")
    for before, member in zip(members[-1:] + members, members):            # every member, alone and with another
        show("x" + member * (n.MAX_MARKS + 1))
        show(member * 15 + before * 16 + "/" + (before + member) * 20)
        show("/%s?" % quote(member * 31) + "&#%d;" % ord(member) * 31 + "&#x%x;" % ord(member) * 31)
    for starter in "\u0f73\u0f75\u0f81\uff9e\uff9f":                     # in the list although they are starters
        for length in (1, 29, 30, 31, 40, 3000):
            show(starter * length)
            show("\u30ab" + starter * length + "\u0301" * 5 + "\u0f71" * 30)
    for length in (1000, 5000, 16383, 16384, 16385, 20000, 60000):
        show("a" + "\u0301\u0316" * (length // 2))
        show("/" + "\u0301" * length + "/x")
        show("".join(rng.choices(members, k=length)))
        show("%CC%81%CC%96" * (length // 12))
    separators = ("", "", "a", "/", " ", "\u200b", "\u00e9", "\uac00", "\x00", "e", "%", "&", "\\", "..", "\u3099", "\u30ab", "+", "\U000e0041", "\u0300",
                  "\u0344", "\ufb2c", "\u1100\u1161", "\u00a0", "\ufe00", "\u034f")
    for _ in range(count):
        pieces = []
        for _ in range(rng.randint(1, 5)):
            length = rng.choice((0, 1, 5, 28, 29, 30, 31, 32, 33, 45, 60, 61, 62, 90, 300))
            chosen = rng.choices(members, k=length) if rng.random() < 0.6 else [rng.choice(members)] * length
            roll = rng.random()
            if roll < 0.55:
                run = "".join(chosen)
            elif roll < 0.7:
                run = quote("".join(chosen))
            elif roll < 0.8:
                run = "".join("&#%d;" % ord(ch) for ch in chosen)
            elif roll < 0.85:
                run = "".join("&#x%X" % ord(ch) for ch in chosen)
            elif roll < 0.9:
                run = quote(quote("".join(chosen)))
            else:
                run = "".join(rng.choice((ch, quote(ch), "&#%d;" % ord(ch))) for ch in chosen)
            pieces += [run, rng.choice(separators)]
        show("".join(pieces))


def everychar(count, seed):
    from dynamic_immunity import events, normalize as n
    for c in scalars():
        ch = chr(c)
        emit(c, n.norm_text("A" + ch + "\u03a3"), n.norm_text(quote(ch, safe="")), list(n.norm_path(ch + "/" + ch)), n.path_template("/" + ch + "/" + ch * 2),
             events.request_args("a[" + ch + "]=" + ch, "", ""), n.has_null(ch), n.cap_marks("a" + ch * (n.MAX_MARKS + 1)))


KINDS = {"everychar": everychar, "marks": marks, "bodies": bodies, "nulls": nulls, "boundaries": boundaries, "parts": parts, "encodings": encodings, "kept": kept, "dispositions": dispositions, "targets": targets, "redact": redact, "codepoints": codepoints, "charrefs": charrefs, "utf8": utf8, "strings": strings, "quoting": quoting, "entities": entities, "urls": urls,
         "paths": paths, "json": json_texts, "floats": floats, "dumps": dumps, "hashes": hashes, "normalize": normalize}


def main(argv):
    if not argv or argv[0] not in KINDS:
        print(__doc__, file=sys.stderr)
        return 2
    count = int(argv[1]) if len(argv) > 1 else 100000
    seed = int(argv[2]) if len(argv) > 2 else 20261212
    sys.stdout.reconfigure(encoding="ascii", newline="\n")
    KINDS[argv[0]](count, seed)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
