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
                 path segment, and as the index of a parameter name (needs PYTHONPATH=src)

The random ones take a count and a seed and are the same lines for the same two numbers.
"""

from __future__ import annotations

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
from urllib.parse import parse_qsl, unquote, urlsplit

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


def everychar(count, seed):
    from urllib.parse import quote
    from dynamic_immunity import events, normalize as n
    for c in scalars():
        ch = chr(c)
        emit(c, n.norm_text("A" + ch + "\u03a3"), n.norm_text(quote(ch, safe="")), list(n.norm_path(ch + "/" + ch)), n.path_template("/" + ch + "/" + ch * 2),
             events.request_args("a[" + ch + "]=" + ch, "", ""), n.has_null(ch))


KINDS = {"everychar": everychar, "codepoints": codepoints, "charrefs": charrefs, "utf8": utf8, "strings": strings, "quoting": quoting, "entities": entities, "urls": urls,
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
