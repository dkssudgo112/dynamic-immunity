#!/usr/bin/env python3
"""Write ``edge/src/py/tables.rs``: what the Rust reader has to know about Unicode and HTML to read a
request exactly as the Python engine does.

Everything in the tables is asked of the running interpreter, which must be the reference one
(Python 3.14, Unicode 16.0.0); nothing is taken from the Unicode data files or from memory:

* ``str.lower()`` and ``str.upper()`` of every code point, and the two properties CPython's final-sigma
  rule looks at (found by lower-casing a sigma next to the code point);
* ``str.isspace()`` (which is also ``\\s`` and what ``str.strip()`` removes), ``str.isdigit()``, ``\\d``;
* ``unicodedata.combining``, the full compatibility decomposition, and the pairs NFC composes;
* ``html.entities.html5`` and the two tables of ``html.unescape`` for numeric references.

One table is not Unicode's but the engine's: ``normalize._MARKS``, the characters of which
``cap_marks`` lets no more than ``MAX_MARKS`` stand in a row. It is read from the Python source.

    python3.14 edge/tools/gen_tables.py            # write the file
    python3.14 edge/tools/gen_tables.py --check    # exit 1 if the committed file is not what it would write

The output depends on the interpreter's Unicode version and ``html`` tables only, not on its patch release.
"""

from __future__ import annotations

import html
import html.entities
import re
import sys
import unicodedata
from pathlib import Path

PYTHON = (3, 14)
UNICODE = "16.0.0"
TARGET = Path(__file__).resolve().parents[1] / "src" / "py" / "tables.rs"
SOURCE = Path(__file__).resolve().parents[2] / "src"         # the Python engine, for its own list of marks

LAST = 0x10FFFF
SIGMA = 0x3A3
S_BASE, L_BASE, V_BASE, T_BASE = 0xAC00, 0x1100, 0x1161, 0x11A7
L_COUNT, V_COUNT, T_COUNT = 19, 21, 28
S_COUNT = L_COUNT * V_COUNT * T_COUNT

# One bit for each thing the reader asks of a code point.
SPACE, DIGIT, DECIMAL, CASE_IGNORABLE, CASED, LOWERS, DECOMPOSES, NFKC_ACTIVE = (1 << bit for bit in range(8))


def scalars():
    """Every code point a Rust ``char`` can hold: all but the surrogates."""
    yield from range(0, 0xD800)
    yield from range(0xE000, LAST + 1)


def is_syllable(code: int) -> bool:
    return S_BASE <= code < S_BASE + S_COUNT


def sigma_properties(code: int) -> tuple[bool, bool]:
    """(case-ignorable, cased) as CPython's ``handle_capital_sigma`` sees the code point.

    The rule skips case-ignorable characters on both sides of a sigma and then asks whether the next
    one is cased, so ``cased`` is only ever asked of a character that is not case-ignorable; that is
    the bit recorded here.
    """
    ch = chr(code)
    final = "\u03c2"
    after_ignorable_or_uncased = ("a\u03a3" + ch).lower()[1] == final          # ignorable, or not cased
    after_not_ignorable_uncased = ("a\u03a3" + ch + "a").lower()[1] == final   # not ignorable and not cased
    ignorable = after_ignorable_or_uncased and not after_not_ignorable_uncased
    cased = (ch + "\u03a3").lower()[-1] == final                               # not ignorable and cased
    assert not (ignorable and cased), hex(code)
    assert (("a" + ch + "\u03a3").lower()[-1] == final) == (ignorable or cased), hex(code)
    return ignorable, cased


def collect():
    assert sys.version_info[:2] == PYTHON and unicodedata.unidata_version == UNICODE, (
        f"the tables are those of Python {PYTHON[0]}.{PYTHON[1]} with Unicode {UNICODE}; "
        f"this is Python {sys.version.split()[0]} with Unicode {unicodedata.unidata_version}")
    flags = [0] * (LAST + 1)
    combining = [0] * (LAST + 1)
    lower_one, lower_many, upper_one, upper_many, decompositions = [], [], [], [], []
    space = re.compile(r"\s")
    decimal = re.compile(r"\d")

    for code in scalars():
        ch = chr(code)
        bits = 0
        if ch.isspace():
            bits |= SPACE
        assert ch.isspace() == bool(space.match(ch)) == (ch.strip() == "") == ((ch + "a" + ch).strip() == "a"), hex(code)
        if ch.isdigit():
            bits |= DIGIT
        if decimal.match(ch):
            bits |= DECIMAL
        assert ch.isdecimal() == bool(decimal.match(ch)), hex(code)
        ignorable, cased = sigma_properties(code)
        bits |= CASE_IGNORABLE * ignorable | CASED * cased

        lowered, raised = ch.lower(), ch.upper()
        if code != SIGMA:
            # Only the sigma is lower-cased by its neighbours; everything else one code point at a time.
            assert ("a" + ch + ch + "a.").lower() == "a" + lowered * 2 + "a.", hex(code)
        assert ("a" + ch + ch + "a.").upper() == "A" + raised * 2 + "A.", hex(code)
        if lowered != ch:
            bits |= LOWERS
            (lower_one if len(lowered) == 1 else lower_many).append((code, lowered))
        if raised != ch:
            (upper_one if len(raised) == 1 else upper_many).append((code, raised))

        combining[code] = unicodedata.combining(ch)
        decomposed = unicodedata.normalize("NFKD", ch)
        if decomposed != ch:
            bits |= DECOMPOSES
            if is_syllable(code):
                index = code - S_BASE
                expected = chr(L_BASE + index // (V_COUNT * T_COUNT)) + chr(V_BASE + index % (V_COUNT * T_COUNT) // T_COUNT)
                expected += chr(T_BASE + index % T_COUNT) if index % T_COUNT else ""
                assert decomposed == expected, hex(code)
            else:
                decompositions.append((code, decomposed))
        flags[code] = bits
    assert lower_one and not any(is_syllable(code) for code, _ in decompositions)

    # The pairs that compose: a character with a canonical decomposition into two that NFC puts back.
    compose = []
    for code in scalars():
        if is_syllable(code):
            # Hangul is composed by arithmetic, not from this table. Whether ``decomposition`` says
            # anything for a syllable depends on the patch release of the interpreter (3.14.2 says
            # nothing, later ones give the pair), and the table must not depend on that.
            continue
        fields = unicodedata.decomposition(chr(code)).split()
        if len(fields) != 2 or fields[0].startswith("<"):
            continue
        first, second = (int(field, 16) for field in fields)
        if unicodedata.normalize("NFC", chr(first) + chr(second)) == chr(code):
            assert combining[first] == 0, hex(code)
            compose.append((first, second, code))
    compose.sort()
    # What can join the character before it: the second of such a pair, and in Hangul a vowel or a final consonant.
    joiners = {second for _, second, _ in compose}
    joiners |= set(range(V_BASE, V_BASE + V_COUNT)) | set(range(T_BASE + 1, T_BASE + T_COUNT))

    # NFKC leaves a text alone when each of its code points is a starter that joins nothing before it
    # and either does not decompose or decomposes into something that begins with such a starter and
    # composes back to it (an accented letter, a Hangul syllable). Every other code point is "active":
    # only a text with one of those has to be normalized. The reasoning: the decomposition of such a
    # text is the decompositions one after the other, each beginning with a starter that the one before
    # cannot take, so each composes by itself, to the code point it came from.
    for code in scalars():
        ch = chr(code)
        decomposed = unicodedata.normalize("NFKD", ch)
        head = ord(decomposed[0])
        still = (combining[code] == 0 and code not in joiners and unicodedata.normalize("NFKC", ch) == ch
                 and combining[head] == 0 and head not in joiners)
        if not still:
            flags[code] |= NFKC_ACTIVE
        else:
            for around in (ch + ch, "a" + ch + "a", "\u00e9" + ch + "\uac00", "\u1100" + ch, "\u0915" + ch):
                assert unicodedata.normalize("NFKC", around) == around, hex(code)
    assert not any(flags[code] & NFKC_ACTIVE for code in range(128))

    # The engine's list of combining marks, as it is written in normalize.py.
    sys.path.insert(0, str(SOURCE))
    from dynamic_immunity import normalize
    marks = []
    for first, last in sorted(tuple(int(end, 16) for end in (item.split("-") * 2)[:2]) for item in normalize._MARKS.split(",")):
        assert first <= last, hex(first)
        if marks and first <= marks[-1][1] + 1:
            marks[-1] = (marks[-1][0], max(last, marks[-1][1]))        # ranges that touch are one range
        else:
            marks.append((first, last))
    listed = {code for first, last in marks for code in range(first, last + 1)}
    assert listed == {code for item in normalize._MARKS.split(",") for ends in [[int(end, 16) for end in item.split("-")]]
                      for code in range(ends[0], ends[-1] + 1)}
    # What the Rust `cap_marks` relies on to look at few characters: each of them is one NFKC is busy with.
    assert all(flags[code] & NFKC_ACTIVE for code in listed) and not any(0xD800 <= code <= 0xDFFF for code in listed)

    entities = sorted(html.entities.html5.items(), key=lambda item: item[0].encode())
    # What the Rust lookup relies on: a name is letters and digits after a letter, with or without a ";".
    assert all(re.fullmatch(r"[A-Za-z][A-Za-z0-9]{1,30};?", name) for name, _ in entities)
    assert all(len(value) in (1, 2) for _, value in entities)
    bare = max(len(name) for name, _ in entities if not name.endswith(";"))
    charrefs = sorted(html._invalid_charrefs.items())
    codepoints = sorted(html._invalid_codepoints)
    return {
        "flags": flags, "combining": combining, "lower_one": lower_one, "lower_many": lower_many,
        "upper_one": upper_one, "upper_many": upper_many, "decompositions": decompositions, "compose": compose,
        "entities": entities, "bare": bare, "charrefs": charrefs, "codepoints": codepoints,
        "marks": marks, "max_marks": normalize.MAX_MARKS,
    }


def rust_string(text: str) -> str:
    out = []
    for ch in text:
        if ch in '"\\':
            out.append("\\" + ch)
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.append("\\u{%x}" % ord(ch))
    return '"' + "".join(out) + '"'


def wrapped(items, width=118, indent="    "):
    lines, line = [], indent
    for item in items:
        if len(line) + len(item) + 1 > width and line != indent:
            lines.append(line.rstrip())
            line = indent
        line += item + ","
    if line != indent:
        lines.append(line.rstrip())
    return "\n".join(lines)


def array(name: str, kind: str, items, doc: str) -> str:
    items = list(items)
    return f"/// {doc}\npub static {name}: [{kind}; {len(items)}] = [\n{wrapped(items)}\n];\n"


def two_stage(name: str, kind: str, values, doc: str) -> str:
    """A value for every code point as blocks of 256, with equal blocks stored once."""
    blocks, index = {}, []
    for start in range(0, LAST + 1, 256):
        index.append(blocks.setdefault(tuple(values[start:start + 256]), len(blocks)))
    flat = [str(value) for block in blocks for value in block]
    return (array(f"{name}_INDEX", "u16", (str(i) for i in index),
                  f"{doc} The block of 256 code points that holds a code point's value in `{name}_BLOCKS`.")
            + "\n" + array(f"{name}_BLOCKS", kind, flat, f"{doc} The values, 256 to a block."))


def render(data) -> str:
    pool, ends = "", []
    for _, text in data["decompositions"]:
        pool += text
        ends.append(len(pool.encode()))
    parts = [
        "// Generated by edge/tools/gen_tables.py from Python %d.%d (Unicode %s). Do not edit; run the script." % (*PYTHON, UNICODE),
        "//",
        "// Every value was asked of the reference interpreter: `str.lower`, `str.upper`, `str.isspace`,",
        "// `str.isdigit`, `re` `\\d`, `unicodedata.combining`, `unicodedata.normalize`, `html.entities.html5`.",
        "",
        "/// The Unicode version of the interpreter the tables were taken from.",
        "#[allow(dead_code)] // asked for by the tests",
        f'pub const UNICODE_VERSION: &str = "{UNICODE}";',
        "",
        "/// `str.isspace()`, which is also `\\s` in `re` and what `str.strip()` removes.",
        f"pub const SPACE: u8 = {SPACE};",
        "/// `str.isdigit()`.",
        f"pub const DIGIT: u8 = {DIGIT};",
        "/// `\\d` in `re`, which is `str.isdecimal()`.",
        f"pub const DECIMAL: u8 = {DECIMAL};",
        "/// Skipped by the final-sigma rule of `str.lower()` on either side of a sigma.",
        f"pub const CASE_IGNORABLE: u8 = {CASE_IGNORABLE};",
        "/// Cased for the final-sigma rule (asked only of what is not case-ignorable).",
        f"pub const CASED: u8 = {CASED};",
        "/// `str.lower()` changes it.",
        f"pub const LOWERS: u8 = {LOWERS};",
        "/// It has a compatibility decomposition (`unicodedata.normalize(\"NFKD\", c) != c`).",
        f"pub const DECOMPOSES: u8 = {DECOMPOSES};",
        "/// NFKC may change it or what stands before it: it has a combining class, joins the character before",
        "/// it, or does not compose back to itself. A text without such a code point is its own NFKC.",
        f"pub const NFKC_ACTIVE: u8 = {NFKC_ACTIVE};",
        "",
        two_stage("FLAG", "u8", data["flags"], "The bits above for every code point."),
        two_stage("COMBINING", "u8", data["combining"], "`unicodedata.combining` for every code point."),
        array("LOWER_ONE", "(u32, u32)", (f"({a},{ord(b)})" for a, b in data["lower_one"]),
              "`str.lower()` where it gives one other code point, sorted by code point."),
        array("LOWER_MANY", "(u32, &str)", (f"({a},{rust_string(b)})" for a, b in data["lower_many"]),
              "`str.lower()` where it gives several code points."),
        array("UPPER_ONE", "(u32, u32)", (f"({a},{ord(b)})" for a, b in data["upper_one"]),
              "`str.upper()` where it gives one other code point, sorted by code point."),
        array("UPPER_MANY", "(u32, &str)", (f"({a},{rust_string(b)})" for a, b in data["upper_many"]),
              "`str.upper()` where it gives several code points."),
        array("DECOMPOSITION_KEYS", "u32", (str(a) for a, _ in data["decompositions"]),
              "The code points NFKD changes, sorted; Hangul syllables are not here, they are computed."),
        array("DECOMPOSITION_ENDS", "u32", (str(end) for end in ends),
              "Where each one's decomposition ends in `DECOMPOSITION_POOL`; it starts where the one before ends."),
        "/// The full compatibility decompositions, one after the other.",
        "pub static DECOMPOSITION_POOL: &str = concat!(",
        "\n".join("    " + rust_string(pool[at:at + 24]) + "," for at in range(0, len(pool), 24)),
        ");",
        "",
        array("COMPOSE", "(u32, u32, u32)", (f"({a},{b},{c})" for a, b, c in data["compose"]),
              "(first, second, composed): the pairs NFC puts together, sorted. Hangul is computed."),
        array("HTML5", "(&str, &str)", (f"({rust_string(a)},{rust_string(b)})" for a, b in data["entities"]),
              "`html.entities.html5`, sorted by name."),
        array("HTML5_BARE", "(&str, &str)", (f"({rust_string(a)},{rust_string(b)})" for a, b in data["entities"] if not a.endswith(";")),
              "The names of `HTML5` that stand without a `;`, sorted: the only ones the beginning of a longer name can be."),
        "/// The longest name in `HTML5_BARE`.",
        f"pub const HTML5_BARE_MAX: usize = {data['bare']};",
        "",
        array("INVALID_CHARREFS", "(u32, char)", (f"({a},'\\u{{{ord(b):x}}}')" for a, b in data["charrefs"]),
              "`html._invalid_charrefs`: numeric references that stand for another character."),
        array("INVALID_CODEPOINTS", "u32", (str(a) for a in data["codepoints"]),
              "`html._invalid_codepoints`: numeric references that stand for nothing."),
        array("MARKS", "(u32, u32)", (f"({a},{b})" for a, b in data["marks"]),
              "`normalize._MARKS` of the engine: (first, last) of each range of combining marks, sorted."),
        "/// `normalize.MAX_MARKS`: how many of them may stand in a row.",
        f"pub const MAX_MARKS: usize = {data['max_marks']};",
        "",
    ]
    return "\n".join(parts)


def main(argv: list[str]) -> int:
    text = render(collect())
    if "--check" in argv:
        if TARGET.read_text(encoding="utf-8") != text:
            print(f"{TARGET} is not what this interpreter generates", file=sys.stderr)
            return 1
        print(f"{TARGET} is what Python {sys.version.split()[0]} (Unicode {unicodedata.unidata_version}) generates")
        return 0
    TARGET.write_text(text, encoding="utf-8")
    print(f"wrote {TARGET} ({len(text):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
