#!/usr/bin/env python3
"""Put regular expressions to Python's ``re`` and to ``immunity-edge match``, and compare.

Patterns are made from a grammar that covers what the exact evaluator accepts (literals in every
spelling, classes, the class escapes, groups, alternatives, every quantifier, anchors, boundaries,
look-arounds, atomic groups, possessive quantifiers, inline and scoped flags, comments) and some of
what it refuses (backreferences, conditional groups, names of characters) or what Python refuses
(a share of the patterns is made wrong on purpose). Texts come from an alphabet chosen for the
places where two engines differ: ASCII, accented Latin, Greek, Korean, CJK, combining marks, digits
of several scripts, other numerals, connector punctuation, the joiners, every white-space character
Python knows, the letters the evaluator frames texts with, and line feeds at the end.

For each (pattern, text):

* Python compiles and answers: the evaluator must give the same answer or say "unportable";
* Python raises when compiling: the evaluator must say that Python raises, or that it does not know
  whether Python does (a character by its name, nesting near Python's recursion limit);
* the evaluator says Python raises: Python must raise.

    python3.14 edge/tools/fuzz_regex.py --comparisons 5000000 --jobs 8

One Python process and one evaluator process a batch. Exit status 1 if anything is wrong.
"""

import argparse
import collections
import json
import multiprocessing
import os
import random
import re
import signal
import subprocess
import sys
import time
import warnings
from pathlib import Path
from re._casefix import _EXTRA_CASES

BINARY = Path(__file__).resolve().parents[1] / "target" / "release" / "immunity-edge"

SPACES = [" ", "\t", "\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\xa0", " ", " ",
          " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ",
          " ", " ", " ", "　"]
assert sorted(SPACES) == [chr(c) for c in range(0x110000) if chr(c).isspace()]
ASCII = list("aabbccdeQZqzAB019_ -./=&?'\"<>()[]{}*+|^$\\:;,#!%~@`")
LATIN = list("éÉèüßẞİıſåÅøñçµ") + ["K", "Å", "ǅ", "Ǆ", "ǆ", "é"]
GREEK = list("αβγσςΣΩωμ") + ["ϴ", "ι", "ͅ", "ΐ", "ΐ"]
KOREAN = list("한글조합가힣")
CJK = list("中文日本語") + ["あ", "ア", "ａ", "Ａ"]
MARKS = ["́", "̀", "̈", "⃣", "ः", "ा", "゙"]
DIGITS = ["٣", "۵", "५", "３", "\U0001d7d8", "๓"]
NUMERALS = ["²", "½", "Ⅷ", "ⅷ", "①", "〇", "三", "₂", "Ⓐ", "ⓐ"]
CONNECTORS = ["‿", "⁀", "＿", "︳"]
JOINERS = ["‍", "‌", "​", "﻿", "­"]
OTHER = ["\x00", "\x7f", "\x80", "\U00010400", "\U00010428", "\U0001f600", "", "\U0010ffff", "힣", "…",
         "×", "ª", "ʰ"]
GROUPS = [(ASCII, 30), (SPACES, 10), (LATIN, 7), (GREEK, 5), (KOREAN, 6), (CJK, 4), (MARKS, 4), (DIGITS, 4), (NUMERALS, 4),
          (CONNECTORS, 3), (JOINERS, 3), (OTHER, 4)]
ALPHABET = [c for group, _ in GROUPS for c in group]
SPECIAL = set(".\\[{()*+?^$|")


def char(rng):
    group = rng.choices([g for g, _ in GROUPS], [w for _, w in GROUPS])[0]
    return rng.choice(group)


WORDS = ["ab", "abc", "union", "select", "QZ", "ZQ", "a_b", "x1", "한글", "é́", "ß", "\n", " ", "==", "../"]

# The characters whose case sre treats specially, for --focus case.
CASE = sorted({chr(c) for k, vs in _EXTRA_CASES.items() for c in (k, *vs)} | {chr(k).upper() for k in _EXTRA_CASES if len(chr(k).upper()) == 1}
              | set("aAbBkKsSiIzZ1-_ éÉåÅ") | {"\u0130", "\u0131", "\u017f", "\u212a", "\u212b", "\u2126", "\u1e9e", "\u00df",
                                              "\u01c4", "\u01c5", "\u01c6", "\u01f0", "\u0149", "\U00010400", "\U00010428",
                                              "\U000118a0", "\U000118c0", "\u24b6", "\u24d0", "\u2167", "\u2177", "\u03f4",
                                              "\ufb01", "\ufb05", "\ufb06", "\u1c80", "\u0412", "\u0432", "\u10d0", "\u1c90",
                                              "\u2c00", "\ua64a", "\u1c88", "\ua7ae", "\u0345", "\uff21", "\uff41"})


class Maker:
    """One pattern, and the characters it mentions."""

    def __init__(self, rng, focus=None, long_texts=True):
        self.rng = rng
        self.focus = focus
        # A long text can take Python minutes with a pattern that backtracks; the fuzzer gives a
        # pattern five seconds and goes on, a test without a clock does without long texts.
        self.long_texts = long_texts
        self.used = []
        self.groups = 0
        self.names = []
        self.bare = False

    def letter(self):
        rng = self.rng
        c = rng.choice(self.used) if self.used and rng.random() < 0.5 else char(rng)
        if len(c) == 1:
            self.used.append(c)
        return c if len(c) <= 2 else c[0]

    def literal(self, in_class=False):
        rng = self.rng
        c = self.letter()
        if len(c) > 1:
            return c
        code = ord(c)
        roll = rng.random()
        if roll < 0.06:
            return f"\\x{code:02x}" if code < 256 else (f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        if roll < 0.08 and code < 0x10000:
            return f"\\u{code:04X}"
        if roll < 0.10:
            return f"\\U{code:08x}"
        if roll < 0.12 and code < 256:
            return rng.choice((f"\\{code:03o}", f"\\0{code:o}" if code < 64 else f"\\{code:o}"))
        if roll < 0.14 and c in "\n\t\r\x0b\x0c":
            return {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\x0b": "\\v", "\x0c": "\\f"}[c]
        if in_class:
            if c in "]\\^-[" or (c in "&~|" and rng.random() < 0.3):
                return "\\" + c if rng.random() < 0.9 else c
            return c
        if c in SPECIAL or (roll > 0.97 and not c.isalnum() and c != "\n"):
            return "\\" + c if rng.random() < 0.97 else c
        return c

    def klass(self):
        rng = self.rng
        parts = []
        if rng.random() < 0.06:
            parts.append("]")
        for _ in range(rng.randrange(1, 5)):
            roll = rng.random()
            if roll < 0.2:
                parts.append(rng.choice(("\\d", "\\w", "\\s", "\\D", "\\W", "\\S")))
            elif roll < 0.5:
                a, b = sorted((self.letter()[:1], self.letter()[:1]))
                if rng.random() < 0.08:
                    a, b = b, a
                lo = "\\" + a if a in "]\\^-[" else a
                hi = "\\" + b if b in "]\\^-[" else b
                parts.append(f"{lo}-{hi}")
            elif roll < 0.53:
                parts.append(rng.choice(("\\b", "-", "[", "&&", "--", "~~", "||", "[:alpha:]", "\\A", "\\B", "\\Z", "^", "\\8")))
            else:
                parts.append(self.literal(in_class=True))
        if rng.random() < 0.05:
            parts.append("-")
        return "[" + ("^" if rng.random() < 0.25 else "") + "".join(parts) + "]"

    def one(self):
        """Something that matches exactly one character."""
        rng = self.rng
        roll = rng.random()
        if roll < 0.6:
            return self.literal()
        if roll < 0.8:
            return self.klass()
        if roll < 0.93:
            return rng.choice(("\\d", "\\w", "\\s", "\\D", "\\W", "\\S"))
        return "."

    def fixed(self, depth):
        """A pattern of one width: what a look-behind takes."""
        rng = self.rng
        if depth < 2 and rng.random() < 0.15:
            width = rng.randrange(1, 3)
            return "(?:" + "|".join("".join(self.one() for _ in range(width)) for _ in range(rng.randrange(2, 4))) + ")"
        out = []
        for _ in range(rng.randrange(0, 4)):
            roll = rng.random()
            if roll < 0.75:
                out.append(self.one())
            elif roll < 0.85:
                out.append(self.one() + "{" + str(rng.randrange(0, 3)) + "}")
            else:
                out.append(rng.choice(("\\b", "\\B", "^", "$", "(?=" + self.one() + ")", "(?!" + self.one() + ")")))
        return "".join(out)

    def quantifier(self):
        rng = self.rng
        roll = rng.random()
        if roll < 0.2:
            q = "*"
        elif roll < 0.5:
            q = "+"
        elif roll < 0.65:
            q = "?"
        else:
            low, high = sorted((rng.choice((0, 1, 1, 1, 2, 2, 3, 5)), rng.choice((0, 1, 2, 3, 4, 12, 40))))
            q = rng.choice(("{%d}" % low, "{%d,}" % low, "{,%d}" % high, "{%d,%d}" % (low, high), "{%d,%d}" % (low, high)))
            if rng.random() < 0.02:
                q = rng.choice(("{", "{}", "{,}", "{1,", "{a}", "{1, 2}", "{ 1}", "{3,1}", "{4294967295}", "{01}", "{1}{2}"))
        roll = rng.random()
        if roll < 0.15:
            q += "?"
        elif roll < 0.25:
            q += "+"
        return q

    def atom(self, depth):
        rng = self.rng
        roll = rng.random()
        if roll < 0.05:
            word = rng.choice(WORDS)
            self.used += [word, *word]
            return "".join("\\" + c if c in SPECIAL else c for c in word)
        if roll < 0.40:
            return self.literal()
        if roll < 0.50:
            return self.klass()
        if roll < 0.57:
            return rng.choice(("\\d", "\\w", "\\s", "\\D", "\\W", "\\S"))
        if roll < 0.61:
            return "."
        if roll < 0.70:
            self.bare = True                # an assertion: a quantifier behind it is an error
            return rng.choice(("^", "$", "\\A", "\\Z", "\\z", "\\b", "\\b", "\\B", "\\b", "$"))
        if depth >= 3:
            return self.literal()
        if roll < 0.82:
            kind = rng.random()
            if kind < 0.45:
                self.groups += 1
                return "(" + self.alternatives(depth + 1) + ")"
            if kind < 0.85:
                return "(?:" + self.alternatives(depth + 1) + ")"
            self.groups += 1
            name = rng.choice(("n", "word", "_1", "é", "한", "a1")) + str(self.groups)
            if rng.random() < 0.02:
                name = rng.choice(("1a", "a b", "", "a-b", "n"))
            self.names.append(name)
            return f"(?P<{name}>" + self.alternatives(depth + 1) + ")"
        if roll < 0.89:
            kind = rng.choice(("(?=", "(?!", "(?<=", "(?<!"))
            if kind in ("(?<=", "(?<!") and rng.random() < 0.93:
                return kind + self.fixed(depth + 1) + ")"
            return kind + self.alternatives(depth + 1) + ")"
        if roll < 0.92:
            return "(?>" + self.alternatives(depth + 1) + ")"
        if roll < 0.96:
            flags = rng.choice(("i", "s", "m", "x", "a", "u", "is", "i-s", "-i", "-s", "m-i", "ai", "-x", "s-m", "i", "a", "-m", "ui",
                                "L", "au", "i-i", "-a", "") if rng.random() < 0.08 else
                               ("i", "s", "m", "x", "a", "u", "is", "i-s", "-i", "-s", "m-i", "ai", "-x", "s-m", "i", "a", "-m", "ui"))
            return f"(?{flags}:" + self.alternatives(depth + 1) + ")"
        if roll < 0.97:
            self.bare = True
            return "(?#" + rng.choice(("", "note", "a|b", "(x")) + ")"
        if roll < 0.985:
            if self.groups and rng.random() < 0.8:
                return "\\" + str(rng.randrange(1, self.groups + 1))
            if self.names and rng.random() < 0.8:
                return f"(?P={rng.choice(self.names)})"
            return rng.choice(("\\1", "\\2", "(?P=n)", "\\N{DASH}", "\\N{EM DASH}", "\\N{NO SUCH}", "\\N"))
        if roll < 0.995:
            if not self.groups:
                return self.literal()
            ref = str(rng.randrange(1, self.groups + (2 if rng.random() < 0.05 else 1)))
            if self.names and rng.random() < 0.3:
                ref = rng.choice(self.names)
            return f"(?({ref})" + self.sequence(depth + 1) + ("|" + self.sequence(depth + 1) if rng.random() < 0.6 else "") + ")"
        return rng.choice(("(?i)", "(?", "(?P", "(?<n>a)", "(?P>a)", "(*)", "\\Q", "\\p{L}", "\\h", "(?<!a+)", "(?<=a|bc)", "\\g<1>"))

    def sequence(self, depth):
        rng = self.rng
        out = []
        for _ in range(rng.choice((0, 1, 1, 2, 2, 2, 3, 3, 4, 5) if depth else (1, 2, 2, 3, 3, 4, 5, 6))):
            self.bare = False
            piece = self.atom(depth)
            if rng.random() < (0.02 if self.bare else 0.28):
                piece += self.quantifier()
            out.append(piece)
        return "".join(out)

    def alternatives(self, depth):
        rng = self.rng
        return "|".join(self.sequence(depth) for _ in range(rng.choice((1, 1, 1, 1, 2, 2, 3))))

    # ── --focus atomic: what is held and what is given back, over three letters ──

    def held_piece(self, depth):
        rng = self.rng
        roll = rng.random()
        self.bare = False
        if roll < 0.32:
            return rng.choice(("a", "b", "c", "ab", "aa", "abc", "ba", "bc"))
        if roll < 0.46:
            return rng.choice(("[ab]", "[^a]", ".", "\\w", "[a-c]", "[bc]", "\\S"))
        if roll < 0.66 and depth < 3:
            return "(?>" + self.held(depth + 1) + ")"
        if roll < 0.82 and depth < 3:
            return "(?:" + self.held(depth + 1) + ")"
        if roll < 0.90 and depth < 3:
            return "(" + self.held(depth + 1) + ")"
        self.bare = True
        return rng.choice(("\\b", "$", "^", "(?=a)", "(?!b)", "(?<=a)", "(?<!b)", "\\B", "(?=ab)", ""))

    def held(self, depth):
        rng = self.rng
        alternatives = []
        for _ in range(rng.choice((1, 1, 2, 2, 3))):
            pieces = []
            for _ in range(rng.choice((1, 1, 2, 2, 3))):
                piece = self.held_piece(depth)
                if not self.bare and rng.random() < 0.5:
                    piece += rng.choice(("*", "+", "?", "{2}", "{1,2}", "{0,2}", "{2,}", "{,3}", "{2,3}"))
                    piece += rng.choice(("", "", "+", "+", "+", "?"))
                pieces.append(piece)
            alternatives.append("".join(pieces))
        return "|".join(alternatives)

    # ── --focus case: the characters whose case is not one-to-one ──

    def cased_piece(self):
        rng = self.rng
        roll = rng.random()
        if roll < 0.55:
            c = rng.choice(CASE)
            self.used.append(c)
            return "\\" + c if c in SPECIAL else c
        if roll < 0.9:
            parts = []
            for _ in range(rng.randrange(1, 4)):
                a, b = sorted((rng.choice(CASE), rng.choice(CASE)))
                self.used += [a, b]
                kind = rng.random()
                if kind < 0.45:
                    parts.append(f"{a}-{b}" if a != "-" else "\\--" + b)
                elif kind < 0.85:
                    parts.append(a if a not in "-]^\\" else "\\" + a)
                else:
                    parts.append(rng.choice(("\\w", "\\W", "\\d", "\\s", "\\S", "a-z", "A-Z", "\\x00-\\U0010ffff", "\\uff00-\\U00010450",
                                             "\u00c0-\u024f", "\U00010400-\U0001044f", "\u0370-\u03ff")))
            return "[" + ("^" if rng.random() < 0.3 else "") + "".join(parts) + "]"
        return rng.choice(("\\w", "\\W", ".", "\\b", "$"))

    def cased(self):
        rng = self.rng
        body = "|".join("".join(self.cased_piece() + rng.choice(("", "", "", "", "+", "?", "*")) for _ in range(rng.randrange(1, 4)))
                        for _ in range(rng.choice((1, 1, 1, 2))))
        body = body.replace("$+", "$").replace("$?", "$").replace("$*", "$").replace("\\b+", "\\b").replace("\\b?", "\\b").replace("\\b*", "\\b")
        shape = rng.choice(("(?i)%s", "(?i)%s", "(?i)%s", "(?i)%s", "(?ai)%s", "(?i:%s)", "(?i:%s)x?", "(?a)(?i:%s)", "(?ai)(?u:%s)",
                            "(?i)(?a:%s)", "(?i)(?-i:%s)%s", "(?i)(%s)", "%s"))
        return shape.replace("%s", body)

    # ── --focus boundary: assertions between word and non-word characters of every kind ──

    def edged(self, depth=0):
        rng = self.rng
        letters = ["a", "Q", "Z", "_", " ", "1", "-", "é", "한", "\u0301", "\u200d", "\u203f", "\u00b2", "\u0663", "\n", "\u2026"]
        alternatives = []
        for _ in range(rng.choice((1, 1, 1, 2, 2, 3))):
            pieces = []
            for _ in range(rng.choice((1, 2, 2, 3, 3, 4))):
                roll = rng.random()
                if roll < 0.34:
                    pieces.append(rng.choice(("\\b", "\\b", "\\B", "\\B", "^", "$", "$", "\\A", "\\Z", "(?a:\\b)", "(?a:\\B)", "(?m:^)", "(?m:$)")))
                    continue
                if roll < 0.62:
                    c = rng.choice(letters)
                    self.used.append(c)
                    piece = c
                elif roll < 0.84:
                    piece = rng.choice(("\\w", "\\W", "\\s", "\\S", ".", "[^a]", "[\\w-]", "(?a:\\w)", "(?a:\\W)", "[QZ]", "[^QZ]", "\\d", "(?s:.)"))
                elif depth < 2:
                    piece = "(?:" + self.edged(depth + 1) + ")"
                else:
                    piece = "a"
                if rng.random() < 0.3:
                    piece += rng.choice(("*", "+", "?", "{2}", "{0,2}", "*?", "+?", "??"))
                pieces.append(piece)
            alternatives.append("".join(pieces))
        return "|".join(alternatives)

    # ── --focus prefix: the first element, which Pattern.search looks for before it tries ──

    def first(self):
        rng = self.rng
        element = rng.choice(("\\W", "\\S", "\\D", "\\w", "\\s", "\\d", "[\\w-]", "[^\\d]", "[^\\w]", "[\\Wa]", "[a-z\\s]", "[\\S\\s]", "é",
                              "[éa]", "a|b", "a|\\W", "\\W|\\d", "[^a]", ".", "[\\d٣]", "[É\\D]", "[a-zé]", "[\\x00-\\U0010ffff]", "É", "[k\\W]"))
        shape = rng.choice(("(?a:%s)", "(?a:%s)", "(?u:%s)", "(%s)", "((?a:%s))", "(?a:(%s))", "(?i:%s)", "(?ai:%s)", "(?a:%s)x", "(?a:%sx)",
                            "(?a:%s|z)", "(?a:%s)?", "(?a:%s)+", "()(?a:%s)", "\\b(?a:%s)", "(?:(?a:%s))", "(?a:%s){2}", "(?a:%s)(?u:%s)",
                            "(?u:%s)|(?a:%s)", "(?a:(?u:%s))", "(?i:(?a:%s))", "(?a-i:%s)", "%s", "(?=(?a:%s))", "(?a:%s)$", "(?s-i:(?a:%s))"))
        flags = rng.choice(("", "", "", "(?a)", "(?a)", "(?i)", "(?i)", "(?ai)", "(?u)", "(?s)", "(?m)", "(?x)"))
        return flags + shape.replace("%s", element)

    def pattern(self):
        rng = self.rng
        if self.focus == "prefix":
            return self.first()
        if self.focus == "atomic":
            return self.held(0)
        if self.focus == "case":
            return self.cased()
        if self.focus == "boundary":
            return rng.choice(("", "", "", "(?m)", "(?s)", "(?a)")) + self.edged()
        body = self.alternatives(0)
        roll = rng.random()
        if roll < 0.22:
            flags = rng.choice(("i", "i", "i", "s", "m", "x", "a", "u", "is", "im", "ms", "ai", "ix", "imsx", "ia", "si", "mi"))
            body = f"(?{flags})" + body
            if rng.random() < 0.1:
                body = rng.choice(("(?#c)", "(?m)", " ", "a")) + body
        if rng.random() < 0.02:
            # Something wrong on purpose.
            at = rng.randrange(len(body) + 1)
            body = body[:at] + rng.choice(("(", ")", "[", "\\", "*", "{", "(?", "+", "?", "]", "|")) + body[at:]
        return body

    def text(self):
        rng = self.rng
        if self.focus == "atomic":
            return "".join(rng.choice("aaabbbcc \n") for _ in range(rng.randrange(0, 11)))
        if self.focus == "case":
            out = []
            for _ in range(rng.randrange(0, 6)):
                c = rng.choice(self.used) if self.used and rng.random() < 0.6 else rng.choice(CASE)
                out.append(rng.choice((c, c, c.upper(), c.lower(), c.swapcase(), c.title())))
            return "".join(out)
        if self.focus == "prefix":
            letters = ["a", "z", "x", "A", "K", "5", "-", " ", "\n", "é", "É", "한", "\u0663", "\xa0", "\x85", "\u00b2", "\u0301", "\u212a", "\u2028", "_"]
            return "".join(rng.choice(letters) for _ in range(rng.randrange(0, 4)))
        if self.focus == "boundary":
            letters = ["a", "Q", "Z", "_", " ", "1", "-", "é", "한", "\u0301", "\u200d", "\u203f", "\u00b2", "\u0663", "\n", "\u2026", "b"]
            return "".join(rng.choice(letters) for _ in range(rng.randrange(0, 9))) + rng.choice(("", "", "", "\n", "\n\n"))
        out = []
        if self.long_texts and rng.random() < 0.08:
            # A long text: what the automata skip through with a search for literal bytes.
            for _ in range(rng.randrange(20, 200) if rng.random() < 0.9 else rng.randrange(1000, 4000)):
                out.append(rng.choice(WORDS) if rng.random() < 0.3 else (rng.choice(self.used) if self.used and rng.random() < 0.5 else char(rng)))
        for _ in range(rng.choice((0, 1, 2, 3, 4, 5, 6, 8, 10, 14))):
            roll = rng.random()
            if self.used and roll < 0.6:
                c = rng.choice(self.used)
                if rng.random() < 0.15:
                    c = rng.choice((c.upper(), c.lower(), c.swapcase()))
            else:
                c = char(rng)
            out.append(c)
        roll = rng.random()
        if roll < 0.12:
            out.append("\n")
        elif roll < 0.15:
            out.append("\n\n")
        elif roll < 0.17:
            out.insert(rng.randrange(len(out) + 1), "\n")
            out.append("\n")
        return "".join(out)


class Timeout(Exception):
    pass


def on_alarm(signum, frame):
    raise Timeout()


def batch(job):
    """Make ``patterns`` patterns with ``texts`` texts each, ask both, return the tallies."""
    seed, patterns, texts, focus = job
    rng = random.Random(seed)
    warnings.simplefilter("ignore")
    signal.signal(signal.SIGALRM, on_alarm)
    cases, lines = [], []
    slow = 0
    for _ in range(patterns):
        maker = Maker(rng, focus)
        pattern = maker.pattern()
        sample = [maker.text() for _ in range(texts)]
        expected = None
        signal.setitimer(signal.ITIMER_REAL, 5.0)
        try:
            try:
                compiled = re.compile(pattern)
            except Timeout:
                raise
            except RecursionError:
                slow += 1
                continue
            except Exception as error:      # re.error, OverflowError, ValueError: all end the evaluation
                expected = type(error).__name__
            else:
                expected = [compiled.search(text) is not None for text in sample]
        except Timeout:
            slow += 1
            continue                        # Python itself took too long: nothing to compare with
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        re.purge()
        cases.append((pattern, sample, expected))
        lines.append(json.dumps({"pattern": pattern, "texts": sample, "trace": True, "both": True}))
    done = subprocess.run([str(BINARY), "match"], input=("\n".join(lines) + "\n").encode("utf-8"), capture_output=True)
    tally = collections.Counter()
    tally["patterns left out: Python took over 5 s"] = slow
    wrong = []
    if done.returncode != 0:
        return tally, [f"seed {seed}: the evaluator ended with {done.returncode}: {done.stderr.decode('utf-8', 'replace')[-500:]}"], {}
    answers = done.stdout.decode("utf-8").split("\n")[:-1]      # a message may hold a character that ends a line to Python
    if len(answers) != len(cases):
        return tally, [f"seed {seed}: {len(cases)} lines asked, {len(answers)} answered"], {}
    reasons = collections.Counter()
    for (pattern, sample, expected), line in zip(cases, answers):
        answer = json.loads(line)
        refused = answer.get("refused")
        tally["patterns"] += 1
        if isinstance(expected, str):
            tally["python raises"] += 1
            if refused == "python":
                tally["python raises, said so"] += 1
            elif refused == "unsure":
                tally["python raises, said unsure"] += 1
                reasons["python raises; evaluator: " + answer["results"][0]["unportable"][:60]] += 1
            else:
                # An answer, or "unsupported", which says that Python accepts the pattern.
                wrong.append(f"Python raises {expected} for {pattern!r}; the evaluator answered {line[:200]}")
            continue
        if refused == "python":
            wrong.append(f"Python compiles {pattern!r}; the evaluator says {answer['results'][0]}")
            continue
        if refused:
            tally["patterns refused: " + refused] += 1
        for text, want, got, tier in zip(sample, expected, answer["results"], answer.get("tiers") or "?" * len(sample)):
            tally["comparisons"] += 1
            if isinstance(got, dict):
                tally["unportable"] += 1
                why = got["unportable"]
                if why.startswith("the two evaluators disagree") or why == "internal error":
                    wrong.append(f"{pattern!r} on {text!r}: {why}; Python {want}")
                reasons[why if "slow evaluator" not in why else "the slow evaluator stopped at its step limit"] += 1
                continue
            tally["answered"] += 1
            tally["tier " + tier] += 1
            tally["true" if want else "false"] += 1
            if got != want:
                wrong.append(f"{pattern!r} on {text!r}: Python {want}, the evaluator {got} ({tier})")
    return tally, wrong, reasons


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--comparisons", type=int, default=200_000, help="answers to compare (unportable ones do not count)")
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--texts", type=int, default=40, help="texts a pattern")
    parser.add_argument("--batch", type=int, default=500, help="patterns a batch")
    parser.add_argument("--focus", choices=("atomic", "case", "boundary", "prefix"),
                        help="a narrower grammar: atomic groups and possessive quantifiers, case-insensitive matching, assertions, "
                             "or the first element of a pattern under flags that change what a class means")
    args = parser.parse_args()
    if not BINARY.is_file():
        sys.exit(f"{BINARY} is not built: cd edge && cargo build --release")
    started = time.time()
    total, reasons, wrong = collections.Counter(), collections.Counter(), []
    seeds = iter(range(args.seed, args.seed + 10**9))
    with multiprocessing.Pool(args.jobs) as pool:
        while total["answered"] < args.comparisons and len(wrong) < 20:
            jobs = [(next(seeds), args.batch, args.texts, args.focus) for _ in range(args.jobs)]
            for tally, bad, why in pool.imap_unordered(batch, jobs):
                total.update(tally)
                reasons.update(why)
                wrong.extend(bad)
            print(f"  {total['answered']:>9} answers compared, {len(wrong)} wrong, {time.time() - started:.0f} s", file=sys.stderr)
    print(f"Python {sys.version.split()[0]}, seed {args.seed}, focus {args.focus}, {time.time() - started:.0f} s")
    for name in sorted(total):
        print(f"  {name:<34} {total[name]}")
    if reasons:
        print("unportable, by reason:")
        for why, count in reasons.most_common(40):
            print(f"  {count:>8}  {why}")
    for line in wrong[:40]:
        print("WRONG:", line)
    print("wrong answers:", len(wrong))
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
