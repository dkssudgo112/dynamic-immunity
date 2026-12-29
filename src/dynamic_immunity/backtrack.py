"""Whether Python's matcher can take forever over a regular expression.

Models write rules, and one of them wrote ``^body=(.|[ ])*{{...``. A blank fits both alternatives, so a letter with thirty blanks can
be read in 2**30 ways, and the matcher tries them all before it gives up. It does not let go of the interpreter in the meantime, so
one ordinary letter stopped the whole guard. No time limit helps inside the process. Such an expression must not get in.

An unbounded repeat explodes if some text leads from a place in its body back to the same place in two ways. That is decided here on
the automaton of the body: every character class of the expression is a place, and two readers walk through it over the same text.
If they can part and meet again where they started, the expression is refused. Assertions are taken to hold, so a few harmless
expressions are refused as well.
"""
from __future__ import annotations

from typing import Any

try:                                    # Python 3.11 and later
    from re import _constants as _c
except ImportError:                     # Python 3.10
    import sre_constants as _c

FAR = 16                # a repeat that may go on for longer than this counts as unbounded
COPIES = 3              # of the body of a shorter repeat
PLACES, STEPS = 160, 400_000    # beyond this nobody can say in reasonable time
SAMPLE = [*range(256), 0x130, 0x3b1, 0x4e00, 0xac00, 0x2028, 0x1f600]
ALL = (1 << len(SAMPLE)) - 1
NESTED = "nested unbounded quantifier"
TWO_WAYS = "the same text fits a repeated part in more than one way, which can take forever; use one character class, such as [\\s\\S]*, and alternatives that begin differently"


def _mask(test: Any) -> int:
    return sum(1 << n for n, code in enumerate(SAMPLE) if test(code))


_WORD = _mask(lambda c: chr(c).isalnum() or c == 95)
_SPACE = _mask(lambda c: chr(c).isspace())
_DIGIT = _mask(lambda c: chr(c).isdecimal())
_CATEGORY = {_c.CATEGORY_DIGIT: _DIGIT, _c.CATEGORY_NOT_DIGIT: ALL ^ _DIGIT, _c.CATEGORY_SPACE: _SPACE, _c.CATEGORY_NOT_SPACE: ALL ^ _SPACE,
             _c.CATEGORY_WORD: _WORD, _c.CATEGORY_NOT_WORD: ALL ^ _WORD}


def _chars(op: Any, arg: Any) -> int | None:
    """Which characters one element takes, or None if it is no single character."""
    if op is _c.LITERAL:
        return _mask(lambda c: c == arg) or 1 << len(SAMPLE)        # a character beyond the sample meets only negated classes
    if op is _c.NOT_LITERAL:
        return ALL ^ _mask(lambda c: c == arg) | 1 << len(SAMPLE)
    if op is _c.ANY:
        return ALL | 1 << len(SAMPLE)
    if op is not _c.IN:
        return None
    mask, negated = 0, False
    for kind, value in arg:
        if kind is _c.NEGATE:
            negated = True
        elif kind is _c.LITERAL:
            mask |= _mask(lambda c: c == value) or 1 << len(SAMPLE)
        elif kind is _c.RANGE:
            mask |= _mask(lambda c: value[0] <= c <= value[1]) | (1 << len(SAMPLE) if value[1] > 255 else 0)
        elif kind is _c.CATEGORY:
            mask |= _CATEGORY.get(value, ALL)
    return (ALL ^ mask & ALL) | 1 << len(SAMPLE) if negated else mask


class _Many(Exception):
    pass


class _Body:
    """The places of a repeated part, which of them begin and end it, and which follow which."""

    def __init__(self, parsed: Any) -> None:
        self.twice = False
        self.takes: list[int] = []
        self.next: list[set[int]] = []
        _, first, last = self.sequence(parsed)
        for place in last:              # and once more from the start
            self.next[place] |= first

    def sequence(self, items: Any) -> tuple[bool, set[int], set[int]]:
        empty, first, last = True, set(), set()
        for op, arg in items:
            e, f, l = self.element(op, arg)
            for place in last:
                self.next[place] |= f
            first |= f if empty else set()
            last = l | last if e else set(l)
            empty = empty and e
        return empty, first, last

    def element(self, op: Any, arg: Any) -> tuple[bool, set[int], set[int]]:
        chars = _chars(op, arg)
        if chars is not None:
            if len(self.takes) >= PLACES:
                raise _Many
            self.takes.append(chars)
            self.next.append(set())
            here = {len(self.takes) - 1}
            return False, here, set(here)
        if op is _c.SUBPATTERN:
            return self.sequence(arg[-1])
        if op is _c.BRANCH:
            ways = [self.sequence(way) for way in arg[1]]
            # Python reads (ab|a) as a(b|), and (a|a) as a(|): two ways to take nothing are two ways as well.
            self.twice = self.twice or sum(w[0] for w in ways) > 1
            return any(w[0] for w in ways), set().union(*(w[1] for w in ways)), set().union(*(w[2] for w in ways))
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            least, most, body = arg
            copies = [self.sequence(body) for _ in range(max(1, min(int(most), COPIES)))] if most else []
            empty, first, last = True, set(), set()
            for number, (e, f, l) in enumerate(copies):
                for place in last:
                    self.next[place] |= f
                first |= f if empty else set()
                optional = e or number >= least
                last = l | last if optional else set(l)
                empty = empty and optional
            return empty, first, last
        return True, set(), set()       # an anchor or an assertion takes no character

    def two_ways(self) -> bool:
        """Whether two readers can part and meet again at the place where they set out."""
        if self.twice:
            return True
        after = lambda pair: [(a, b) for a in self.next[pair[0]] for b in self.next[pair[1]] if self.takes[a] & self.takes[b]]
        steps, forward, back = 0, {}, {}
        waiting = [(p, p) for p in range(len(self.takes))]
        seen = set(waiting)
        while waiting:
            pair = waiting.pop()
            forward[pair] = after(pair)
            steps += len(forward[pair])
            if steps > STEPS:
                raise _Many
            for other in forward[pair]:
                back.setdefault(other, []).append(pair)
                if other not in seen:
                    seen.add(other)
                    waiting.append(other)
        # From the same place, apart, and back to that place: both must lie on one cycle.
        parted = [pair for pair in seen if pair[0] != pair[1]]
        if not parted:
            return False

        def reach(start: tuple[int, int], edges: dict[tuple[int, int], list[tuple[int, int]]]) -> set[tuple[int, int]]:
            found, stack = {start}, [start]
            while stack:
                for other in edges.get(stack.pop(), ()):
                    if other not in found:
                        found.add(other)
                        stack.append(other)
            return found
        cost = 0
        for place in range(len(self.takes)):
            ahead = reach((place, place), forward)
            cost += len(ahead)
            if any(a != b for a, b in ahead) and any(a != b for a, b in ahead & reach((place, place), back)):
                return True
            if cost > STEPS:
                raise _Many
        return False


def problem(parsed: Any) -> str | None:
    """Why a parsed expression is refused, or None."""
    def unbounded(op: Any, arg: Any) -> bool:
        return op in (_c.MAX_REPEAT, _c.MIN_REPEAT) and (arg[1] is _c.MAXREPEAT or int(arg[1]) > FAR)

    def inside(items: Any) -> Any:
        """Every element below, with those of groups, alternatives and repeats."""
        stack = [items]
        while stack:
            item = stack.pop()
            if isinstance(item, tuple) and len(item) == 2 and type(item[0]).__name__ == "_NamedIntConstant":
                yield item
                stack.append(item[1])
            elif isinstance(item, (list, tuple)) or type(item).__name__ == "SubPattern":
                stack.extend(item)
    for op, arg in inside(parsed):
        if not unbounded(op, arg):
            continue
        body = list(arg[2])
        if len(body) == 1 and _chars(*body[0]) is not None:
            continue                    # one character class, the usual case
        if any(unbounded(*found) for found in inside(body)):
            return NESTED
        try:
            if _Body(body).two_ways():
                return TWO_WAYS
        except _Many:
            return "a repeated part is too long to tell whether it can take forever"
    return None
