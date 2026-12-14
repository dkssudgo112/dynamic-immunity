"""Conservative Redis Lua effect analysis. No script execution, imports, code generation or I/O."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .model import require

# Complete token consumption matters. Never skip an unknown token or evaluate a string as code.
_TOKEN = re.compile(rb"""[ \t\n\r]+|--(?!\[)[^\n\r]*|'[^'\\\n\r]*'|"[^"\\\n\r]*"|[a-zA-Z_]\w*|[0-9]+|==|~=|[.;=()\[\],]""")
_ARITY = {"GET": 1, "TYPE": 1, "STRLEN": 1, "TTL": 1, "PTTL": 1, "HGET": 2, "HLEN": 1,
          "HEXISTS": 2, "SET": 2, "HSET": 3, "SETNX": 2, "INCR": 1, "DECR": 1, "EXPIRE": 2}
_MULTI = {"MGET", "EXISTS", "DEL", "UNLINK"}
_WRITES = {"SET", "SETNX", "HSET", "INCR", "DECR", "EXPIRE", "DEL", "UNLINK"}
_RESERVED = {b"redis", b"ARGV", b"KEYS", b"local", b"if", b"else", b"then", b"end", b"return",
             b"true", b"false", b"nil", b"not", b"and", b"or"}


@dataclass(frozen=True)
class Analysis:
    digest: str
    calls: tuple[str, ...]
    keys: tuple[int, ...]
    args: tuple[int, ...]
    writes: bool
    fixed_ok: bool

    def matches(self, rule, namespace):
        return (bool(self.calls) and set(self.calls) <= set(namespace["commands"])
                and self.writes == (rule["target"] == "service.write")
                and set(self.keys) == set(range(1, rule["keys"]+1))
                and all(index <= len(rule["parameters"]) for index in self.args))


class _Parser:
    def __init__(self, body):
        require(0 < len(body) <= 65536 and b"\0" not in body)
        self.tokens = []
        offset = 0
        while offset < len(body):
            match = _TOKEN.match(body, offset)
            require(match and len(self.tokens) < 4096)
            token = match.group()
            if not token.startswith(b"--") and not token.isspace():
                self.tokens.append(token)
            offset = match.end()
        self.index = 0
        self.calls, self.keys, self.args = [], [], set()
        self.branches = 0
        self.return_ok = False

    def peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else b""

    def take(self, expected=None):
        token = self.peek()
        require(token and (expected is None or token == expected))
        self.index += 1
        return token

    def atom(self, env):
        token = self.take()
        if token in (b"KEYS", b"ARGV"):
            self.take(b"[")
            number = self.take()
            require(re.fullmatch(rb"[1-9][0-9]{0,3}", number))
            self.take(b"]")
            index = int(number)
            if token == b"ARGV":
                self.args.add(index)
            return token, index
        if token[:1] in (b'"', b"'") or token.isdigit() or token in (b"true", b"false", b"nil"):
            return b"constant", 0
        require(token in env)
        return env[token]

    def expression(self, env):
        if self.peek() != b"redis":
            return self.atom(env)
        self.take(b"redis")
        self.take(b".")
        self.take(b"call")
        self.take(b"(")
        raw = self.take()
        require(raw[:1] in (b'"', b"'") and raw[1:-1].isalpha())
        verb = raw[1:-1].upper().decode("ascii")
        require(verb in _ARITY or verb in _MULTI)
        fields = []
        while self.peek() == b",":
            self.take()
            fields.append(self.atom(env))
        self.take(b")")
        require(1 <= len(fields) <= 256 and len(self.calls) < 64)
        if verb not in _MULTI:
            require(len(fields) == _ARITY[verb])
        keys = fields if verb in _MULTI else fields[:1]
        require(all(origin == b"KEYS" for origin, _ in keys))
        # Only explicit, contract-checked arguments may supply a write value.
        if verb in _WRITES:
            require(all(origin == b"ARGV" for origin, _ in fields[len(keys):]))
        self.keys.extend(index for _, index in keys)
        self.calls.append(verb)
        return (b"ok" if verb == "SET" else b"result"), 0

    def block(self, env, depth=0):
        require(depth <= 16)
        while self.peek() not in (b"", b"else", b"end"):
            token = self.peek()
            if token == b"local":
                self.take()
                alias = self.take()
                require(re.fullmatch(rb"[a-zA-Z_]\w*", alias) and alias not in _RESERVED and alias not in env)
                self.take(b"=")
                env[alias] = self.expression(env)
            elif token == b"if":
                self.take()
                self.branches += 1
                if self.peek() == b"not":
                    self.take()
                self.expression(env)
                if self.peek() in (b"==", b"~="):
                    self.take()
                    self.atom(env)
                self.take(b"then")
                self.block(dict(env), depth+1)
                if self.peek() == b"else":
                    self.take()
                    self.block(dict(env), depth+1)
                self.take(b"end")
            elif token == b"return":
                self.take()
                self.return_ok = self.expression(env)[0] == b"ok"
                if self.peek() == b";":
                    self.take()
                require(self.peek() in (b"", b"else", b"end"))
                return
            else:
                require(token == b"redis")
                self.expression(env)
            if self.peek() == b";":
                self.take()


def analyze(body):
    """Return facts for all reachable or uncertain branches. An incomplete proof grants nothing."""
    try:
        parser = _Parser(body)
        parser.block({})
        require(not parser.peek() and parser.calls)
    except ValueError:
        return None
    return Analysis(hashlib.sha256(body).hexdigest(), tuple(parser.calls), tuple(parser.keys),
                    tuple(sorted(parser.args)), bool(set(parser.calls) & _WRITES),
                    not parser.branches and parser.calls == ["SET"] and parser.return_ok)


def report(body):
    analysis = analyze(body)
    if not analysis:
        return {"stage": "unresolved", "active": False}
    return {"stage": "analyzed", "active": False, "sha256": analysis.digest, "calls": analysis.calls,
            "keys": sorted(set(analysis.keys)), "arguments": analysis.args, "writes": analysis.writes,
            "fixed_ok": analysis.fixed_ok}
