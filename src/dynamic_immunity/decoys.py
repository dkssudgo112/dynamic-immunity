"""Decoys: paths no legitimate client requests, answered with bait.

A decoy hit is a near-zero-false-positive signal. The response carries
honeytokens, fake credentials generated per installation. If one of them shows
up later in any request, the sender read a decoy.

Nothing here is a real secret; every value is random and unused elsewhere.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def _stable(token: str, salt: str, length: int = 24) -> str:
    return hashlib.sha256(f"{token}:{salt}".encode()).hexdigest()[:length]


def normalize_path(path: str) -> str:
    return (path or "/").lower().rstrip("/") or "/"


def _base64_parts(raw: bytes) -> list[bytes]:
    """The part of ``raw``'s base64 text that stays the same wherever ``raw`` starts in a longer text.

    One part for each of the three byte alignments, in the standard and the URL-safe alphabet.
    """
    parts: list[bytes] = []
    for lead in range(3):
        encoded = base64.b64encode(b"\x00" * lead + raw + b"\x00\x00")
        part = encoded[(lead * 8 + 5) // 6:((lead + len(raw)) * 8) // 6]
        for form in (part, part.replace(b"+", b"-").replace(b"/", b"_")):
            if len(form) >= 16 and form not in parts:
                parts.append(form)
    return parts


def token_forms(tokens: list[str]) -> list[str]:
    """Spellings under which a decoy credential can leave: as written, hex, reversed and base64, and
    each of those encoded once more.

    Whoever takes a credential rarely sends it as written. ``base64 .env | curl -d @-`` puts the token in
    the middle of a larger encoded text, where it reads differently depending on where it starts, so the
    part of each of the three alignments that does not depend on the neighbouring bytes is kept. Two
    layers are covered because chaining two encodings is the usual way to get past a plain comparison.
    All forms are lower-cased, because they are compared with lower-cased input. Three layers, and
    compressed, encrypted or split copies, are not recognised.
    """
    forms: list[str] = []
    for token in tokens:
        raw = token.encode("utf-8")
        if len(raw) < 12:
            continue
        first = [raw, raw.hex().encode(), raw.hex().upper().encode(), raw[::-1]] + _base64_parts(raw)
        found = list(first)
        for inner in first:
            found += [inner.hex().encode(), inner[::-1]] + _base64_parts(inner)
        for form in found:
            lowered = form.decode("ascii", "replace").lower()
            if len(lowered) >= 12 and lowered not in forms:
                forms.append(lowered)
    return forms


def render(path: str, honeytokens: list[str]) -> dict[str, Any]:
    """Return {"status", "headers", "body"} for a decoy path."""
    first = honeytokens[0] if honeytokens else "unset"
    second = honeytokens[1] if len(honeytokens) > 1 else first
    p = normalize_path(path)
    if p.endswith(".sql"):
        body = (
            "-- backup\nCREATE TABLE users (id INT, email TEXT, api_key TEXT);\n"
            f"INSERT INTO users VALUES (1, 'admin@example.invalid', '{first}');\n"
        )
        return _text(body, "application/sql")
    if p.endswith(".git/config"):
        body = (
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"
            f"\turl = https://deploy:{first}@git.example.invalid/app.git\n"
        )
        return _text(body)
    if p.endswith("credentials"):
        return _text(f"[default]\naccess_key = {first}\nsecret_key = {second}\n")
    if p.endswith("id_rsa"):
        filler = base64.b64encode(hashlib.sha512(first.encode()).digest() * 4).decode()
        lines = "\n".join(filler[i:i + 64] for i in range(0, 256, 64))
        header = "-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----"
        footer = "-----END " + "OPENSSH PRIVATE" + " KEY-----"
        return _text(f"{header}\n{lines}\n{footer}\n")
    if p.endswith(".json") or p.endswith("/env") or p.endswith("server-status"):
        payload = {"status": "UP", "profile": "production",
                   "datasource": {"username": "app", "password": first}, "apiKey": second}
        return {"status": 200, "headers": {"Content-Type": "application/json"}, "body": json.dumps(payload, indent=2)}
    if p.endswith(".php") or "phpmyadmin" in p or p.endswith("login"):
        body = (
            "<!doctype html><title>Sign in</title><form method=\"post\">"
            "<input name=\"log\" placeholder=\"Username\"><input name=\"pwd\" type=\"password\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{_stable(first, p)}\"><button>Log In</button></form>"
        )
        return {"status": 200, "headers": {"Content-Type": "text/html; charset=utf-8"}, "body": body}
    body = (
        "APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=db.internal.invalid\nDB_USERNAME=app\n"
        f"DB_PASSWORD={first}\nAPI_KEY={second}\n"
    )
    return _text(body)


def _text(body: str, content_type: str = "text/plain; charset=utf-8") -> dict[str, Any]:
    return {"status": 200, "headers": {"Content-Type": content_type}, "body": body}
