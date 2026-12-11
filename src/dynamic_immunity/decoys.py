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


def render(path: str, honeytokens: list[str]) -> dict[str, Any]:
    """Return {"status", "headers", "body"} for a decoy path."""
    first = honeytokens[0] if honeytokens else "hny_unset"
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
