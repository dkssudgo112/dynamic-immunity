"""HTTP for the outbox channels: one JSON request with a timeout, and secret scrubbing.

Rules enforced here, for every channel:

- Redirects are never followed. urllib would copy the ``Authorization`` header
  to the redirect target, which would hand a bot token to another host.
- Loopback hosts are reached directly, never through a proxy.
- A token is only sent over https, except to a loopback host (local fakes).
- Nothing raised from here carries a URL or a header. Telegram puts the bot
  token in the URL path, so error text is built from the status code and the
  server's own short error code only, and is scrubbed before it leaves.
"""

from __future__ import annotations

import email.utils
import http.client
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterable

MAX_BODY = 1 << 20  # bytes read from any response
REDACTED = "[redacted]"

_TOKEN_PATTERNS = (
    re.compile(r"/bot\d+:[A-Za-z0-9_-]+"),                   # Telegram token inside a URL path
    re.compile(r"\b\d{6,}:[A-Za-z0-9_-]{30,}"),              # bare Telegram token
    re.compile(r"\bxox[a-z]-[A-Za-z0-9-]{6,}"),              # Slack bot, user and app tokens
    re.compile(r"\bxapp-[A-Za-z0-9-]{6,}"),
    re.compile(r"\b[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}"),  # Discord bot token
    re.compile(r"(?i)\b(?:bearer|bot)\s+[A-Za-z0-9._~+/=:-]{8,}"),
)


class ChannelError(Exception):
    """A channel call failed. The message is safe to store and show.

    ``retry_after`` (seconds) is set when the service asked us to wait.
    ``permanent`` marks a failure that retrying the same message cannot fix.
    ``votes`` carries the votes a poll had already read when it failed.
    """

    def __init__(self, message: str, *, retry_after: float = 0.0, permanent: bool = False) -> None:
        super().__init__(message)
        self.retry_after = float(retry_after or 0.0)
        self.permanent = permanent
        self.votes: list[Any] = []


@dataclass
class Reply:
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased names
    data: Any = None                                       # parsed JSON, or None
    text: str = ""


def scrub(text: Any, secrets: Iterable[str] = ()) -> str:
    """Remove tokens from text that is about to be stored, shown or raised."""
    out = str(text)
    for secret in secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, REDACTED)
            quoted = urllib.parse.quote(secret, safe="")
            if quoted != secret:
                out = out.replace(quoted, REDACTED)
    for pattern in _TOKEN_PATTERNS:
        out = pattern.sub(REDACTED, out)
    out = "".join(ch if ch.isprintable() else " " for ch in out)
    return " ".join(out.split())[:300]


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib signature
        return None  # urllib then reports the 3xx as an HTTPError, which call() returns as a Reply


_REMOTE = urllib.request.build_opener(_NoRedirect)
_LOCAL = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def call(method: str, url: str, *, headers: dict[str, str] | None = None, body: Any = None,
         timeout: float = 8.0, secrets: Iterable[str] = (), require_https: bool = True) -> Reply:
    """Send one request. Returns a Reply for any HTTP status; raises ChannelError when no reply arrived."""
    secrets = tuple(secrets)
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        raise ChannelError("invalid URL", permanent=True) from None
    if parts.scheme not in ("http", "https") or not host:
        raise ChannelError("unsupported URL: only http and https are allowed", permanent=True)
    local = is_loopback(host)
    if parts.scheme == "http" and require_https and not local:
        raise ChannelError("refusing to send a token over plain http", permanent=True)

    send_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        send_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    try:
        request = urllib.request.Request(url, data=data, headers=send_headers, method=method)
        with (_LOCAL if local else _REMOTE).open(request, timeout=timeout) as response:
            status = int(response.status)
            reply_headers = {name.lower(): value for name, value in response.headers.items()}
            raw = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as err:
        status = int(err.code)
        reply_headers = {name.lower(): value for name, value in (err.headers.items() if err.headers else [])}
        try:
            raw = err.read(MAX_BODY + 1)
        except (OSError, http.client.HTTPException, ValueError):
            raw = b""
        finally:
            err.close()
    except ValueError:
        # Raised for a malformed URL or header value. Its text can quote the header, so it is not passed on.
        raise ChannelError("network error: the request could not be built") from None
    except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
        reason = getattr(err, "reason", err)
        raise ChannelError(scrub(f"network error: {type(reason).__name__}: {reason}", secrets)) from None

    text = raw[:MAX_BODY].decode("utf-8", errors="replace")
    parsed = None
    if text.strip():
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
    return Reply(status=status, headers=reply_headers, data=parsed, text=text)


def retry_after(reply: Reply, default: float = 30.0) -> float:
    """Seconds to wait after a 429: the Retry-After header, or the body field Discord and Telegram send."""
    waits: list[float] = []
    header = reply.headers.get("retry-after", "").strip()
    if header:
        try:
            waits.append(float(header))
        except ValueError:
            try:
                waits.append(email.utils.parsedate_to_datetime(header).timestamp() - time.time())
            except (TypeError, ValueError, OverflowError):
                pass
    if isinstance(reply.data, dict):
        parameters = reply.data.get("parameters")
        nested = parameters.get("retry_after") if isinstance(parameters, dict) else None
        for value in (reply.data.get("retry_after"), nested):
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                waits.append(float(value))
    wait = max(waits) if waits else default
    return min(max(wait, 1.0), 3600.0)
