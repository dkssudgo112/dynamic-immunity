"""Generic webhook: POST one JSON document per message. Notify-only, it can never approve.

The URL comes from ``url`` or from the environment variable named by
``url_env`` (use that when the URL itself is a secret, as with chat "incoming
webhook" URLs). If ``token_env`` names a variable that is set, its value is
sent as ``Authorization: Bearer ...``. Errors name the host only, never the
full URL.
"""

from __future__ import annotations

import os
import urllib.parse
from typing import Any

from .base import Channel, Message
from .transport import ChannelError, is_loopback


class WebhookChannel(Channel):
    kind = "webhook"
    approval_capable = False
    default_token_env = ""
    token_required = False
    require_https = False  # an internal collector on plain http is the operator's choice

    def _url(self) -> str:
        name = str(self.settings.get("url_env") or "")
        if name:
            return os.environ.get(name, "").strip()
        return str(self.settings.get("url") or "").strip()

    def secrets(self) -> tuple[str, ...]:
        url = self._url()
        try:
            path = urllib.parse.urlsplit(url).path if url else ""
        except ValueError:
            path = ""
        return tuple(value for value in (self.token(), url, path if len(path) > 8 else "") if value)

    def config_problem(self) -> str:
        if not self.settings.get("url") and not self.settings.get("url_env"):
            return "webhook: 'url' is not set"
        return ""

    def problem(self) -> str:
        issue = self.config_problem()
        if issue:
            return issue
        url = self._url()
        if not url:
            return f"environment variable {self.settings.get('url_env')} is not set"
        try:
            parts = urllib.parse.urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            return "webhook: the URL is not valid"
        if parts.scheme not in ("http", "https") or not host:
            return "webhook: the URL must start with http:// or https://"
        if self.token() and parts.scheme == "http" and not is_loopback(host):
            return "webhook: refusing to send a token over plain http"
        return ""

    def send(self, message: Message) -> dict[str, Any]:
        document: dict[str, Any] = {
            "ts": message.ts,
            "kind": message.kind,
            "title": message.title,
            "body": message.body,
            "severity": message.severity,
            "incident": message.incident,
            "fields": dict(message.fields),
        }
        if message.approval_id:
            document["approval_id"] = message.approval_id
        if message.untrusted:
            document["untrusted"] = message.untrusted  # already neutralized, and kept apart from title and body
        url = self._url()
        host = urllib.parse.urlsplit(url).hostname or "?"
        headers = {"Authorization": f"Bearer {self.token()}"} if self.token() else {}
        try:
            reply = self.request("POST", url, headers=headers, body=document)
        except ChannelError as exc:
            raise ChannelError(f"{exc} (host {host})", retry_after=exc.retry_after, permanent=exc.permanent) from None
        if reply.status >= 400:
            raise ChannelError(f"webhook: HTTP {reply.status} from {host}",
                               permanent=reply.status in (400, 404, 405, 413))
        return {"status": reply.status}
