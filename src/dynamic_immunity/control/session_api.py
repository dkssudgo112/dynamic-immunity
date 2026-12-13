"""Mount this optional WSGI application behind the product's internal HTTPS management listener."""
from __future__ import annotations

import hmac
from http import HTTPStatus

from ..onboarding import oauth, sources
from .model import canonical, require, secret
from .session_products import application_path, application_sessions


class SessionAPI:
    """Owner callbacks: snapshot() returns a complete list, disconnect_if_current(row) must be atomic."""

    def __init__(self, kind, application, reader_env, snapshot, *, writer_env=None, disconnect_if_current=None):
        self.path = application_path(kind, application)
        require(oauth.KEY.fullmatch(reader_env) and callable(snapshot))
        require((writer_env is None and disconnect_if_current is None) or
                (writer_env and oauth.KEY.fullmatch(writer_env) and writer_env != reader_env
                 and callable(disconnect_if_current)))
        self.reader, self.writer = reader_env, writer_env
        self.snapshot, self.disconnect = snapshot, disconnect_if_current

    def _handle(self, environ):
        method, path = environ.get("REQUEST_METHOD"), environ.get("PATH_INFO")
        reading = method == "GET" and path == self.path + "/sessions"
        writing = self.writer and method == "POST" and path == self.path + "/disconnect"
        if not (reading or writing) or environ.get("QUERY_STRING") or environ.get("CONTENT_LENGTH") not in (
                None, "", "0") or environ.get("HTTP_TRANSFER_ENCODING"):
            return 404, b""
        grant = secret(self.reader)
        if writing:
            writer = secret(self.writer)
            require(not hmac.compare_digest(grant, writer))
            grant = writer
        auth = environ.get("HTTP_AUTHORIZATION", "").encode("ascii")
        if not hmac.compare_digest(auth, b"Bearer " + grant):
            return 403, b""
        payload = {"scope": self.path, "sessions": self.snapshot()}
        sessions = list(application_sessions(self.path, payload))
        body = canonical(payload)
        require(len(body) <= sources.LIMIT)
        if reading:
            return 200, body
        expected = environ.get("HTTP_IF_MATCH", "")
        # The client cannot supply a path, native user ID, command or mutation body.
        matches = [s for s in sessions if s.state == "active" and s.condition(self.path) == expected]
        if len(matches) != 1:
            return 412, b""
        item = matches[0]
        row = {"actor": item.actor, "ref": item.sid, "started": item.started, "state": item.state}
        return (204 if self.disconnect(row) is True else 412), b""

    def __call__(self, environ, start_response):
        try:
            status, body = self._handle(environ)
        except Exception:  # noqa: BLE001 - isolate owner callbacks at the HTTP boundary
            # No exception text from a product database belongs in the response.
            status, body = 503, b""
        headers = [("Cache-Control", "no-store")]
        if status != 204:
            headers.extend([("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
        start_response(f"{status} {HTTPStatus(status).phrase}", headers)
        return [body]
