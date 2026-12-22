"""Authenticated local pre-operation checks for applications and existing tool adapters."""
from __future__ import annotations

import base64
import hmac
import secrets
from http.client import HTTPConnection

from .model import SUBJECTS, TARGETS, canonical, mac, require, secret


def permits(config, target, **identities):
    """Trust only a fresh, signed response to this exact operation. No redirects or proxy discovery."""
    if not set(identities) <= set(SUBJECTS):
        return False
    return _ask(config, {"target": target, **identities})


def permits_object(config, *, target, actor, resource, action, credential, **context):
    """Called by an authenticating gateway, with the issuer's reference, never a bearer secret."""
    if not set(context) <= {"asset", "session"}:
        return False
    return _ask(config, {"tenant": config.get("tenant"), "system": config.get("system"),
                         "target": target, "actor": actor, "resource": resource, "action": action,
                         "credential": credential, **context})


def permits_record(config, event, *, actor, target):
    """Bind a product's authenticated pre-operation context to the site's signed verdict."""
    return _ask(config, {"target": target, "actor": actor, "event": event,
                         "tenant": config.get("tenant"), "system": config.get("system")})


def permits_operation(config, request):
    """A generated hook signs the exact operation and payload checked by the registered site."""
    return _ask(config, request)


def approved_revision(config, request):
    """Return the authenticated revision of this exact admission decision, or None on any failure."""
    decision = _ask(config, request, receipt=True)
    return decision if type(decision) is int and decision > 0 else None


def command_verdict(config, tenant, event):
    """A veto and a transport failure both refuse dispatch. Only the former is a verified decision."""
    request = {"tenant": tenant, "system": config["system"], "contract": config["contract"],
               "actor": event["actor"], "target": event["event"], "event": event}
    return _ask(config, request, command=True)


def _ask(config, request, *, receipt=False, command=False):
    connection = None
    try:
        key = secret(config["key_env"])
        require(type(config["port"]) is int and 1 <= config["port"] <= 65535)
        require(request["target"] in TARGETS)
        encoded = base64.b64encode(canonical(request)).decode("ascii")
        require(len(encoded) <= 8192)
        nonce = secrets.token_hex(32)
        proof = mac(key, ["check-v1", nonce, encoded])
        connection = HTTPConnection("127.0.0.1", config["port"], timeout=.5)
        connection.request("GET", "/check", headers={"X-DI-Nonce": nonce, "X-DI-Context": encoded, "X-DI-Proof": proof})
        response = connection.getresponse()
        if command:
            version = int(response.getheader("X-DI-Revision", ""))
            require(0 < version < 2**53 and response.status in (204, 403))
            expected = mac(key, ["command-v1", proof, response.status, version])
            require(hmac.compare_digest(response.getheader("X-DI-Command", ""), expected))
            return {"denied": response.status == 403, "revision": version}
        expected = mac(key, ["verdict-v1", proof, 204])
        require(response.status == 204 and hmac.compare_digest(response.getheader("X-DI-Proof", ""), expected))
        if receipt:
            version = int(response.getheader("X-DI-Revision", ""))
            require(0 < version < 2**53 and hmac.compare_digest(
                response.getheader("X-DI-Release", ""), mac(key, ["release-v1", proof, 204, version])))
            return version
        return True
    except Exception:
        return False
    finally:
        if connection:
            connection.close()


def permits_tool(settings, mcp=False):
    # The agent and its tool arguments never choose the authenticated operator.
    actor = settings.get("actor")
    return permits(settings, "agent.tool", actor=actor) and (not mcp or permits(settings, "mcp.call", actor=actor))
