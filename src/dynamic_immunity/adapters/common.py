"""What every server adapter has to read the same way: which headers a request has, and whose it is."""

from __future__ import annotations

from typing import Any, Iterable, Mapping


def combined(pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The headers of a request with one value a name, whatever its case and however often it came.

    A request may carry a name twice, or in two spellings. The application gets both lines; a dict
    keeps the last. Between the two a client could show the guard one Content-Type and the
    application another, or put a credential in a line the guard never read. The values are joined
    the way HTTP joins them, with ``", "``, and cookies with ``"; "``. The first spelling of the
    name is kept.
    """
    out: dict[str, str] = {}
    spelled: dict[str, str] = {}
    for name, value in pairs:
        key = name.lower()
        if key in spelled:
            out[spelled[key]] += ("; " if key == "cookie" else ", ") + value
        else:
            spelled[key] = name
            out[name] = value
    return out


def client_address(peer: str, forwarded: str, server: Mapping[str, Any]) -> str:
    """Whose request this is: the peer, unless a proxy stands in front (``server.trust_forwarded_for``).

    Then it is the address that proxy added to ``X-Forwarded-For``, which is the last one. Whatever
    stands before it came with the request, so the client wrote it: read from the front, as this
    was until 0.0.2, a client behind a proxy that appends chose its own address with every request,
    and was a new client each time. With several proxies in front that each add one
    (``server.forwarded_hops``), it is that many from the end.
    """
    if not server.get("trust_forwarded_for") or not forwarded:
        return peer
    addresses = [address.strip() for address in forwarded.split(",")]
    try:
        hops = max(1, int(server.get("forwarded_hops") or 1))
    except (TypeError, ValueError):
        hops = 1
    return addresses[max(0, len(addresses) - hops)] or peer
