"""Local operator commands. All sensitive references are read from stdin, never command arguments."""
from __future__ import annotations

import sys

from . import credential_response as response
from .model import digest, exact, parse, require
from .service import read


def register(command):
    command("object-check", "veto an authenticated operation from a trusted local hook on stdin")
    command("object-validate", "check independent object access examples and sign", "examples", "key")
    command("credential-witness", "attest a confirmed issuer alert from stdin", "key")
    command("credential-validate", "independently verify the issuance reference from stdin", "alert", "key")
    command("object-request", "request an object deployment or single-issuance revocation", "packet")
    command("object-approve", "countersign an approved object action", "packet", "identifier", "key").add_argument(
        "--digest", required=True)
    command("object-apply", "apply one signed decision, reading a revocation reference from stdin", "signed")
    command("credential-reconcile", "read back one issuance from stdin without writing", "identifier")
    command("object-status", "show redacted access incidents and credential receipts")


def _input():
    return parse(sys.stdin.buffer.read(8193), 8192)


def _reference():
    data = _input()
    exact(data, ("ref",))
    return data["ref"]


def run(args, site, box):
    access = site.objects
    require(args.config and access and access.mode == "gateway", "use an explicit gateway site configuration")
    op = args.operation
    if op == "object-check":
        context = _input()
        require(context["target"] in access.actions, "unregistered object operation")
        return site.check(context)
    if op == "object-validate":
        return response.validate_access(access, read(args.examples), args.key)
    if op == "credential-witness":
        return response.witness(access, _input(), args.key)
    if op == "credential-validate":
        return response.validate_credential(access, read(args.alert), _reference(), args.key)
    if op == "object-request":
        packet = read(args.packet)
        identifier = response.request(access, packet, box)
        box.pump(deliver_only=True)
        return {"approval": identifier, "digest": digest(packet)}
    if op == "object-approve":
        return response.approve(access, read(args.packet), box, args.identifier, args.digest, args.key)
    if op == "object-apply":
        signed = read(args.signed)
        ref = _reference() if signed["packet"]["body"]["operation"] == "revoke" else None
        require(digest(read(args.config)) == digest(site.cfg), "reload changed configuration")
        return response.apply(access, signed, box, ref=ref)
    if op == "credential-reconcile":
        return response.reconcile(access, args.identifier, _reference())
    require(op == "object-status")
    return response.status(access)
