"""Independent offline gates using OpenSSH signatures. The worker has no signing path."""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .model import HEX, PERSISTENCE, canonical, check_policy, digest, exact, name, require
from .persistence import policy_binding
from .policy import qualify

ROLES = ("validation", "approval", "publication", "witness", "recovery")
LIFETIME = 86400


def pins(trust):
    keys = trust["keys"]
    exact(keys, ROLES)
    for key in keys.values():
        parts = key.split()
        require(len(parts) == 2 and parts[0] == "ssh-ed25519" and key == " ".join(parts),
                "expected a single pinned Ed25519 key without a comment")
        binary = base64.b64decode(parts[1], validate=True)
        require(len(binary) == 51 and binary.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
                and base64.b64encode(binary).decode() == parts[1], "invalid Ed25519 public key")
    require(len(set(keys.values())) == len(ROLES), "roles must use distinct keys")
    name(trust["tenant"])
    name(trust["canary"])
    return keys


def signing_tool():
    """Use one installed OpenSSH distribution for key generation, signing and verification."""
    if os.name == "nt" and os.environ.get("ProgramFiles"):
        # Windows inbox OpenSSH versions vary in support for -Y. Git for Windows
        # ships a current portable build in its administrator-owned directory.
        portable = Path(os.environ["ProgramFiles"]) / "Git" / "usr" / "bin" / "ssh-keygen.exe"
        if portable.is_absolute() and portable.is_file():
            return str(portable)
    return shutil.which("ssh-keygen")


def _ssh(role, body, flags):
    tool = signing_tool()
    require(tool and role in ROLES, "OpenSSH signing tools required")
    data = canonical(body)
    require(len(data) <= 131072, "oversized statement")
    allowed = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "PROGRAMDATA",
               "PROGRAMFILES", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME", "COMSPEC")
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    proc = subprocess.run([tool, "-q", "-Y", flags[0], "-n", "dynamic-immunity.control." + role,
                           *flags[1:]], input=data, capture_output=True, timeout=10, env=env)
    require(proc.returncode == 0, f"OpenSSH {flags[0]} rejected (exit {proc.returncode})")
    return proc.stdout


def sign(role, body, key_path):
    key = Path(key_path).resolve(strict=True)
    return _ssh(role, body, ["sign", "-f", key.as_posix()]).decode("ascii").replace("\r\n", "\n")


def verify(role, body, signature, trust):
    pub = pins(trust)[role]
    require(type(signature) is str and len(signature) <= 2048 and signature.startswith("-----BEGIN SSH SIGNATURE-----"),
            "invalid detached signature")
    with tempfile.TemporaryDirectory() as path:
        allowed, proof = Path(path) / "pinned", Path(path) / "signature"
        allowed.write_bytes(f"{role} {pub}\n".encode("ascii"))
        proof.write_bytes(signature.encode("ascii"))
        _ssh(role, body, ["verify", "-f", allowed.as_posix(), "-I", role, "-s", proof.as_posix()])


def validate(candidate, evidence, trust, key, now, prior=None):
    """Run on the independent evaluator, with previously unseen local evidence."""
    audit = qualify(candidate, evidence, prior)
    if any(PERSISTENCE in c for c in candidate["policy"]["clauses"]):
        require("inventory" in trust, "review the inventory binding first")
        audit["inventory"] = policy_binding(trust)
    body = {"policy": candidate["policy"], "audit": audit, "issued": int(now),
            "expires": int(now) + LIFETIME, "canary": trust["canary"]}
    packet = {"body": body, "validation": sign("validation", body, key)}
    check_validation(packet, trust, now)
    return packet


def check_validation(packet, trust, now, *, installed=False):
    exact(packet, ("body", "validation"))
    body = packet["body"]
    exact(body, ("policy", "audit", "issued", "expires", "canary"))
    # Registered product adapters have a separate, pinned contract. A normal
    # control release must never substitute for an enrollment or vice versa.
    if "registration" not in trust:
        check_policy(body["policy"])
    require(body["policy"]["tenant"] == trust["tenant"] and body["canary"] == trust["canary"],
            "trust boundary mismatch")
    require(type(body["issued"]) is int and type(body["expires"]) is int
            and body["expires"] == body["issued"] + LIFETIME, "invalid deployment deadline")
    if not installed:
        require(body["issued"] <= now < body["expires"], "outside deployment window")
    verify("validation", body, packet["validation"], trust)
    if "registration" in trust:
        from ..onboarding.trial import check_packet
        check_packet(body, trust)
        return body["policy"]
    audit = body["audit"]
    if any(PERSISTENCE in c for c in body["policy"]["clauses"]):
        require("inventory" in trust and audit.get("inventory") == policy_binding(trust),
                "unapproved inventory binding")
    require(HEX.fullmatch(audit["dataset"]) and audit["after"]["detected"] > audit["before"]["detected"]
            and not audit["after"]["false_positive"] and not audit["after"]["missed"], "rejected audit")
    return body["policy"]


def request(packet, trust, outbox, now):
    policy = check_validation(packet, trust, now)
    binding = digest(packet)
    payload = {"action": "control", "binding": binding, "revision": policy["revision"], "tenant": policy["tenant"]}
    if "registration" in trust:
        audit = packet["body"]["audit"]["after"]
        system = policy["system"]
        peer = policy["mapping"].get("review", {}).get("author", "none")
        bindings = sorted(policy.get("interface", {}).get("operations", {}))
        return outbox.request_approval("control", f"Review {system} adapter v{policy['revision']}",
            f"Mode {policy['mode']}. Targets {', '.join(policy['targets'])}. Writer {policy['mapping']['author']}. "
            f"Second decoder {peer}. API operations {', '.join(bindings) or 'none'}. "
            f"Arena reviewed {audit['rows']} cases with {audit['false_positive']} false positives. "
            f"Pilot {packet['body']['canary']}. Reviewed digest {binding}.", {**payload, "system": system})
    context = ""
    if any(PERSISTENCE in c for c in policy["clauses"]):
        context = ("Repeated unapproved access plus independent live evidence. "
                   f"Inventory binding {packet['body']['audit']['inventory']}. ")
    return outbox.request_approval("control", f"Review defence policy {policy['tenant']} v{policy['revision']}",
                                   f"Targets {', '.join(policy['targets'])}. Containment {policy['ttl']} seconds. "
                                   f"{context}Canary {packet['body']['canary']}. Reviewed digest {binding}. "
                                   "A separate approval signature is required before publication.", payload)


def acknowledged(outbox, identifier, binding, now):
    row = outbox.get(identifier)
    require(row and row.get("kind") == "control" and outbox.verify(row) and row["decision"] == "approved"
            and row["payload"].get("action") == "control" and row["payload"].get("binding") == binding
            and row["created"] <= row["resolved_at"] <= now < row["expires"], "missing live approval")
    return row


def approve(packet, trust, outbox, identifier, key, now):
    check_validation(packet, trust, now)
    row = acknowledged(outbox, identifier, digest(packet), now)
    decision = {"grant": digest(packet), "ticket": digest(row["id"]), "approved": int(now)}
    signed = {"validated": packet, "decision": decision, "approval": sign("approval", decision, key)}
    check_approval(signed, trust, now)
    return signed


def check_approval(signed, trust, now, *, installed=False):
    exact(signed, ("validated", "decision", "approval"))
    packet = signed["validated"]
    policy = check_validation(packet, trust, now, installed=installed)
    decision = signed["decision"]
    exact(decision, ("grant", "ticket", "approved"))
    require(decision["grant"] == digest(packet) and HEX.fullmatch(decision["ticket"])
            and packet["body"]["issued"] <= decision["approved"] < packet["body"]["expires"]
            and (installed or decision["approved"] <= now), "invalid approval binding")
    verify("approval", decision, signed["approval"], trust)
    return policy


def check_witness(attestation, signed, trust, now, *, installed=False):
    exact(attestation, ("health", "witness"))
    health = attestation["health"]
    exact(health, ("grant", "canary", "start", "end", "samples", "errors", "rounds"))
    require(health["grant"] == digest(signed) and health["canary"] == trust["canary"]
            and health["rounds"] >= 2 and health["samples"] >= 4 and health["errors"] == 0
            and health["start"] >= signed["decision"]["approved"]
            and health["end"] - health["start"] >= max(30, trust.get("soak_seconds", 60))
            and (installed or 0 <= now - health["end"] <= 300), "insufficient or stale canary evidence")
    verify("witness", health, attestation["witness"], trust)


def publish(signed, trust, key, now, attestation=None):
    check_approval(signed, trust, now)
    if attestation is not None:
        check_witness(attestation, signed, trust, now)
    body = {"signed": signed, "ring": "canary" if attestation is None else "fleet", "proof": attestation}
    artifact = {"release": body, "publication": sign("publication", body, key)}
    verify_release(artifact, trust, now)
    return artifact


def verify_release(artifact, trust, now, *, installed=False):
    exact(artifact, ("release", "publication"))
    body = artifact["release"]
    exact(body, ("signed", "ring", "proof"))
    verify("publication", body, artifact["publication"], trust)
    policy = check_approval(body["signed"], trust, now, installed=installed)
    if body["ring"] == "fleet":
        check_witness(body["proof"], body["signed"], trust, now, installed=installed)
    else:
        require(body["ring"] == "canary" and body["proof"] is None, "invalid rollout stage")
    return policy
