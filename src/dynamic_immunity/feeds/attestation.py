"""A separate site verifier corroborates impact, fixes, artifact and test bindings.

The collector never signs, copies or derives a verdict from its network inputs.
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from ..control.gaps import read_object
from ..control.model import HEX, Refused, canonical, digest, exact, mac, name, parse, require, secret
from .response import IDENTIFIER, PACKAGE, TOKEN

DOMAIN = "di.watch.verification.v1"
SUBJECT = ("service", "ecosystem", "package", "version", "runtime_sha256")
LIMIT = 65536


class InvalidWitness(Refused):
    """Only fixed failure codes from the verifier are safe to publish."""


def _identifier(value):
    require(IDENTIFIER.fullmatch(value) and value == value.upper())
    return value


def _validate(report):
    exact(report, (*SUBJECT, "update", "serial", "issued", "expires", "advisories", "release", "protections"))
    name(report["service"])
    name(report["update"])
    require(HEX.fullmatch(report["runtime_sha256"]) and TOKEN.fullmatch(report["ecosystem"])
            and TOKEN.fullmatch(report["version"]) and PACKAGE.fullmatch(report["package"]))
    require(all(type(report[k]) is int for k in ("serial", "issued", "expires"))
            and 0 < report["serial"] < 2**63 and 0 < report["expires"] - report["issued"] <= 86400)
    records = report["advisories"]
    require(type(records) is list and len(records) <= 128)
    ids = set()
    for row in records:
        exact(row, ("id", "fixed"))
        ids.add(_identifier(row["id"]))
        versions = row["fixed"]
        require(type(versions) is list and versions == sorted(set(versions))
                and all(TOKEN.fullmatch(v) for v in versions))
    require(len(ids) == len(records))
    if report["release"] is not None:
        release = report["release"]
        exact(release, ("version", "sha256"))
        require(TOKEN.fullmatch(release["version"]) and HEX.fullmatch(release["sha256"]))
    require(isinstance(report["protections"], dict) and len(report["protections"]) <= 32)
    for key, panel in report["protections"].items():
        name(key)
        exact(panel, ("advisory", "training", "validation"))
        require(panel["advisory"] in ids and panel["training"] != panel["validation"]
                and all(HEX.fullmatch(panel[k]) for k in ("training", "validation")))


def attest(key_env, report, panels=()):
    """For the independent verifier only. Paths stay local and never enter the envelope."""
    protections = dict(report["protections"])
    for key, training, validation in panels:
        require(name(key) not in protections)
        pins = {}
        binding = None
        for group, path in (("training", training), ("validation", validation)):
            path = Path(path)
            require(not path.is_symlink() and path.is_file())
            with path.open("rb") as stream:
                raw = stream.read(1048577)
            data = parse(raw, 1048576)
            exact(data, ("binding", "cases"))
            require(binding is None or data["binding"] == binding)
            binding = data["binding"]
            require(all(binding[k] == report[k] for k in ("service", "version", "runtime_sha256")))
            pins[group] = hashlib.sha256(raw).hexdigest()
        protections[key] = dict(pins, advisory=binding["advisory"])
    report = dict(report, protections=protections)
    _validate(report)
    signed = dict(report=report, mac=mac(secret(key_env), [DOMAIN, report]))
    require(len(canonical(signed)) <= LIMIT)
    return signed


def read(engine, update, spec):
    """Persist the highest authentic revision even if the new verdict withdraws a match."""
    config = spec["witness"]
    exact(config, ("file", "key_env"))
    require(Path(config["file"]).is_absolute())
    packet = read_object(config["file"], LIMIT)
    exact(packet, ("report", "mac"))
    report = packet["report"]
    if not HEX.fullmatch(packet["mac"]) or not hmac.compare_digest(
            packet["mac"], mac(secret(config["key_env"]), [DOMAIN, report])):
        raise InvalidWitness("witness_invalid")
    _validate(report)
    now = engine.clock()
    require(report["update"] == update and report["service"] == spec["service"] and report["issued"] <= now)
    key = "watch:serial:" + name(update)
    stamp = dict(serial=report["serial"], hash=digest(report))
    with engine.store.atomic():
        engine.store._run("UPDATE kv SET value=value WHERE key=?", (key,))
        last = engine.store.get(key)
        if last and stamp != last and stamp["serial"] <= last["serial"]:
            raise InvalidWitness("witness_rollback")
        if stamp != last:
            engine.store.put(key, stamp)
    if now >= report["expires"]:
        raise InvalidWitness("witness_expired")
    return report


def assess(engine, spec, case, rows, candidate, protection):
    """Do not let one valid CVE corroborate a different record or its claimed release."""
    try:
        report = read(engine, case["name"], spec)
    except InvalidWitness as error:
        return str(error)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
        return "witness_unavailable"
    if any(report[k] != case[k] for k in SUBJECT):
        return "witness_conflict" if rows else "witness_unavailable"
    records = report["advisories"]
    covered = set()
    for row in rows:
        aliases = {v.upper() for v in [row["id"], *row.get("aliases", [])]}
        proofs = [r for r in records if r["id"] in aliases]
        if len(proofs) != 1 or proofs[0]["fixed"] != sorted(set(row.get("releases", []))):
            return "witness_conflict"
        covered.add(proofs[0]["id"])
    if len(covered) != len(records):
        return "witness_conflict"
    case["corroborated"] = sorted(covered)
    if protection:
        slot, plan = protection
        expected = dict(advisory=plan["advisory"], training=plan["training"]["sha256"],
                        validation=plan["validation"]["sha256"])
        if report["protections"].get(slot) != expected:
            return "witness_conflict"
        # A disputed binary has no bearing on an independently tested temporary veto.
        return "verified"
    if candidate and report["release"] != {k: candidate[k] for k in ("version", "sha256")}:
        return "release_conflict"
    return "verified"


def bind(engine, key, plan, entry, *, context=None):
    """Resolve a fixed, operator-owned slot. Only IDs and hashes can vary between bulletins."""
    spec = entry["response"]
    require("witness" in spec and plan["author"] in ("local", "ai", "auto"))
    require(not hmac.compare_digest(secret(spec["witness"]["key_env"]), secret(plan["health_env"])),
            "separate verification and health keys required")
    report = read(engine, plan["update"], spec)
    require(all(report[k] == entry["watch"][k] for k in ("package", "ecosystem")))
    if context is not None:
        require(all(report[k] == context["binding"][k] for k in ("service", "version", "runtime_sha256")))
    proof = report["protections"].get(key)
    require(proof, "independent tests required")
    if plan["advisory"] != "auto":
        require(plan["advisory"] == proof["advisory"]
                and all(plan[k]["sha256"] == proof[k] for k in ("training", "validation")),
                "independent tests changed")
        return plan
    resolved = dict(plan, advisory=proof["advisory"])
    for group in ("training", "validation"):
        exact(plan[group], ("file",))
        resolved[group] = dict(plan[group], sha256=proof[group])
    return resolved
