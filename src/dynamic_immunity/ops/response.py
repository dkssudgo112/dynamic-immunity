"""One service, one frozen remedy, one normal approval. Nothing from the news is executable."""
from __future__ import annotations

import json
import os
import time

from .. import knowledge
from .. import config
from ..control.model import HEX, NAME, Refused, digest, require
from ..feeds import response as evidence
from . import staging, update

PREFIX = "response:"
FAILURES = (OSError, ValueError, AttributeError, TypeError, KeyError, OverflowError, RecursionError)


def _entry(engine, name):
    entry = update.registered(engine).get(name)
    require(NAME.fullmatch(name) and isinstance(entry, dict) and isinstance(entry.get("response"), dict),
            "no such response plan")
    return entry


def _configured(engine, name, entry):
    disk = config.load(engine.home)
    require(digest(disk.get("updates", {}).get(name)) == digest(entry)
            and digest(disk.get("advisory_watch")) == digest(engine.config.get("advisory_watch"))
            and ("advisory_watch" in disk) == ("advisory_watch" in engine.config)
            and digest(disk.get("feeds")) == digest(engine.config.get("feeds")), "reload changed configuration")


def _validate(engine, name, entry):
    _configured(engine, name, entry)
    require(update._valid(entry) and all(k in entry for k in ("verify", "rollback", "verify_recovery")),
            "deployment, verification, rollback and recovery checks required")
    spec = entry["response"]
    require(type(spec.get("checks", 3)) is int and 1 <= spec.get("checks", 3) <= 20)
    require(type(spec.get("interval", 5)) is int and 0 <= spec.get("interval", 5) <= 60)
    require(0 < entry.get("timeout", 300) <= 3600)
    hooks = spec.get("hooks", [])
    require(type(hooks) is list and len(hooks) <= 16)
    for pin in hooks:
        evidence.read_pin(pin, staging.LIMIT)


def _bind(entry, case):
    candidate = evidence.release(entry["response"])
    require(candidate and digest(candidate) == case["release"], "release changed")
    return dict(entry, response=dict(entry["response"], candidate=candidate))


def _key(name):
    return PREFIX + "current:" + name


def status(engine, outbox, name, case_id=None):
    """Retain prior evidence even when the latest refresh was inconclusive."""
    row = engine.store.get(_key(name), {"name": name, "state": "not_checked"})
    if case_id:
        require(HEX.fullmatch(case_id), "invalid incident reference")
        if row.get("case", {}).get("case") != case_id:
            row = engine.store.get(PREFIX + "archive:" + case_id)
            require(row and row.get("name") == name, "unknown incident reference")
    approval = row.get("approval")
    if approval:
        result = engine.store.get("update-run:" + approval)
        decision = outbox.get(approval) if outbox else None
        if decision:
            row["decision"] = decision["status"]
        if result:
            row["outcome"] = result
            if result.get("done"):
                row["state"] = "deployed"
            elif result.get("recovered"):
                row["state"] = "recovered"
            elif "rolled_back" in result:
                row["state"] = "recovery_unconfirmed"
            else:
                row["state"] = "deployment_uncertain" if result["state"] == "started" else "deployment_refused"
        elif decision:
            row["state"] = "awaiting_approval" if decision["status"] == "pending" else decision["status"]
        else:
            row["state"] = "decision_unavailable"
    if not case_id:
        row["last_scan"] = engine.store.get(PREFIX + "scan:" + name)
    return row


def _body(case, receipt, entry):
    gaps = case["detections"]
    summary = (
        f"Service {case['service']} ({case['exposure']}) | {case['ecosystem']} {case['package']} "
        f"{case['version']} -> {case['target']}\n"
        f"Case {case['case']}\nIDs {', '.join(case['ids'][:5])} ({len(case['ids'])} total)\n"
        f"Source findings {len(case['source']['findings'])} | detector evidence {gaps['state']} | "
        f"confirmed misses {gaps.get('missed', 'unknown')}\n"
        f"Qualified {receipt['mode']} ({receipt['change']}) | {', '.join(receipt['steps'])}\n"
        f"SHA256 {receipt['artifact']}\n"
    )
    for field in ("command", "verify", "rollback", "verify_recovery", "cwd", "timeout"):
        if field in entry:
            summary += f"{field} = {json.dumps(entry[field], ensure_ascii=True)}\n"
    require(len(summary) <= 1500, "approval description too long")
    return summary


def _request(engine, outbox, name, entry, case, receipt):
    require(outbox is not None and outbox.store is engine.store, "local approval store required")
    payload = dict(action="update", name=name, command_sha256=update._digest(entry),
                   disk_sha256=update._disk_digest(engine, name),
                   feeds_sha256=update._digest(engine.config.get("feeds", {})),
                   advisory=dict(source=case["origin"], event="vulnerability", ecosystem=case["ecosystem"],
                                 package=case["package"], version=case["version"], ids=case["ids"]),
                   response=dict(case=case["case"], evidence=digest(case), qualified=receipt))
    return outbox.request_approval("update", f"Deploy verified update for {case['service']}?",
                                   _body(case, receipt, entry), payload)


def _refresh(engine, outbox, name, focus, prepare, automated):
    entry = _entry(engine, name)
    _configured(engine, name, entry)
    case = evidence.inspect(engine, name, focus)
    key = _key(name)
    stamp = int(engine.clock())
    scan = dict(at=stamp, state=case["state"], news=bool(focus))
    engine.store.put(PREFIX + "scan:" + name, scan)
    if "case" not in case:
        return case
    revision = digest([case, entry])
    row = dict(name=name, case=case, revision=revision, state=case["state"], observed=stamp)
    with engine.store.atomic():
        # Serialize scheduling and manual preparation, even across separate CLI processes.
        engine.store._run("UPDATE kv SET value=value WHERE key=?", (key,))
        prior = engine.store.get(key, {})
        if prior.get("approval"):
            last = status(engine, outbox, name)
            if prior["revision"] == revision:
                return last
            if last["state"] in ("awaiting_approval", "approved", "deployment_uncertain"):
                return dict(name=name, state="prior_approval_unresolved", approval=prior["approval"], case=case)
        if prior.get("state") == "qualifying" and 0 <= stamp - prior["observed"] < 28800:
            return prior
        if prior.get("revision") == revision and prior.get("state") == "qualification_failed" and automated:
            return prior
        if prior and prior.get("case", {}).get("case") != case["case"]:
            engine.store.put(PREFIX + "archive:" + prior["case"]["case"], prior)
        if prior.get("revision") != revision and outbox and (prepare or automated) and (
                case.get("witness", "verified") == "verified" or prior.get("state") != case["state"]):
            outbox.notify("security.response", f"Review {case['service']} update evidence",
                          f"Case {case['case']} | {case['state']} | {case['exposure']}",
                          severity="critical" if case["priority"] == "urgent" else "warning")
        if prepare and case["state"] == "matched":
            row["state"] = "qualifying"
        engine.store.put(key, row)
        knowledge.record(engine, knowledge.update, row)
    if row["state"] != "qualifying":
        return row

    try:
        _validate(engine, name, entry)
        receipt = staging.qualify(_bind(entry, case), case)
        _validate(engine, name, entry)
        require(evidence.inspect(engine, name, focus) == case, "evidence changed during staging")
        with engine.store.atomic():
            engine.store._run("UPDATE kv SET value=value WHERE key=?", (key,))
            require(engine.store.get(key) == row, "superseded preparation")
            approval = _request(engine, outbox, name, entry, case, receipt)
            row.update(state="awaiting_approval", approval=approval, qualification=receipt)
            engine.store.put(key, row)
    except FAILURES as exc:
        # Fail closed without recording subprocess output, private paths, or arbitrary exception text.
        with engine.store.atomic():
            engine.store._run("UPDATE kv SET value=value WHERE key=?", (key,))
            if engine.store.get(key) != row:
                return dict(name=name, state="superseded")
            row.update(state="qualification_failed", reason=_reason(exc))
            engine.store.put(key, row)
    knowledge.record(engine, knowledge.update, row)
    return row


def _reason(exc):
    if isinstance(exc, Refused):
        return str(exc)
    phases = ("venv", "baseline_install", "compatibility", "isolated_upgrade", "dependency_check", "independent_test")
    if type(exc) is ValueError and str(exc) in {f"{p} {s}" for p in phases for s in ("unavailable", "failed")}:
        return str(exc)
    return "incomplete_or_invalid_evidence"


def run(engine, outbox, *, name=None, focus=(), prepare=False, automated=False):
    names = [name] if name else [k for k, entry in update.registered(engine).items()
                                 if isinstance(entry, dict) and "response" in entry]
    results = []
    for key in names:
        try:
            entry = _entry(engine, key)
            auto = entry["response"].get("automatic", "off")
            if automated and auto not in ("scan", "prepare"):
                continue
            results.append(_refresh(engine, outbox, key, focus, prepare or (automated and auto == "prepare"),
                                    automated))
        except FAILURES as exc:
            problem = dict(name=key, state="incomplete", reason=_reason(exc))
            engine.store.put(PREFIX + "scan:" + key, dict(problem, at=int(engine.clock())))
            results.append(problem)
    return dict(mode="response", results=results)


def deploy(engine, outbox, payload, identifier):
    """Only called after the outbox has authenticated and durably claimed this approval."""
    authorization = outbox.get(identifier)
    require(authorization and authorization["decision"] == "approved" and outbox.verify(authorization)
            and authorization["kind"] == "update" and authorization["payload"] == payload
            and engine.store.get("update-run:" + identifier) == {"state": "started"},
            "approved, claimed update required")
    name = payload["name"]
    entry = _entry(engine, name)
    _validate(engine, name, entry)
    row = engine.store.get(_key(name), {})
    proof = payload["response"]
    require(row.get("approval") == identifier and row.get("qualification") == proof["qualified"])
    require(update._digest(entry) == payload["command_sha256"]
            and update._disk_digest(engine, name) == payload["disk_sha256"]
            and update._digest(engine.config.get("feeds", {})) == payload["feeds_sha256"])
    case = evidence.inspect(engine, name)
    require(case["state"] == "matched" and case["case"] == proof["case"]
            and digest(case) == proof["evidence"], "evidence changed since qualification")
    bound = _bind(entry, case)
    spec = bound["response"]
    require(proof["qualified"]["plan"] == digest(bound)
            and proof["qualified"]["artifact"] == spec["candidate"]["sha256"])
    staging.recheck_inputs(spec)
    with staging.staged_candidate(spec) as target:
        require(engine.clock() < authorization["expires"], "approval expired")
        _validate(engine, name, entry)
        if "witness" in entry["response"]:
            require(evidence.inspect(engine, name) == case, "verification changed before deployment")
        context = json.dumps(dict(service=case["service"], package=case["package"], version=case["version"],
                                  target=case["target"], artifact=str(target), sha256=proof["qualified"]["artifact"],
                                  case=case["case"]), sort_keys=True) + "\n"
        started = time.monotonic()

        def call(phase):
            args = (entry[phase], entry.get("cwd"), entry.get("timeout", 300), context)
            if "witness" in spec:
                # Site deployers use their own credentials, never inherit verifier, health or AI secrets.
                env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC", "LANG") if k in os.environ}
                return update._run(*args, dict(env, PATH=os.defpath))[0]
            return update._run(*args)[0]

        def healthy(phase, version, sha):
            if call(phase) != 0:
                return False
            try:
                current = evidence.runtime(entry, engine.clock())
                return current["version"] == version and current["sha256"] == sha
            except FAILURES:
                return False

        code = call("command")
        result = dict(done=False, exit_code=code, case=case["case"], checks=0, verified=False)
        if code == 0:
            for i in range(spec.get("checks", 3)):
                if i:
                    time.sleep(spec.get("interval", 5))
                if not healthy("verify", case["target"], proof["qualified"]["artifact"]):
                    break
                result["checks"] += 1
            else:
                result.update(done=True, verified=True)
        result["seconds"] = round(time.monotonic() - started, 3)
        if not result["done"]:
            start = time.monotonic()
            result["rolled_back"] = call("rollback") == 0
            if result["rolled_back"]:
                result["recovered"] = healthy("verify_recovery", case["version"], case["runtime_sha256"])
            result["recovery_seconds"] = round(time.monotonic() - start, 3)
        knowledge.record(engine, knowledge.update, row, authorization, result)
        return result
