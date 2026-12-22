"""Site-local WAF policy. Only a qualified, human-approved release may add a veto.

The proxy takes a snapshot at startup. Changing or revoking the policy never
rewrites DI rules, changes the global mode or gives a worker authority to approve.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from urllib.parse import urlsplit

from . import config, waf, waf_install
from .control.model import digest, require

KEY = "waf:policy"
PENDING = "waf:pending"
REVIEWS = "waf:reviews"
KIND = "waf-enforcement"


def origin(upstream):
    url = urlsplit(upstream)
    require(url.scheme in ("http", "https") and url.hostname and url.username is None
            and url.password is None and url.port != 0 and url.path in ("", "/")
            and not url.fragment and not url.query and upstream.isprintable(), "invalid upstream")
    return hashlib.sha256(upstream.encode()).hexdigest()


def _examples(engine, settings):
    normal = [r["example"] for r in engine.store.keeps("server") if r["source"] == "operator"]
    for contract in settings["learning"]["contracts"]:
        require(isinstance(contract, dict), "invalid workflow")
        if contract.get("surface", "server") == "server":
            normal.extend(contract.get("allow", []))
    return normal


def _context(engine, settings=None):
    settings = settings or engine.config
    return digest([settings["server"]["max_inspect_bytes"], _examples(engine, settings)])


def _check_examples(engine, worker, upstream):
    # Keep examples omit wire headers. Restore ordinary HTTP metadata only for
    # these synthetic controls. The labelled validation file is replayed verbatim.
    for example in _examples(engine, engine.config):
        if isinstance(example, str):
            method, _, target = example.strip().partition(" ")
            example = {"method": method if target else "GET", "target": target or method}
        require(isinstance(example, dict) and isinstance(example.get("target"), str))
        body = example.get("body", "")
        if not isinstance(body, str):
            body = json.dumps(body)
        data = body.encode()
        headers = {"host": urlsplit(upstream).netloc, "accept": "*/*", "user-agent": "DI verification"}
        if data:
            headers.update({"content-length": str(len(data)), "content-type": "application/json"})
        extra = example.get("headers", {})
        require(isinstance(extra, dict) and all(isinstance(v, str) for v in extra.values())
                and isinstance(example.get("method", "GET"), str), "invalid protected example")
        headers.update({k.lower(): v for k, v in extra.items()})
        require(len(data) <= min(65536, engine.config["server"]["max_inspect_bytes"])
                and len(example["target"].encode()) <= 8192, "protected example exceeds inspection limit")
        require(not worker.judge(example.get("method", "GET").upper(), example["target"], "HTTP/1.1",
                                 headers, data), "WAF would block a protected workflow")


def validate(engine, box, filename, upstream, on_error="di", timeout_ms=100):
    require(on_error in ("di", "deny") and type(timeout_ms) is int and 1 <= timeout_ms <= 3000,
            "check timeout and failure policy")
    site = origin(upstream)
    context = _context(engine)
    target, pin = waf_install.installed(engine.home)
    with waf.Worker(target) as worker:
        report = waf.replay(engine, filename, worker)
        pairs = report["pairs"]
        normal, restricted = pairs["normal"], pairs["restricted"]
        require(normal["total"] and restricted["total"] and not pairs["unknown"]["total"],
                "provide independent normal and restricted labels for every request")
        require(not (normal["waf_only"] or normal["both"]), "WAF would deny a normal validation request")
        require(restricted["waf_only"] or restricted["both"], "no verified WAF denial")
        _check_examples(engine, worker, upstream)
    proof = dict(pin=pin, version=waf_install.VERSION, origin=site, context=context,
                 on_error=on_error, timeout_ms=timeout_ms, evidence=report["evidence"], pairs=pairs)
    with engine.store.atomic():
        require(_current(engine, proof),
                "site changed during qualification")
        _cancel(engine, box)
        identifier = box.request_approval(
            KIND, "Enable Coraza request blocking on next HTTP proxy start",
            f"Origin digest {site[:16]}, worker {pin[:16]}. "
            f"{normal['total']} normal, {restricted['total']} restricted, "
            f"{restricted['waf_only']} extra detections. No WAF denial on normal controls. "
            f"Budget {timeout_ms} ms. On missing verdict: {on_error}.",
            proof)
        engine.store.put(PENDING, {"id": identifier, "digest": digest(proof)})
    return dict(report, approval=identifier, origin=site, worker=pin, on_error=on_error, timeout_ms=timeout_ms)


def _cancel(engine, box):
    pending = engine.store.get(PENDING)
    if pending:
        box.withdraw(pending["id"])
        engine.store.put(PENDING, None)


def resolve(engine, box, resolved):
    identifier = resolved.get("id")
    result = {"approval": identifier, "done": False}
    if not box or box.store is not engine.store:
        return result
    with engine.store.atomic():
        pending = engine.store.get(PENDING)
        if not pending or pending["id"] != identifier:
            return result
        saved = box.get(identifier)
        if (not saved or saved["kind"] != KIND or not saved["decision"] or not box.verify(saved)
                or saved["decision"] != resolved.get("decision") or saved["payload"] != resolved.get("payload")
                or digest(saved["payload"]) != pending["digest"]):
            return result
        engine.store.put(PENDING, None)
        if saved["decision"] != "approved" or engine.clock() >= saved["expires"]:
            return result
        proof = saved["payload"]
        try:
            if not _current(engine, proof):
                return dict(result, stale=True)
        except (OSError, TypeError, ValueError, KeyError):
            return dict(result, stale=True)
        engine.store.put(KEY, dict(proof, mode="enforce", approval=identifier))
        return dict(result, done=True, restart_required=True)


def _current(engine, policy):
    return (policy["version"] == waf_install.VERSION and policy["context"] == _context(engine)
            and policy["context"] == _context(engine, config.load(engine.home))
            and policy["pin"] == waf_install.installed(engine.home)[1])


def set_mode(engine, box, mode):
    require(mode in ("off", "observe"), "blocking requires validation and approval")
    if mode == "observe":
        prepare_worker(engine.home)
    with engine.store.atomic():
        _cancel(engine, box)
        engine.store.put(KEY, {"mode": mode})
    return {"mode": mode, "restart_required": True}


def prepare_worker(home):
    if not (home / "waf" / "current.json").exists() and waf_install.BUNDLE.is_dir():
        waf_install.install(home, bundled_only=True)
    return waf_install.installed(home)[1]


def configured(engine):
    policy = engine.store.get(KEY)
    if policy is not None:
        return policy
    default = engine.config.get("waf", {"mode": "off"})
    require(isinstance(default, dict) and default.get("mode") in ("off", "observe"),
            "WAF configuration can only select off or observe")
    return {"mode": default["mode"]}


def select(engine, upstream, override=None):
    if override == "off":
        return None
    mode = override or configured(engine)["mode"]
    require(mode in ("off", "observe", "enforce"), "unknown WAF mode")
    if mode == "off":
        return None
    if mode == "enforce" and engine.config["mode"] != "observe":
        # config.json can select observation, never supply a release.
        grant = engine.store.get(KEY)
        require(grant and grant.get("mode") == "enforce" and grant.get("approval")
                and grant["origin"] == origin(upstream) and _current(engine, grant),
                "WAF approval missing or stale for this upstream. Revalidate or select --waf observe/off.")
        return grant
    require(override != "enforce", "an observing site cannot enforce WAF decisions")
    return {"mode": "observe", "pin": prepare_worker(engine.home)}


def review(engine, reference, label):
    """A disagreement gets at most one operator label. No request or model data in this ledger."""
    require(label in waf.LABELS)
    info = waf.status(engine.home)
    session = info.get("last_session", {})
    require(session.get("current_build"), "review the current build only")
    event = next((r for r in session["disagreements"] if r["id"] == reference), None)
    require(event and 0 <= engine.clock() - event["ts"] <= 86400, "missing or stale disagreement")
    with engine.store.atomic():
        history = engine.store.get(REVIEWS, [])
        require(all(row["id"] != reference or row["label"] == "unknown" for row in history), "already reviewed")
        history = [row for row in history if row["id"] != reference]
        history.append(dict(event, label=label, pin=info["sha256"]))
        engine.store.put(REVIEWS, history[-1000:])
    return {"reviewed": reference, "label": label, "side": event["side"]}


def experience(engine):
    # Distinct from operational outcomes: counterfactual errors are not outages.
    counts = Counter()
    for row in engine.store.get(REVIEWS, []):
        if row["label"] == "unknown" or not 0 <= engine.clock() - row["ts"] <= 90 * 86400:
            continue
        if row["label"] == "restricted":
            key = "di_miss" if row["side"] == "waf_only" else "waf_miss"
        else:
            key = "waf_false_positive" if row["side"] == "waf_only" else "di_false_positive"
        counts[key] += 1
    return {k: min(v, 100) for k, v in counts.items()}


def status(engine):
    info = waf.status(engine.home)
    policy = configured(engine)
    granted = policy["mode"] == "enforce" and bool(policy.get("approval"))
    current = bool(granted and info["installed"] and _current(engine, policy))
    effective = "observe" if current and engine.config["mode"] == "observe" else policy["mode"]
    if policy["mode"] == "enforce" and not current and effective == "enforce":
        effective = "revalidation_required"
    return dict(info, configured_mode=policy["mode"], mode_on_restart=effective, approval=policy.get("approval"),
                approved_origin=policy.get("origin"), approval_current=current,
                enforcement=current and engine.config["mode"] != "observe",
                pending=(engine.store.get(PENDING) or {}).get("id"), reviewed=experience(engine))
