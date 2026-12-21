"""Match installed coordinates first. News can focus a scan, never authorize an update."""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import re

from ..control import gaps
from ..control.model import HEX, NAME, digest, exact, parse, require
from . import exposure, kev, osv

IDENTIFIER = re.compile(r"(?<![a-zA-Z0-9_-])(?:CVE-[0-9]{4}-[0-9]{4,12}|GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}|"
                        r"(?:PYSEC|MAL)-[0-9]{4}-[0-9]{1,12})(?![a-zA-Z0-9_-])", re.I | re.ASCII)
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.!+_:-]{0,119}")
PACKAGE = re.compile(r"@?[A-Za-z0-9][A-Za-z0-9_.-]{0,95}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,95})?")
FRESH = 900


def news_ids(data):
    require(len(data) <= 262144, "notice too large")
    found = sorted({m[0].upper() for m in IDENTIFIER.finditer(data.decode("utf-8"))})
    require(0 < len(found) <= 64, "expected 1 to 64 advisory IDs")
    return found


def read_pin(pin, limit):
    """Only operator-pinned, regular files, never paths taken from a notice."""
    exact(pin, ("file", "sha256"))
    path = Path(pin["file"])
    require(path.is_absolute() and not path.is_symlink() and path.is_file()
            and HEX.fullmatch(pin["sha256"]), "invalid pinned input")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit and hashlib.sha256(raw).hexdigest() == pin["sha256"], "pinned input changed")
    return raw


def runtime(entry, now):
    spec, watch = entry["response"], entry["watch"]
    exact(watch, ("source", "ecosystem", "package"))
    require(watch["source"] == "osv" and PACKAGE.fullmatch(watch["package"]) and TOKEN.fullmatch(watch["ecosystem"]))
    require(NAME.fullmatch(spec["service"]) and Path(spec["runtime"]).is_absolute())
    row = gaps.read_object(spec["runtime"])
    exact(row, ("service", "observed", "ecosystem", "package", "version", "sha256", "exposure"))
    require(row["service"] == spec["service"] and row["ecosystem"] == watch["ecosystem"]
            and row["package"] == watch["package"], "runtime coordinate mismatch")
    require(TOKEN.fullmatch(row["version"]) and HEX.fullmatch(row["sha256"]))
    require(row["exposure"] in ("external", "internal", "isolated", "unknown"))
    require(type(row["observed"]) is int and 0 <= now - row["observed"] <= FRESH, "runtime observation stale")
    if "installed_python" in spec:
        require(watch["ecosystem"] == "PyPI")
        versions = [p["version"] for p in exposure.installed_python(spec["installed_python"])
                    if p["name"] == exposure._name("PyPI", row["package"])]
        require(versions == [row["version"]], "runtime and installed distribution disagree")
    return row


def release(spec):
    """A trusted CI publisher may atomically replace its descriptor between scans."""
    candidate = spec.get("candidate")
    if "release_file" in spec:
        path = Path(spec["release_file"])
        require(candidate is None and path.is_absolute(), "choose one release source")
        if not path.exists():
            return None
        record = gaps.read_object(path)
        exact(record, ("service", "candidate"))
        require(record["service"] == spec["service"], "wrong release service")
        candidate = record["candidate"]
    if candidate is None:
        return None
    exact(candidate, ("file", "version", "sha256"))
    require(TOKEN.fullmatch(candidate["version"]) and HEX.fullmatch(candidate["sha256"])
            and Path(candidate["file"]).is_absolute(), "invalid release descriptor")
    return candidate


def _published(engine, spec, coordinate, target):
    """The offline option is a separately reviewed, pinned publisher record, never the news file."""
    eco, package, version = coordinate
    if "record" in spec:
        doc = parse(read_pin(spec["record"], 4194304), 4194304)
        require(not doc.get("withdrawn") and TOKEN.fullmatch(doc["id"]), "withdrawn or invalid advisory")
        matches = [item for item in doc["affected"] if item["package"]["ecosystem"] == eco
                   and exposure._name(eco, item["package"]["name"]) == exposure._name(eco, package)]
        matched = [item for item in matches if version in item.get("versions", [])]
        require(all(type(item.get("versions")) is list and item["versions"] for item in matches),
                "offline record needs exact affected versions")
        if not matched:
            return [], False, "pinned_record"
        fixed = {event["fixed"] for item in matched for r in item.get("ranges", [])
                 for event in r["events"] if "fixed" in event}
        row = dict(id=doc["id"], aliases=doc.get("aliases", []), releases=sorted(fixed))
        return [row], any(target in item["versions"] for item in matches), "pinned_record"
    require(engine.config.get("feeds", {}).get("osv_enabled", True), "OSV disabled and no pinned record")
    errors = []
    checks = [dict(ecosystem=eco, name=package, version=v) for v in (version, target) if v]
    rows = osv.query(checks, errors=errors, include_fixes=True)
    require(not errors, "incomplete advisory feed")
    return ([r for r in rows if r["version"] == version],
            any(r["version"] == target for r in rows), "osv")


def source_context(engine, spec, eco, package, version):
    """Surface local survey references for explicitly mapped files, without source text."""
    project = spec.get("project")
    if not project:
        return dict(state="unmapped", findings=[])
    exact(project, ("root", "files"))
    root = Path(project["root"])
    files = project["files"]
    require(root.is_absolute() and root.is_dir() and type(files) is list and 0 < len(files) <= 64)
    hashes = {}
    for filename in files:
        path = root / filename
        require(not Path(filename).is_absolute() and path.resolve().is_relative_to(root.resolve())
                and not path.is_symlink() and path.is_file() and path.stat().st_size <= 4194304)
        hashes[digest(filename)] = hashlib.sha256(path.read_bytes()).hexdigest()
    profile = engine.store.get("self_profile", {})
    mapped = bool(profile.get("root")) and Path(profile["root"]).resolve() == root.resolve()
    findings = []
    for row in profile.get("weaknesses", [])[:12] if mapped else ():
        if row.get("file") not in files:
            continue
        cwe = row.get("cwe")
        severity = row.get("severity")
        findings.append(dict(file_ref=digest(row["file"]), file_number=files.index(row["file"]) + 1,
                             severity=severity if severity in ("critical", "high", "medium", "low") else "unknown",
                             line=row["line"] if type(row.get("line")) is int else 0,
                             cwe=cwe if isinstance(cwe, str) and re.fullmatch("CWE-[0-9]{1,6}", cwe) else None))
    versions = sorted({r["version"] for r in osv.inventory(root) if r["ecosystem"] == eco
                       and exposure._name(eco, r["name"]) == exposure._name(eco, package)})
    return dict(state="survey_available" if mapped else "no_matching_survey", findings=findings,
                source=digest(hashes), versions=versions[:16], includes_runtime=version in versions)


def detection_context(spec, ids, version, now):
    evidence = spec.get("detections")
    if not evidence:
        return dict(state="unmapped")
    exact(evidence, ("batch", "links", "scope"))
    require(all(Path(evidence[k]).is_absolute() for k in ("batch", "links")))
    batch = gaps.load(evidence["batch"], now)
    require(evidence["scope"] == batch.manifest["scope"], "detector scope mismatch")
    links = gaps.read_object(evidence["links"], 4 * 1024 * 1024)
    require(type(links) is list and len(links) <= gaps.MAX_EVENTS)
    events = {e.id: e for e in batch.events}
    selected = {}
    for row in links:
        exact(row, ("scope", "service", "version", "advisory", "id"))
        if (row["scope"] != evidence["scope"] or row["service"] != spec["service"]
                or row["version"] != version or row["advisory"].upper() not in ids):
            continue
        require(row["id"] in events, "unknown linked event")
        selected[row["id"]] = events[row["id"]]
    counts = Counter((e.status, e.verdict) for e in selected.values())
    return dict(state="linked" if selected else "no_links", events=len(selected),
                detected=counts["detected", "incident"], missed=counts["clear", "incident"],
                unresolved=counts["unresolved", "incident"], normal_alerts=counts["detected", "normal"],
                unreviewed=sum(e.verdict == "unknown" for e in selected.values()),
                tools={k: sum(e.decisions[k] in ("alert", "block") for e in selected.values())
                       for k in batch.manifest["tools"]},
                evidence=digest([vars(selected[k]) for k in sorted(selected)]))


def inspect(engine, name, focus=(), *, include_project=True, protection=None):
    entry = engine.config["updates"][name]
    spec = entry["response"]
    now = engine.clock()
    live = runtime(entry, now)
    candidate = release(spec)
    target = candidate["version"] if candidate else None
    eco, package, version = (live[k] for k in ("ecosystem", "package", "version"))
    coordinate = (eco, package, version)
    rows, target_affected, origin = _published(engine, spec, coordinate, target)
    ids = sorted({key.upper() for r in rows for key in [r["id"], *r.get("aliases", [])]
                  if isinstance(key, str) and TOKEN.fullmatch(key)})
    trust = {}
    if "witness" in spec or "advisory_watch" in engine.config:
        from . import attestation
        subject = dict(name=name, service=live["service"], ecosystem=eco, package=package,
                       version=version, runtime_sha256=live["sha256"])
        trust["witness"] = attestation.assess(engine, spec, subject, rows, candidate, protection)
        if subject.get("corroborated"):
            # Do not let an injected alias change priority, incident identity or approval scope.
            ids = trust["corroborated"] = subject["corroborated"]
        if not rows and trust["witness"] == "witness_conflict":
            return dict(state="witness_conflict", name=name, service=spec["service"])
    if not rows or (focus and not set(focus).intersection(ids)):
        return dict(state="no_confirmed_match", name=name, service=spec["service"])
    require(0 < len(ids) <= 128)
    catalog = engine.store.get("kev_catalog", {})
    fresh = bool(catalog) and 0 <= now - catalog.get("fetched", 0) < kev.MAX_STALE
    known = sorted(set(ids).intersection(catalog.get("ids", []))) if fresh else []
    malicious = any(osv.malicious_id(r) for r in rows) or bool(
        engine.store.get(osv.incident_key(*coordinate), []))
    releases = [{v for v in r.get("releases", []) if TOKEN.fullmatch(v)} for r in rows]
    fixed = sorted(set().union(*releases))
    state = "matched"
    if malicious:
        state = "incident_response_required"
    elif live["exposure"] == "unknown":
        state = "exposure_unconfirmed"
    elif trust and trust["witness"] != "verified":
        state = trust["witness"]
    elif not all(releases):
        state = "fix_unconfirmed"
    elif not candidate:
        state = "awaiting_artifact"
    elif target_affected or target not in fixed or engine.store.get(osv.incident_key(eco, package, target)):
        state = "target_unconfirmed"
    source = source_context(engine, spec, eco, package, version) if include_project else dict(state="unmapped", findings=[])
    detections = detection_context(spec, ids, version, now)
    case = digest([name, live["service"], coordinate, ids, live["sha256"]])
    result = dict(case=case, state=state, name=name, service=live["service"], ecosystem=eco, package=package,
                  version=version, target=target, exposure=live["exposure"], runtime_sha256=live["sha256"],
                  release=digest(candidate), origin=origin, ids=ids, fixed=fixed, kev=known, kev_checked=fresh,
                  priority="urgent" if known or malicious or live["exposure"] == "external"
                  or detections.get("missed") else "review", source=source, detections=detections, **trust)
    return result
