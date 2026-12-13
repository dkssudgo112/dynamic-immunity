"""Enroll a fixed Restic repository, track protected workloads and verify selected recovery samples."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ..control import adapters, service
from ..control.model import FUTURE, HEX, digest, exact, name, require
from . import backup_store, discovery, fleet, sources

TAG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?(?:Z|[+-]\d\d:\d\d)")


def profile(cfg):
    from .catalogs import COMMON, GROUP
    require(cfg["kind"] == "restic" and GROUP.fullmatch(cfg["id"]) and TAG.fullmatch(cfg["tag"]))
    require(set(cfg) <= COMMON | {"tag", "checks"} and cfg.get("domain", "backup") == "backup")
    require(type(cfg["max_age"]) is int and 10 <= cfg["max_age"] <= 31_536_000)
    checks = cfg.get("checks", {})
    require(isinstance(checks, dict) and len(checks) <= 64)
    for key, check in checks.items():
        require(key.startswith(cfg["id"] + ".") and re.fullmatch("[0-9a-f]{24}", key[len(cfg["id"]) + 1:]))
        exact(check, {"path", "size", "sha256", "interval"})
        sample(check)
        require(type(check["interval"]) is int and 60 <= check["interval"] <= 604800)
    return checks


def sample(spec):
    backup_store.file_path(spec["path"])
    require(type(spec["size"]) is int and 0 <= spec["size"] <= backup_store.MAX_FILE and HEX.fullmatch(spec["sha256"]))


def check_files(files, max_age):
    require(isinstance(files, dict) and 1 <= len(files) <= 8)
    for label, file in files.items():
        name(label)
        exact(file, {"path", "size", "sha256"})
        sample(file)
    require(sum(file["size"] for file in files.values()) <= backup_store.MAX_FILE)
    require(type(max_age) is int and 10 <= max_age <= 31_536_000)


def draft(tenant, group, source, output, tag, max_age):
    path = Path(source).resolve(strict=True)
    require(Path(output).parent.resolve(strict=True) == path.parent, "create the inventory beside the source")
    spec = {"id": group, "kind": "restic", "source": service.read(path), "tag": tag, "max_age": max_age}
    profile(spec)
    name(tenant)
    with backup_store.Repository(path.parent, spec["source"], enroll=True) as repo:
        spec["source"]["id"] = repo.identity
    fleet._write(output, {"tenant": tenant, "catalogs": [spec]})
    return {"stage": "draft", "catalog": group, "repository_digest": digest(repo.identity)}


def _workload(identity, host, paths):
    require(isinstance(host, str) and host.strip() and host.isprintable() and len(host) <= 512)
    require(isinstance(paths, list) and 1 <= len(paths) <= 128 and
            all(isinstance(p, str) and p.isprintable() and 0 < len(p) <= 4096 for p in paths))
    return [identity, digest([host, sorted(paths)])]


def prepare(inventory, grants, output, restore_site=None, directory="quarantine", exchange="exchange"):
    """Generate inactive profiles from operator records without reading a repository or acquiring credentials."""
    from ..control import release
    from .catalogs import identifier
    root, manifest = sources.inventory(inventory, None)
    target = Path(output)
    require(target.parent.resolve(strict=True) == root and not target.exists() and not target.is_symlink())
    tenant = name(manifest["tenant"])
    groups = {item["id"]: item for item in manifest["catalogs"]}
    require(len(groups) == len(manifest["catalogs"]))
    assignments = service.read(grants)
    require(isinstance(assignments, dict) and 1 <= len(assignments) <= 64)
    jobs = {}
    for job, spec in assignments.items():
        exact(spec, {"catalog", "hostname", "paths", "max_age", "sample", "interval", "files"})
        group = groups[spec["catalog"]]
        profile(group)
        source = group["source"]
        backup_store.Repository(root, source)
        key = identifier(tenant, group["id"], _workload(source["id"], spec["hostname"], spec["paths"]))
        files = spec["files"]
        check_files(files, spec["max_age"])
        checks = group.setdefault("checks", {})
        require(key not in checks, "use a single grant for each workload")
        checks[key] = dict(files[spec["sample"]], interval=spec["interval"])
        profile(group)
        jobs[name(job)] = {"asset": key, "catalog": group["id"], "max_age": spec["max_age"], "files": files}
    if restore_site:
        base, copy = (Path(p) for p in restore_site)
        require(base.resolve(strict=True).parent == root and copy.parent.resolve(strict=True) == root
                and not copy.exists() and not copy.is_symlink() and copy.resolve() != target.resolve())
        site = service.read(base)
        release.pins(site)
        require(site["tenant"] == tenant and name(site["node"]) == site["audience"]
                and site["node"] not in ("central", site["canary"]) and site.get("identity_env")
                and "backup.restore" in site["targets"] and not {"restore", "registration"}.intersection(site))
        require(directory != exchange and all(re.fullmatch("[a-z][a-z0-9_-]{0,62}", entry)
                                              for entry in (directory, exchange)))
        site["restore"] = {"inventory": target.name, "directory": directory, "exchange": exchange, "jobs": jobs}
    fleet._write(target, manifest)
    if restore_site:
        fleet._write(copy, site)
    return {"stage": "draft", "assets": {k: job["asset"] for k, job in jobs.items()},
            "recovery_jobs": len(jobs) if restore_site else 0}


def latest(repo, tenant, cfg, now, *, history=None):
    """Keep nanosecond order. Two different heads at exactly the same time are ambiguous."""
    from .catalogs import MAX_MEMBERS, identifier
    heads, seen, ties = {}, set(), set()
    for row in repo.list(cfg["tag"]):
        sid, paths, host = row["id"], row["paths"], row["hostname"]
        require(HEX.fullmatch(sid) and row["short_id"] == sid[:8] and sid not in seen)
        seen.add(sid)
        require(isinstance(row["tags"], list) and cfg["tag"] in row["tags"])
        parts = _workload(repo.identity, host, paths)
        asset = identifier(tenant, cfg["id"], parts)
        stamp = STAMP.fullmatch(row["time"])
        require(stamp)
        at = adapters._time(re.sub(r"\.\d+", "", row["time"]))
        require(0 < at <= now + FUTURE)
        order = at * 10**9 + int((stamp[1] or "").ljust(9, "0"))
        if history is not None and asset in history:
            history[asset].append({"snapshot": sid, "time": at, "order": order})
        prior = heads.get(asset, {}).get("order", 0)
        if order > prior:
            heads[asset] = {"order": order, "time": at, "id": sid, "parts": parts}
            ties.discard(asset)
        elif order == prior:
            ties.add(asset)
        require(len(heads) <= MAX_MEMBERS)
    require(not ties, "ambiguous latest snapshot")
    return heads, len(seen)


def read(repo, sid, spec):
    return repo.read(sid, spec["path"], spec["size"], spec["sha256"])


def load(batch, root, now):
    from .catalogs import MAX_MEMBERS, Member
    cfg = batch.cfg
    checks = profile(cfg)
    stats = batch.backup = {"listed": 0, "missing": 0, "regressed": 0, "checks": len(checks), "attempts": 0,
                            "verified": 0, "failed": 0, "deferred": 0}
    with backup_store.Repository(root, cfg["source"]) as repo:
        heads, stats["listed"] = latest(repo, batch.tenant, cfg, now)
        old = batch.prior.get("cursor", {})
        members = set(heads) | set(old) | set(checks)
        require(len(members) <= MAX_MEMBERS)
        due = []
        for key in sorted(members):
            prior = old.get(key, {})
            head = heads.get(key)
            if not head:
                stats["missing"] += 1
                batch.members[key] = Member(level="metric", stage="snapshot_missing")
                batch.cursor[key] = {k: v for k, v in prior.items() if k in ("order", "version")}
                continue
            sid = head["id"]
            state = {"order": head["order"], "version": digest(sid)}
            if state["order"] < prior.get("order", 0) or (state["order"] == prior.get("order")
                                                         and state["version"] != prior["version"]):
                stats["regressed"] += 1
                batch.members[key] = Member(level="metric", stage="snapshot_regressed")
                batch.cursor[key] = {k: v for k, v in prior.items() if k in ("order", "version")}
                continue
            batch.put(head["parts"], {"time": head["time"], "id": sid, "short_id": sid[:8], "paths": []},
                      level="metric")
            member = batch.members[key]
            member.backup = {"snapshot_at": head["time"], "version": state["version"], "check": "unconfigured"}
            batch.cursor[key] = state
            if key in checks:
                check = checks[key]
                binding = digest([batch.binding, key, state["version"]])
                if prior.get("check") == binding and 0 <= now - prior["at"] < check["interval"]:
                    batch.cursor[key] = prior
                else:
                    due.append((prior.get("at", 0), key, binding))
        # Rotate in order of least recent attempt, limiting the cost of each poll.
        for _, key, binding in sorted(due)[:2]:
            stats["attempts"] += 1
            success = False
            try:
                read(repo, heads[key]["id"], checks[key])
                success = True
            except discovery.UNSAFE + (subprocess.SubprocessError,):
                pass
            batch.cursor[key].update(check=binding, at=now, success=success)
        for key in checks:
            state, member = batch.cursor[key], batch.members[key]
            if member.stage:
                continue
            if "success" not in state:
                member.stage = "sample_pending"
                member.backup.update(check="pending")
                stats["deferred"] += 1
            else:
                status = "verified" if state["success"] else "failed"
                stats[status] += 1
                member.backup.update(check=status, checked_at=state["at"],
                                     expires=state["at"] + checks[key]["interval"])
                if not state["success"]:
                    member.stage = "sample_failed"
