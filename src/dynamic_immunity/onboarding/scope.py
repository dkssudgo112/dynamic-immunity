"""Independent enterprise directories and restricted, file-only automatic observation."""
from __future__ import annotations

import sqlite3
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from http.client import HTTPException
from pathlib import Path

from ..control import service
from ..control.model import NAME, OPERATIONS, TARGETS, WINDOW, digest, exact, name, require
from . import catalogs, fleet, mesh, sources, workflow

LOCAL = "local"
MAX_PATHS = 16384
FAILURES = workflow.FAILURES + (HTTPException, sqlite3.Error)


def _relative(filename):
    require(isinstance(filename, str) and filename and not Path(filename).anchor and ".." not in Path(filename).parts)


def validate_path(rule):
    require(isinstance(rule, dict) and rule.get("domain") in OPERATIONS)
    shared = {"domain", "targets", "observer", "backend"}
    targets = rule.get("targets", [])
    require(isinstance(targets, list) and len(set(targets)) == len(targets))
    require(all(t in TARGETS and t.startswith(rule["domain"]+".") for t in targets))
    require(type(rule.get("backend", False)) is bool)
    require(not rule.get("backend") or ("catalog" in rule and targets == ["service.access"]))
    name(rule.get("observer", LOCAL))
    if "catalog" in rule:
        require(set(rule) <= shared | {"catalog", "channel", "parts", "require_generation"})
        require(catalogs.GROUP.fullmatch(rule["catalog"]))
        if "channel" in rule:
            name(rule["channel"])
        parts = rule.get("parts", ["$id"])
        require(isinstance(parts, list) and parts.count("$id") == 1 and 1 <= len(parts) <= 4)
        for part in parts:
            fleet.asset_id(part)
        require(type(rule.get("require_generation", False)) is bool)
    elif "exports" in rule:
        require(set(rule) <= {"exports", "domain", "design"})
        name(rule["exports"])
        if "design" in rule:
            design = rule["design"]
            require(isinstance(design, dict) and "training" in design and
                    set(design) <= {"training", "feedback", "openapi", "source", "fields", "actor", "time"})
            for key in ("training", "feedback", "openapi"):
                if key in design:
                    _relative(design[key])
    else:
        require(set(rule) <= shared | {"system"} and rule.get("system") is True)


def validate(cfg, tenant):
    exact(cfg, ("tenant", "groups"))
    require(cfg["tenant"] == tenant and name(tenant))
    groups = cfg["groups"]
    require(isinstance(groups, list) and 1 <= len(groups) <= 32)
    require(len({g["id"] for g in groups}) == len(groups), "duplicate register ID")
    folders, trusted = set(), set()
    for group in groups:
        require(set(group) <= {"id", "roster", "profiles", "max_age"} and catalogs.GROUP.fullmatch(group["id"]))
        roster, profiles = group["roster"], group["profiles"]
        mesh.validate_roster(roster)
        require(isinstance(profiles, dict) and 1 <= len(profiles) <= 128)
        if "max_age" in group:
            require("file" in roster and type(group["max_age"]) is int and 1 <= group["max_age"] <= 31536000)
        if "file" in roster:
            trusted.add(Path(roster["file"]).parts[0].rstrip(" .").casefold())
        for role, paths in profiles.items():
            fleet.label(role)
            require(isinstance(paths, list) and 1 <= len(paths) <= 8)
            for rule in paths:
                validate_path(rule)
                if "exports" in rule:
                    folder = rule["exports"]
                    require(not folder.endswith("."))
                    folders.add(folder)
                    for k, v in rule.get("design", {}).items():
                        if k in ("training", "feedback", "openapi"):
                            trusted.add(Path(v).parts[0].rstrip(" .").casefold())
    require(not {f.casefold() for f in folders}.intersection(trusted),
            "keep reference data and reviewed examples outside live exports")
    return folders


def configure(args):
    """Generate a new, inactive bundle. Never read provider records or copy credentials."""
    profiles = {}
    for item in args.role:
        role, sep, domain = item.partition("=")
        require(sep and name(role) and role not in profiles)
        path = {"domain": domain}
        if args.exports:
            path["exports"] = "audit"
            if args.learn:
                path["design"] = {"training": "reviewed/"+role+".json"}
        elif args.catalog:
            path["catalog"] = args.catalog
        else:
            path["system"] = True
        profiles[role] = [path]
    require(not args.learn or args.exports)
    for spec in args.require:
        role, sep, operations = spec.partition("=")
        require(sep and role in profiles and "targets" not in profiles[role][0])
        profiles[role][0]["targets"] = operations.split(",")
    cfg = {"tenant": args.tenant, "groups": [{"id": args.group, "roster": service.read(args.roster),
                                              "profiles": profiles}]}
    validate(cfg, args.tenant)
    output = Path(args.directory)
    require(not output.exists() and not output.is_symlink())
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        draft = Path(tmp)/"bundle"
        draft.mkdir(mode=0o700)
        fleet._write(draft/"scope.json", cfg)
        if args.exports:
            (draft/"audit").mkdir(mode=0o700)
            if args.learn:
                (draft/"reviewed").mkdir(mode=0o700)
            fleet._write(draft/"inventory.json", {"tenant": args.tenant, "systems": []})
        draft.rename(output)
    return {"stage": "prepared", "active": False, "register": args.group, "roles": len(profiles),
            "auto_observe": args.exports, "reviewed_design": args.learn, "digest": digest(cfg)}


def register(add):
    cmd = add("coverage-config", "prepare a private reference directory for enrollment and coverage checks",
              "tenant", "group", "directory")
    cmd.add_argument("--roster", required=True, help="one approved read-only management directory definition")
    cmd.add_argument("--role", action="append", required=True, metavar="ROLE=DOMAIN")
    cmd.add_argument("--require", action="append", default=[], metavar="ROLE=DOMAIN.OP[,DOMAIN.OP]")
    mode = cmd.add_mutually_exclusive_group()
    mode.add_argument("--catalog", help="match IDs against a configured one-part membership catalog")
    mode.add_argument("--exports", action="store_true", help="enroll matching audit files in a new private folder")
    cmd.add_argument("--learn", action="store_true", help="use reviewed/ROLE.json for observation-only adapters")
    cmd = add("coverage", "inspect the last scope comparison without reading directories or contacting products")
    cmd.add_argument("--gaps", action="store_true", help="omit assets whose stated requirements were all verified")
    cmd.add_argument("--summary", action="store_true", help="show counts without individual paths")
    cmd.add_argument("--resolve", metavar="SCOPE", help="include current names from matching local reference files only")
    cmd.add_argument("--history", action="store_true", help="include recent comparisons and UTC daily counts")


def prompt(args, ask):
    args.group = ask("Reference group ID", "estate")
    args.directory = ask("New private bundle directory")
    args.roster = ask("Approved directory definition JSON")
    args.role = ask("Space-separated role mappings, for example finance=database build=jenkins").split()
    args.exports = ask("Auto-enroll matching audit files from a new private folder?", "no").lower() in ("y", "yes")
    args.catalog, args.require, args.learn = None, [], False
    if args.exports:
        args.learn = ask("Require reviewed examples per role for shadow learning?", "no").lower() in ("y", "yes")
    else:
        args.catalog = ask("Membership catalog ID, blank to match individual systems") or None
        args.require = ask("Required checks, for example finance=database.read,database.write, or blank to observe").split()


@dataclass
class PathCheck:
    rule: dict
    key: str
    ref: str
    observer: str
    since: int
    generation: str = ""
    problem: str = ""
    alias: str = field(default="", repr=False)
    shared: str = ""

    @property
    def address(self):
        return self.observer, self.key


@dataclass
class Expected:
    ref: str
    group: str
    role: str = ""
    paths: list = field(default_factory=list)
    problem: str = ""


def resolve(detail, previous, source):
    """An explicit local-only lookup. Never put raw names back into the observer database or outbox."""
    path = Path(source).resolve(strict=True)
    cfg = service.read(path)
    summary = detail["summary"]
    require(summary["stage"] != "expired" and previous["binding"] == summary["scope"] == digest([str(path), cfg]))
    rows = {a["ref"]: a for a in detail["assets"]}
    for group in cfg["groups"]:
        key = group["id"]
        if group["roster"]["kind"] not in ("records", "ansible"):
            continue
        profiles = {role: {"domain": "service"} for role in group["profiles"]}
        directory = fleet.directory(path.parent, {"profiles": profiles, "roster": group["roster"]}, None)
        for item in directory.values():
            ref = catalogs.identifier(cfg["tenant"], key, [item.key])
            version = digest([item.role, item.incarnation, item.conflict])
            if (ref in rows and item.active and rows[ref]["stage"] != "register_unavailable" and
                    previous["groups"][key].get(ref, {}).get("version") == version):
                rows[ref]["local_name"] = item.key


def _key(tenant, group, rule, alias):
    if "catalog" in rule:
        parts = [alias if value == "$id" else value for value in rule.get("parts", ["$id"])]
        return catalogs.identifier(tenant, rule["catalog"], parts)
    if "exports" in rule:
        return "audit."+digest([tenant, group, rule["exports"], alias])[:32]
    return alias if NAME.fullmatch(alias) else ""


def _files(root, folder):
    """Index only direct children. Untrusted directory IDs are lookup keys, never file paths."""
    directory = sources.local(root, folder, directory=True)
    require(directory.resolve() == directory)
    files = {}
    for i, path in enumerate(directory.iterdir()):
        require(i < 2*fleet.MAX_ASSETS, "split the export directory")
        if path.name.startswith(".") or path.suffix.lower() not in sources.SUFFIXES:
            continue
        key = path.stem
        if not NAME.fullmatch(key) or key in files or path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
            files[key] = None
        else:
            files[key] = path.relative_to(root).as_posix()
    return files


class Scope:
    def __init__(self, engine, source, tenant, root):
        path = Path(source).resolve(strict=True)
        cfg = service.read(path)
        folders = validate(cfg, tenant)
        require(not folders or root == path.parent, "put the scope beside its inventory for automatic exports")
        self.tenant, self.binding = tenant, digest([str(path), cfg])
        self.assets, self.registries, self.inactive, self.retired = [], [], 0, []
        self.attachments, self.designs, self.extra_files = {}, {}, set()
        self.suspended = set()
        self.now, self.expires = int(engine.clock()), None
        prior = engine.store.get("coverage_registers", {})
        self.previous = prior.get("groups", {}) if prior.get("binding") == self.binding else {}
        self.state = {}
        self.folders = folders
        self.files, self.claims = {}, Counter()
        for group in cfg["groups"]:
            self._read(path.parent, group)
        require(len(self.assets) <= fleet.MAX_ASSETS and sum(len(a.paths) for a in self.assets) <= MAX_PATHS)
        claims = Counter(p.address for asset in self.assets for p in asset.paths if p.key)
        for asset in self.assets:
            for check in asset.paths:
                if check.key and claims[check.address] > 1:
                    check.problem = "duplicate_binding"

    def _read(self, root, group):
        key = group["id"]
        previous = self.previous.get(key, {})
        try:
            roster = group["roster"]
            if "max_age" in group:
                filename = sources.local(root, roster["file"])
                end = int(filename.stat().st_mtime)+group["max_age"]
                require(self.now < end <= self.now+group["max_age"]+5, "reference file expired")
                self.expires = min(end, self.expires or end)
            profiles = {role: {"domain": "service"} for role in group["profiles"]}
            entries = fleet.directory(root, {"profiles": profiles, "roster": roster}, catalogs._reader)
            require(entries or not any("retired" not in row for row in previous.values()),
                    "previously populated directory became empty")
            require(len(self.assets)+len(entries) <= fleet.MAX_ASSETS)
        except FAILURES:
            self.state[key] = previous
            for ref, record in previous.items():
                if "retired" not in record:
                    asset = Expected(ref, key, problem="register_unavailable")
                    for rule in group["profiles"].get(record["profile"], []):
                        asset.paths.append(PathCheck(rule, "", ref, rule.get("observer", LOCAL), 0,
                                                     problem=asset.problem))
                    self.assets.append(asset)
                    self.suspended.update(record.get("exports", []))
            retained = sum("retired" not in row for row in previous.values())
            self.registries.append({"id": key, "stage": "unavailable", "retained": retained})
            return
        current = {}
        for item in entries.values():
            ref = catalogs.identifier(self.tenant, key, [item.key])
            if not item.active:
                self.inactive += 1
                continue
            version = digest([item.role, item.incarnation, item.conflict])
            last = previous.get(ref)
            since = (self.now+1 if last and last.get("version") != version else (last or {}).get("since", 0))
            current[ref] = {"version": version, "since": since, "profile": ""}
            asset = Expected(ref, key)
            self.assets.append(asset)
            if item.conflict or item.role not in group["profiles"]:
                asset.problem = "role_conflict" if item.conflict else "role_unmapped"
                continue
            asset.role = item.role
            current[ref]["profile"] = item.role
            for rule in group["profiles"][item.role]:
                system = _key(self.tenant, key, rule, item.key)
                check = PathCheck(rule, system, ref, rule.get("observer", LOCAL), since)
                if item.incarnation:
                    check.generation = digest(["directory-entry-v1", self.tenant, system, item.incarnation])
                if not system:
                    check.problem = "invalid_system_id"
                if "exports" in rule:
                    check.alias = item.key
                    check.shared = "profile."+digest([self.binding, key, item.role, rule])[:32]
                    self.claims[(rule["exports"], item.key)] += 1
                    current[ref].setdefault("exports", []).append(system)
                    self.suspended.add(system)
                asset.paths.append(check)
        self.registries.append({"id": key, "stage": "ready" if entries else "empty", "active": len(current)})
        for ref, last in previous.items():
            if ref not in current and last.get("retired", self.now) > self.now-WINDOW:
                if "retired" not in last:
                    self.retired.append(ref)
                current[ref] = {"retired": last.get("retired", self.now)}
        require(len(current) <= 3*fleet.MAX_ASSETS, "excessive reference directory turnover")
        self.state[key] = current

    def enroll(self, root, existing):
        for folder in sorted(self.folders):
            try:
                self.files[folder] = _files(root, folder)
            except FAILURES:
                self.files[folder] = None
        for asset in self.assets:
            for check in asset.paths:
                rule = check.rule
                if "exports" not in rule or check.problem:
                    continue
                folder = rule["exports"]
                listing = self.files[folder]
                if self.claims[(folder, check.alias)] != 1 or check.key in existing:
                    check.problem = "duplicate_binding"
                elif listing is None:
                    check.problem = "source_error"
                elif check.alias not in listing:
                    check.problem = "missing_export"
                elif listing[check.alias] is None:
                    check.problem = "unsafe_export"
                elif len(existing)+len(self.attachments) >= fleet.MAX_ASSETS:
                    check.problem = "observer_capacity"
                else:
                    self.suspended.discard(check.key)
                    self.attachments[check.key] = check
                    result = {"id": check.key, "source": {"file": listing[check.alias]}, "domain": rule["domain"]}
                    if "design" in rule:
                        result["design"] = rule["design"]
                    yield result
        for folder, listing in self.files.items():
            for alias in listing or ():
                if (folder, alias) not in self.claims:
                    self.extra_files.add(digest([self.tenant, folder, alias])[:24])
