"""Enroll an authorized local QEMU host. The read-only inventory never operates on a guest."""
from __future__ import annotations

import hashlib
import re
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

from ..control.model import HEX, canonical, digest, exact, name, parse, require
from . import fleet, oauth, sources

UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
GROUP = re.compile(r"[a-z][a-z0-9-]{0,30}")
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}[$]?")
PREFIX = re.compile(r"[A-Za-z0-9_.-]{0,64}")
STATES = ("unknown", "running", "blocked", "paused", "shutdown", "off", "crashed", "suspended")
PERMISSIONS = {
    "open-graphics": "console", "open-device": "console", "screenshot": "console", "send-input": "console",
    "start": "configure", "stop": "configure", "reset": "configure", "suspend": "configure",
    "migrate": "configure", "write": "configure", "snapshot": "snapshot", "checkpoint": "snapshot",
    "delete": "delete",
}
ROSTER = "qemu:///system"


def target(permission):
    return "virtualization." + PERMISSIONS[permission]


def fact(permission):
    return "virtualization." + {"configure": "configuration", "delete": "configuration"}.get(
        PERMISSIONS[permission], PERMISSIONS[permission])


def fingerprint(path):
    cert = Path(path).read_text(encoding="ascii")
    require(cert.count("-----BEGIN CERTIFICATE-----") == 1)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()


def validate_hook(hook):
    exact(hook, ("cert_sha256", "permissions", "unix_group", "node", "channel", "share_attempts"))
    require(type(hook["share_attempts"]) is bool)
    require(HEX.fullmatch(hook["cert_sha256"]) and GROUP.fullmatch(hook["node"]) and hook["node"] != "central")
    require(ACCOUNT.fullmatch(hook["unix_group"]))
    name(hook["channel"])
    permissions = hook["permissions"]
    require(isinstance(permissions, list) and permissions and sorted(set(permissions)) == permissions
            and set(permissions) <= PERMISSIONS.keys(), "unrecognized or duplicate domain permission")


def validate(cfg):
    guarded = "source" in cfg
    fields = ("kind", "id", "max_age", "roster", "profiles")
    exact(cfg, (*fields, "zone", "source", "group_by") if guarded else fields)
    require(cfg["kind"] == "libvirt" and GROUP.fullmatch(cfg["id"]))
    require(type(cfg["max_age"]) is int and 15 <= cfg["max_age"] <= 300)
    roster = cfg["roster"]
    exact(roster, ("uri", "prefix", "hook") if guarded else ("uri", "prefix"))
    require(roster["uri"] == ROSTER and PREFIX.fullmatch(roster["prefix"]))
    exact(cfg["profiles"], ("guest",))
    role = cfg["profiles"]["guest"]
    exact(role, ("domain", "signal") if guarded else ("domain",))
    require(role["domain"] == "virtualization")
    if guarded:
        # Scope authorization by the host and operator group, never by a guest's mutable name.
        require(not roster["prefix"] and cfg["source"] == {"libvirt": ROSTER} and cfg["group_by"] == "domain_uuid")
        hook = roster["hook"]
        validate_hook(hook)
        signal = role["signal"]
        exact(signal, ("channel", "map"))
        require(signal["channel"] == hook["channel"] and set(signal["map"]) <= set(hook["permissions"]))
        require(all(fact(perm) == code for perm, code in signal["map"].items()))
        fleet.channel(cfg, "guest")
    return guarded


def read(prefix):
    require(sys.platform == "linux", "use a Linux libvirt host")
    script = Path(__file__).resolve().with_name("libvirt_reader.py")
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as output:
        result = subprocess.run([sys.executable, "-I", "-B", str(script), prefix], env={
            "HOME": tmp, "TMPDIR": tmp, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, cwd=tmp, timeout=12, check=False)
        require(result.returncode != 3, "install the libvirt Python binding for the observer interpreter")
        require(result.returncode == 0, "local libvirt read failed, verify the read-only system socket")
        output.seek(0)
        return parse(output.read(sources.LIMIT+1), sources.LIMIT)


def load(batch, now):
    cfg = batch.cfg
    validate(cfg)
    rows = read(cfg["roster"]["prefix"])
    require(isinstance(rows, list) and len(rows) <= fleet.MAX_ASSETS)
    entries, stats = {}, {}
    for uid, generation, state, persistent in rows:
        require(UUID.fullmatch(uid) and int(uid.replace("-", ""), 16) and HEX.fullmatch(generation))
        require(uid not in entries and type(state) is int and 0 <= state < len(STATES))
        require(type(persistent) is int and persistent in (0, 1))
        entries[uid] = fleet.Entry(uid, "guest", digest([generation, persistent]))
        stats[uid] = {"state": STATES[state], "persistent": bool(persistent), "at": now}
    index = fleet.assign(batch, entries, now)
    for uid, (_, member) in index.items():
        member.guest = stats[uid]
        member.level = "metric"
        member.stage = {"unknown": "guest_unknown", "crashed": "guest_crashed"}.get(stats[uid]["state"], "")


def inspect(path, now):
    from . import catalogs
    root, cfg = sources.inventory(path, None)
    require(not cfg["systems"] and len(cfg["catalogs"]) == 1)
    spec, = cfg["catalogs"]
    batch = catalogs.Batch(name(cfg["tenant"]), spec, catalogs.source_binding(root, cfg["tenant"], spec), {})
    load(batch, now)
    return {"stage": "ready" if batch.members and not any(m.stage for m in batch.members.values()) else "attention",
            "guard_configured": "source" in spec, "checks": 0, "total": len(batch.members),
            "guests": [{"id": key, **member.guest} for key, member in sorted(batch.members.items())]}


def rule(group, hook):
    """A successful check defers to the next rule. No generated branch can confer authority."""
    validate_hook(hook)
    require(GROUP.fullmatch(group))
    allowed = canonical(["org.libvirt.api.domain." + p for p in hook["permissions"]]).decode()
    return f"""// Dynamic Immunity. Review ordering, group membership and the existing libvirt policy before installation.
polkit.addRule(function(action, subject) {{
    var monitored = {allowed};
    if (monitored.indexOf(action.id) < 0) return polkit.Result.NOT_HANDLED;
    try {{
        if (!subject.isInGroup("{hook['unix_group']}")) return polkit.Result.NOT_HANDLED;
        var driver = action.lookup("connect_driver");
        if (!driver) return polkit.Result.NO;
        if (driver.toLowerCase() !== "qemu") return polkit.Result.NOT_HANDLED;
        var uid = action.lookup("domain_uuid");
        if (!uid || !subject.user) return polkit.Result.NO;
        var answer = polkit.spawn(["/usr/bin/python3", "-I", "-S", "-B",
            "/usr/local/libexec/di-libvirt-{group}.py", "{group}", "{digest(hook)}",
            subject.user, uid, action.id.substring("org.libvirt.api.domain.".length)]);
        if (answer === "continue\\n") return polkit.Result.NOT_HANDLED;
    }} catch (error) {{
        return polkit.Result.NO;
    }}
    return polkit.Result.NO;
}});
"""


def service_unit(group, reviewed):
    require(GROUP.fullmatch(group) and HEX.fullmatch(reviewed))
    return f"""[Unit]
Description=Dynamic Immunity libvirt authorization relay ({group})
After=network.target

[Service]
Type=simple
User=di-relay
SupplementaryGroups=polkitd
RuntimeDirectory=di-libvirt-{group}
RuntimeDirectoryMode=0755
UMask=0077
ExecStart=/usr/local/bin/immunity control --config /etc/dynamic-immunity/libvirt/{group}/worker.json libvirt-serve --sha256 {reviewed}
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"""


def register(add):
    config = add("libvirt-config", "prepare a read-only QEMU catalog or a deny-only native libvirt policy",
                 "tenant", "group", "directory")
    scope = config.add_mutually_exclusive_group(required=True)
    scope.add_argument("--prefix", help="observation only, literal guest name prefix")
    scope.add_argument("--all-domains", action="store_true", help="authorize the local QEMU catalog")
    config.add_argument("--max-age", type=int, default=60)
    for key in ("client-cert", "node", "endpoint", "channel", "zone", "unix-group"):
        config.add_argument("--" + key)
    config.add_argument("--permission", choices=sorted(PERMISSIONS), action="append", default=[])
    config.add_argument("--share-attempts", action="store_true", help="also forward pseudonymous signals to central")
    config.add_argument("--signal", choices=sorted(PERMISSIONS), action="append", default=[],
                        help="explicitly use this attempted operation as local evidence")
    add("libvirt-check", "read one local QEMU catalog without signing, applying rules or changing guests", "inventory")


def prepare(args):
    tenant, group = name(args.tenant), args.group
    require(bool(args.prefix) != args.all_domains and (args.all_domains or PREFIX.fullmatch(args.prefix)))
    roster = {"uri": ROSTER, "prefix": args.prefix or ""}
    role = {"domain": "virtualization"}
    cfg = {"kind": "libvirt", "id": group, "roster": roster, "max_age": args.max_age, "profiles": {"guest": role}}
    options = (args.node, args.channel, args.zone, args.endpoint, args.client_cert, args.unix_group,
               args.permission, args.signal)
    guarded = any(options) or args.share_attempts
    if guarded:
        require(all(options) and args.all_domains, "provide all native guard settings for this authorized host")
        require(oauth.origin(args.endpoint).scheme == "https" and len(set(args.signal)) == len(args.signal))
        hook = {"node": args.node, "cert_sha256": fingerprint(args.client_cert), "unix_group": args.unix_group,
                "permissions": sorted(args.permission), "channel": args.channel, "share_attempts": args.share_attempts}
        roster["hook"] = hook
        role["signal"] = {"channel": args.channel, "map": {p: fact(p) for p in args.signal}}
        cfg.update(zone=args.zone, source={"libvirt": ROSTER}, group_by="domain_uuid")
    validate(cfg)
    output = Path(args.directory)
    require(not output.exists() and not output.is_symlink())
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp)/"package"
        root.mkdir(mode=0o700)
        fleet._write(root/"inventory.json", {"tenant": tenant, "catalogs": [cfg]})
        if guarded:
            client = {"tenant": tenant, "channel": args.channel, "node": args.node, "origin": args.endpoint,
                      "cert": "client.pem", "key": "client.key", "ca": "site-ca.pem"}
            worker = {"tenant": tenant, "catalog": group, "hook": hook, "client": client}
            fleet._write(root/"worker.json", worker)
            (root/f"00-di-libvirt-{group}.rules").write_text(rule(group, hook), encoding="ascii")
            (root/f"di-libvirt-{group}.service").write_text(service_unit(group, digest(worker)), encoding="ascii")
            helper = Path(__file__).with_name("libvirt_hook.py")
            (root/f"di-libvirt-{group}.py").write_bytes(helper.read_bytes())
        root.rename(output)
    return {"stage": "prepared", "active": False, "scope": "host" if args.all_domains else "prefix",
            "guard": guarded, **({"digest": digest(worker), "targets": sorted({target(p) for p in args.permission})}
                                 if guarded else {})}


def prompt(args, ask):
    args.group = ask("Catalog ID", "guests")
    args.directory = ask("New private output directory")
    args.max_age = 60
    args.all_domains = ask("Authorize the entire local QEMU catalog?", "no").lower() in ("y", "yes")
    args.prefix = None if args.all_domains else ask("Approved VM name prefix for observation")
    args.client_cert = args.endpoint = args.node = args.unix_group = args.channel = args.zone = None
    args.permission, args.signal = [], []
    args.share_attempts = False
    if args.all_domains and ask("Also prepare a native polkit veto for one operator group?", "no").lower() in ("y", "yes"):
        args.unix_group = ask("Existing Linux operator group")
        args.client_cert = ask("Public PEM certificate of the hypervisor relay")
        args.node = ask("Managed site node")
        args.endpoint = ask("Site HTTPS origin and port")
        args.channel = ask("Unique host channel")
        args.zone = ask("Trust zone")
        print("Supported domain permissions  " + ", ".join(sorted(PERMISSIONS)), file=sys.stderr)
        args.permission = ask("Permissions to check, space separated").split()
        args.signal = ask("Attempts explicitly approved as local signals, space separated").split()
        require(args.permission and args.signal)
        args.share_attempts = ask("Forward these pseudonymous signals to central?", "no").lower() in ("y", "yes")
