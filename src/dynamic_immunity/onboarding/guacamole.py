"""Read an approved Guacamole JDBC directory. No endpoint parameters or login secrets enter inventory."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

from ..control.model import HEX, Refused, digest, exact, name, require
from . import databases, fleet, oauth, sources, virtualization

PROTOCOLS = ("vnc", "rdp", "ssh", "telnet", "kubernetes")
WAR = "b41ceb1e2df010b54db563e0b00edb8d5fe9f073c6168462e4c978df0fc6e716"
DIRECTORY = re.compile(r"/(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*")
SIGNALS = {"connected": "vdi.new_session"}


def member_id(identifier, parent, protocol, label):
    """Bind a broker object, including the visible generation fields shared by Java and the reader."""
    require(type(identifier) is int and 0 < identifier < 2**32)
    require(parent is None or (type(parent) is int and 0 < parent < 2**32))
    require(protocol in PROTOCOLS and isinstance(label, str) and label.isprintable() and 1 <= len(label) <= 128)
    raw = f"{identifier}\n{parent or 0}\n{protocol}\n{label}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_broker(broker):
    exact(broker, ("driver", "node", "channel", "cert_sha256", "endpoint", "tls_dir", "share_sessions"))
    require(broker["driver"] in databases.PORTS and type(broker["share_sessions"]) is bool)
    require(virtualization.GROUP.fullmatch(broker["node"]) and broker["node"] != "central")
    name(broker["channel"])
    require(HEX.fullmatch(broker["cert_sha256"]) and DIRECTORY.fullmatch(broker["tls_dir"]))
    require(oauth.origin(broker["endpoint"]).scheme == "https" and not broker["endpoint"].endswith("/"))


def validate(cfg):
    guarded = "source" in cfg
    base = ("kind", "id", "max_age", "roster", "profiles")
    exact(cfg, (*base, "source", "zone", "group_by", "broker") if guarded else base)
    require(cfg["kind"] == "guacamole" and virtualization.GROUP.fullmatch(cfg["id"]))
    require(type(cfg["max_age"]) is int and 10 <= cfg["max_age"] <= 300)
    roster = cfg["roster"]
    exact(roster, ("driver", "host", "port", "catalog", "ca", "username_env", "key_env"))
    origin = databases._origin(roster)
    require(databases.LABEL.fullmatch(roster["catalog"]) and databases.LABEL.fullmatch(Path(roster["ca"]).stem))
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}", roster["ca"]))
    require(oauth.KEY.fullmatch(roster["username_env"]) and oauth.KEY.fullmatch(roster["key_env"])
            and roster["username_env"] != roster["key_env"])
    exact(cfg["profiles"], ("desktop",))
    role = cfg["profiles"]["desktop"]
    exact(role, ("domain", "signal") if guarded else ("domain",))
    require(role["domain"] == "vdi")
    if guarded:
        validate_broker(cfg["broker"])
        require(cfg["broker"]["driver"] == roster["driver"] and cfg["source"] == {"sql": digest(origin)})
        require(cfg["group_by"] == "connection" and
                role["signal"] == {"channel": cfg["broker"]["channel"], "map": SIGNALS})
        fleet.channel(cfg, "desktop")
    return guarded


def read(root, roster):
    pg = roster["driver"] == "postgresql"
    relation = "public.guacamole_connection" if pg else "guacamole_connection"
    try:
        with closing(databases._connect(root, roster)) as db, closing(db.cursor()) as cur:
            cur.execute("BEGIN READ ONLY" if pg else "START TRANSACTION READ ONLY")
            cur.execute(f"SELECT connection_id, parent_id, protocol, connection_name FROM {relation} LIMIT 4097")
            rows = cur.fetchall()
            cur.execute("ROLLBACK")
            return rows
    except ImportError:
        raise Refused("install dynamic-immunity[databases] for this observer") from None
    except Exception:  # noqa: BLE001 - driver exceptions can contain private values
        raise Refused("unable to read Guacamole directory, verify TLS, JDBC schema and grant") from None


def load(batch, root, now):
    validate(batch.cfg)
    rows = read(root, batch.cfg["roster"])
    require(len(rows) <= fleet.MAX_ASSETS)
    entries, protocols, seen = {}, {}, set()
    for row in rows:
        key = member_id(*row)
        require(row[0] not in seen, "duplicate desktop identity")
        seen.add(row[0])
        entries[key] = fleet.Entry(key, "desktop", key)
        protocols[key] = row[2]
    for key, (_, member) in fleet.assign(batch, entries, now).items():
        member.desktop = {"protocol": protocols[key], "at": now}
        member.stage = ""
        member.level = "metadata"


def inspect(path, now):
    from . import catalogs
    root, cfg = sources.inventory(path, None)
    require(not cfg["systems"] and len(cfg["catalogs"]) == 1)
    spec, = cfg["catalogs"]
    batch = catalogs.Batch(name(cfg["tenant"]), spec, catalogs.source_binding(root, cfg["tenant"], spec), {})
    load(batch, root, now)
    return {"stage": "ready" if batch.members else "attention", "guard_configured": "broker" in spec,
            "total": len(batch.members), "checks": 0,
            "desktops": [{"id": key, **m.desktop} for key, m in sorted(batch.members.items())]}


def register(add):
    cfg = add("guacamole-config", "prepare a read-only JDBC directory and an optional dedicated broker",
              "tenant", "group", "directory")
    cfg.add_argument("--driver", choices=databases.PORTS, required=True)
    for key in ("host", "catalog", "ca", "username-env", "key-env"):
        cfg.add_argument("--" + key, required=True)
    cfg.add_argument("--port", type=int)
    cfg.add_argument("--max-age", type=int, default=60)
    cfg.add_argument("--dedicated-broker", action="store_true")
    for key in ("client-cert", "node", "endpoint", "tls-dir", "channel", "zone"):
        cfg.add_argument("--" + key)
    cfg.add_argument("--share-sessions", action="store_true")
    add("guacamole-check", "check one read-only JDBC inventory without changing any permissions", "inventory")
    build = add("guacamole-build", "build an inactive Guacamole 1.6.0 extension from a reviewed inventory",
                "inventory", "war", "output")
    build.add_argument("--sha256", required=True, help="reviewed deployment digest from guacamole-config")


def binding(tenant, spec):
    return digest([name(tenant), spec])


def prepare(args):
    tenant = name(args.tenant)
    roster = {k: getattr(args, k) for k in ("driver", "host", "catalog", "ca", "username_env", "key_env")}
    roster["port"] = databases.PORTS[args.driver] if args.port is None else args.port
    role = {"domain": "vdi"}
    cfg = {"kind": "guacamole", "id": args.group, "roster": roster, "max_age": args.max_age,
           "profiles": {"desktop": role}}
    options = (args.node, args.endpoint, args.client_cert, args.tls_dir, args.channel, args.zone)
    if args.dedicated_broker or any(options) or args.share_sessions:
        require(args.dedicated_broker and all(options), "review the full dedicated broker settings")
        broker = {"node": args.node, "driver": args.driver, "channel": args.channel, "tls_dir": args.tls_dir,
                  "endpoint": args.endpoint.removesuffix("/"), "share_sessions": args.share_sessions,
                  "cert_sha256": virtualization.fingerprint(args.client_cert)}
        cfg.update(zone=args.zone, source={"sql": digest(databases._origin(roster))}, group_by="connection",
                   broker=broker)
        role["signal"] = {"channel": args.channel, "map": SIGNALS}
    guarded = validate(cfg)
    root = Path(args.directory)
    require(not root.is_symlink() and not root.exists())
    root.mkdir(mode=0o700, parents=True)
    fleet._write(root / "inventory.json", {"tenant": tenant, "catalogs": [cfg]})
    return {"stage": "prepared", "active": False, "guard": guarded, "digest": binding(tenant, cfg)}


def prompt(args, ask):
    args.group = ask("Catalog ID", "desktops")
    args.directory = ask("New private output directory")
    args.driver = ask("Guacamole JDBC provider (postgresql or mysql)", "postgresql")
    require(args.driver in databases.PORTS)
    args.host = ask("Approved JDBC database host")
    args.port = int(ask("Port", str(databases.PORTS[args.driver])))
    args.catalog = ask("Database name", "guacamole_db")
    args.ca = ask("Server CA file beside the inventory", "database-ca.pem")
    args.username_env = ask("Read-only username variable", "DI_PRODUCT_DESKTOP_USER")
    args.key_env = ask("Read-only password variable", "DI_PRODUCT_DESKTOP_KEY")
    args.max_age = 60
    args.dedicated_broker = ask("Dedicated broker with only direct JDBC connections? Group, shared and other "
                                "provider connections will be denied", "no").lower() in ("yes", "y")
    args.client_cert = args.node = args.endpoint = args.tls_dir = args.channel = args.zone = None
    args.share_sessions = False
    if args.dedicated_broker:
        args.client_cert = ask("Broker public client certificate file")
        args.node = ask("Site node")
        args.endpoint = ask("Site HTTPS origin with port")
        args.tls_dir = ask("Absolute TLS directory on the broker")
        args.channel = ask("Dedicated broker channel")
        args.zone = ask("Trust zone")
        args.share_sessions = ask("Send pseudonymous tunnel openings to central?", "no").lower() in ("yes", "y")


def build(args):
    """Compile only our fixed decorator against the pinned upstream API. Never run the supplied WAR."""
    import io

    _, cfg = sources.inventory(args.inventory, None)
    spec, = cfg["catalogs"]
    tenant = name(cfg["tenant"])
    require(not cfg["systems"] and validate(spec) and binding(tenant, spec) == args.sha256,
            "review the dedicated broker and verify its digest")
    broker = spec["broker"]
    options = {k: broker[k] for k in ("channel", "node", "driver", "cert_sha256", "endpoint", "tls_dir")}
    properties = "".join(f"{k}={v}\n" for k, v in sorted(dict(options, binding=args.sha256, tenant=tenant).items()))
    with Path(args.war).open("rb") as war:
        raw = war.read(32*1024*1024+1)
    require(hashlib.sha256(raw).hexdigest() == WAR, "expected the official Apache Guacamole 1.6.0 WAR")
    target = Path(args.output)
    require(target.suffix == ".jar" and not target.is_symlink() and not target.exists())
    compiler = shutil.which("javac")
    require(compiler, "use a trusted JDK 11 or newer")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        root = Path(tmp).resolve()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for lib in ("guacamole-common", "guacamole-ext"):
                (root / (lib+".jar")).write_bytes(archive.read("WEB-INF/lib/" + lib + "-1.6.0.jar"))
        (root / "Admission.java").write_bytes(Path(__file__).with_name("Admission.java").read_bytes())
        # Keep the build path free of user-controlled classpaths, JVM flags and annotation processors.
        env = {k: os.environ[k] for k in ("SystemRoot", "PATH", "JAVA_HOME") if k in os.environ}
        classes = root / "classes"
        classes.mkdir()
        result = subprocess.run([str(Path(compiler).absolute()), "--release", "11", "-proc:none", "-g:none",
                                 "-classpath", "*", "-d", "classes", "Admission.java"],
                                cwd=root, env=dict(env, HOME=str(root), TMPDIR=str(root)), timeout=40,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                check=False)
        require(result.returncode == 0, "Guacamole extension compilation failed")
        (classes/"di-admission.properties").write_text(properties, encoding="ascii")
        fleet._write(classes/"guac-manifest.json", {
            "name": "Dynamic Immunity", "namespace": "dynamic-immunity", "guacamoleVersion": "1.6.0",
            "authProviders": ["immunity.guacamole.Admission"]})
        artifact = root/"extension.jar"
        with zipfile.ZipFile(artifact, "x") as archive:
            for path in sorted(classes.rglob("*")):
                if path.is_file():
                    archive.writestr(zipfile.ZipInfo(path.relative_to(classes).as_posix()), path.read_bytes())
        artifact.chmod(0o600)
        checksum = hashlib.sha256(artifact.read_bytes()).hexdigest()
        os.link(artifact, target)
    return {"stage": "compiled", "active": False, "sha256": checksum, "digest": args.sha256}
