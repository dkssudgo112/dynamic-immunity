"""Fixed, bounded catalog reads on one explicitly configured TLS database server."""
from __future__ import annotations

import os
import re
from contextlib import closing
from pathlib import Path
from statistics import median

from ..control.model import WINDOW, Refused, digest, exact, name, require
from . import fleet, oauth, sources

PORTS = {"postgresql": 5432, "mysql": 3306}
SYSTEM = {"postgres", "template0", "template1", "information_schema", "performance_schema", "mysql", "sys"}
LABEL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}")
GENERATION = re.compile(r"[0-9a-f]{32}")
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
MAX_EVENTS = 8192

# The prefix is a literal, including underscores. Do not open any of the databases returned by these queries.
NAMES = {
    "postgresql": """
        SELECT datname, oid::bigint FROM pg_catalog.pg_database
        WHERE datallowconn AND NOT datistemplate AND pg_catalog.has_database_privilege(oid, 'CONNECT')
          AND pg_catalog.starts_with(datname::text, %s)
        ORDER BY datname LIMIT 4097""",
    "mysql": """
        SELECT SCHEMA_NAME, 0 FROM information_schema.SCHEMATA
        WHERE CAST(LEFT(SCHEMA_NAME, CHAR_LENGTH(%s)) AS BINARY) = CAST(%s AS BINARY)
        ORDER BY SCHEMA_NAME LIMIT 4097""",
}
SCOPE = {
    "postgresql": "SELECT db_name, generation, refreshed_at, object_id FROM public.di_directory "
                  "WHERE pg_catalog.starts_with(db_name, %s) LIMIT 4097",
    "mysql": "SELECT db_name, generation, refreshed_at, object_id FROM di_directory "
             "WHERE CAST(LEFT(db_name, CHAR_LENGTH(%s)) AS BINARY) = CAST(%s AS BINARY) LIMIT 4097",
}
EVENTS = {
    "postgresql": "SELECT db_name, generation, event_id, event_code, occurred_at, actor_id FROM public.di_events "
                  "WHERE pg_catalog.starts_with(db_name, %s) AND occurred_at > %s LIMIT 8193",
    "mysql": "SELECT db_name, generation, event_id, event_code, occurred_at, actor_id FROM di_events "
             "WHERE CAST(LEFT(db_name, CHAR_LENGTH(%s)) AS BINARY) = CAST(%s AS BINARY) "
             "AND occurred_at > %s LIMIT 8193",
}
COUNTERS = {
    "postgresql": """
        SELECT datname, tup_returned, tup_inserted + tup_updated + tup_deleted
        FROM pg_catalog.pg_stat_database
        WHERE pg_catalog.starts_with(datname::text, %s) AND pg_catalog.current_setting('track_counts') = 'on'
        LIMIT 4097""",
    "mysql": """
        SELECT OBJECT_SCHEMA, CAST(SUM(COUNT_FETCH) AS UNSIGNED), CAST(SUM(COUNT_WRITE) AS UNSIGNED)
        FROM performance_schema.table_io_waits_summary_by_table
        WHERE CAST(LEFT(OBJECT_SCHEMA, CHAR_LENGTH(%s)) AS BINARY) = CAST(%s AS BINARY)
          AND EXISTS (SELECT 1 FROM performance_schema.setup_instruments
                      WHERE NAME = 'wait/io/table/sql/handler' AND ENABLED = 'YES')
        GROUP BY OBJECT_SCHEMA LIMIT 4097""",
}


def _origin(roster):
    host = roster["host"]
    require(type(host) is str and 0 < len(host) <= 253 and all(HOST.fullmatch(s) for s in host.split(".")),
            "supply one database host without a URL, socket or connection string")
    port = roster["port"]
    require(type(port) is int and 1 <= port <= 65535 and roster["driver"] in PORTS)
    return [roster["driver"], host.lower(), port]


def member_id(roster, database, generation):
    """Workload certificate label shared by the trusted application and the observer."""
    require(type(database) is str and 1 <= len(database) <= 64 and database.isprintable()
            and database == database.strip() and database.lower() not in SYSTEM)
    require(GENERATION.fullmatch(generation))
    return "db-" + digest(["database-v1", *_origin(roster), database, generation])[:40]


def validate(cfg):
    guarded = "source" in cfg
    fields = ("kind", "id", "roster", "max_age", "profiles")
    if "activity" in cfg:
        fields += ("activity",)
        threshold = cfg["activity"]
        require(not guarded and type(threshold) is int and 0 <= threshold <= 10**12,
                "use a separate catalog for unsigned counters")
    exact(cfg, (*fields, "source", "group_by", "zone") if guarded else fields)
    require(cfg["kind"] == "sql" and re.fullmatch(r"[a-z][a-z0-9-]{0,30}", cfg["id"]))
    require(type(cfg["max_age"]) is int and 10 <= cfg["max_age"] <= WINDOW)
    roster = cfg["roster"]
    exact(roster, ("driver", "host", "port", "catalog", "ca", "username_env", "key_env", "prefix"))
    origin = _origin(roster)
    require(LABEL.fullmatch(roster["catalog"]) and LABEL.fullmatch(roster["prefix"]),
            "supply the catalog database and a non-empty, literal name prefix")
    ca = roster["ca"]
    require(isinstance(ca, str) and ca and not Path(ca).anchor and ".." not in Path(ca).parts)
    require(oauth.KEY.fullmatch(roster["username_env"]) and oauth.KEY.fullmatch(roster["key_env"])
            and roster["key_env"] != roster["username_env"], "use distinct DI_PRODUCT_ environment variable names")
    exact(cfg["profiles"], ("databases",))
    role = cfg["profiles"]["databases"]
    exact(role, ("domain", "signal") if guarded else ("domain",))
    require(role["domain"] == "database")
    if guarded:
        require(cfg["source"] == {"sql": digest(origin)} and cfg["group_by"] == "/database")
        exact(role["signal"], ("channel", "map"))
        require(all(LABEL.fullmatch(k) for k in role["signal"]["map"]))
        fleet.channel(cfg, "databases")
    return guarded


def _connect(root, roster, *, application=False):
    ca = str(sources.local(root, roster["ca"]))
    user, password = (os.environ[roster[k]] for k in ("username_env", "key_env"))
    require(user and user.isprintable() and len(user) <= 128 and 1 <= len(password) <= 4096)
    driver, host, port = _origin(roster)
    if driver == "postgresql":
        import psycopg
        # Never inherit a service, redirect, client certificate or alternative endpoint from libpq.
        require(not any(key in os.environ for key in ("PGSERVICE", "PGHOSTADDR", "PGSERVICEFILE",
                    "PGSSLKEY", "PGSSLCERT", "PGREQUIREPEER", "PGLOADBALANCEHOSTS", "PGPASSFILE")))
        options = ("-c search_path=pg_catalog,public" if application else
                   "-c search_path=pg_catalog -c statement_timeout=4000 -c default_transaction_read_only=on")
        db = psycopg.connect(host=host, port=port, dbname=roster["catalog"], user=user, password=password,
                             sslmode="verify-full", sslrootcert=ca, sslcertmode="disable", gssencmode="disable",
                             connect_timeout=4, application_name="di_app" if application else "di_inventory",
                             options=options, autocommit=not application)
        if not db.pgconn.ssl_in_use:
            db.close()
            raise Refused("database TLS required")
        return db
    import mysql.connector
    from mysql.connector.constants import ClientFlag
    return mysql.connector.connect(
        host=host, port=port, database=roster["catalog"], user=user, password=password,
        use_pure=True, connection_timeout=4, read_timeout=5, write_timeout=4,
        allow_local_infile=False, client_flags=[-ClientFlag.MULTI_STATEMENTS], autocommit=not application,
        ssl_disabled=False, ssl_ca=ca, ssl_verify_cert=True, ssl_verify_identity=True)


def _snapshot(root, roster, guarded, now, *, activity=False):
    driver, prefix = roster["driver"], roster["prefix"]
    pg = driver == "postgresql"
    params = (prefix,) if pg else (prefix, prefix)
    try:
        with closing(_connect(root, roster)) as db, closing(db.cursor()) as cur:
            if pg:
                cur.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            else:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                cur.execute("START TRANSACTION READ ONLY")
            cur.execute(NAMES[driver], params)
            names = cur.fetchall()
            grants, events, counters = [], [], []
            if activity:
                cur.execute(COUNTERS[driver], params)
                counters = cur.fetchall()
            if guarded:
                cur.execute(SCOPE[driver], params)
                grants = cur.fetchall()
                cur.execute(EVENTS[driver], (*params, now - WINDOW))
                events = cur.fetchall()
            cur.execute("ROLLBACK")
            return names, grants, events, counters
    except ImportError:
        raise Refused("install dynamic-immunity[databases] in the observer environment") from None
    except Exception:  # noqa: BLE001 - driver-specific failures must be redacted
        # Driver errors may contain private addresses, SQL, user names and certificate paths.
        raise Refused("database inventory unavailable, check the local grant, TLS and projection") from None


def _measure(batch, key, member, counts, now):
    """Unsigned native counters. Keep the latest 31 comparable interval rates, never infer an identity."""
    member.level = "metric"
    if counts is None:
        member.stage = "database_metrics_missing"
        return
    member.stage = ""
    require(len(counts) == 2 and all(type(n) is int and 0 <= n < 2**64 for n in counts))
    prior = batch.prior.get("cursor", {}).get(key, {})
    elapsed = now - prior.get("time", now)
    state = {"time": now, "counters": counts, "rates": [], "samples": 1}
    stats = {"reads": counts[0], "writes": counts[1], "intervals": 0, "samples": 1, "surge": False}
    member.database["activity"] = stats
    batch.cursor[key] = state
    if prior and elapsed == 0:
        batch.cursor[key] = prior
        stats.update(intervals=len(prior["rates"]), samples=prior["samples"])
        return
    if not prior or not 0 < elapsed <= batch.cfg["max_age"] or any(
            n < old for n, old in zip(counts, prior["counters"])):
        stats["reset"] = bool(prior)
        return
    rates = prior["rates"]
    rate = round((sum(counts) - sum(prior["counters"])) / elapsed, 3)
    state.update(rates=(rates + [rate])[-31:], samples=prior["samples"] + 1)
    stats.update(per_second=rate, seconds=elapsed, samples=state["samples"], intervals=len(state["rates"]))
    if len(rates) >= 8:
        baseline = median(rates)
        threshold = batch.cfg["activity"]
        stats.update(baseline=baseline, surge=bool(threshold and rate >= threshold and rate > baseline * 4))


def load(batch, root, now):
    cfg = batch.cfg
    guarded = validate(cfg)
    roster = cfg["roster"]
    activity = "activity" in cfg
    names, grants, events, counters = _snapshot(root, roster, guarded, now, activity=activity)
    require(len(counters) <= fleet.MAX_ASSETS)
    measurements = {db: [reads, writes] for db, reads, writes in counters}
    require(len(measurements) == len(counters))
    require(len(names) <= fleet.MAX_ASSETS and len(grants) <= fleet.MAX_ASSETS and len(events) <= MAX_EVENTS,
            "partition the database catalog or audit feed")
    directory, generations = {}, set()
    for db, generation, stamp, object_id in grants:
        require(guarded and fleet.label(db).startswith(roster["prefix"]) and db not in directory)
        require(GENERATION.fullmatch(generation) and generation not in generations)
        require(type(stamp) is int and 0 < stamp <= now and type(object_id) is int and object_id >= 0)
        directory[db] = (generation, stamp, object_id)
        generations.add(generation)

    entries, aliases = {}, {}
    for db, oid in names:
        require(fleet.label(db).startswith(roster["prefix"]) and db not in aliases and type(oid) is int and oid >= 0)
        if db.lower() in SYSTEM or db == roster["catalog"]:
            continue
        grant = directory.get(db)
        if grant and grant[2] != oid:
            grant = None
        generation = grant[0] if grant else ""
        key = (member_id(roster, db, generation) if grant else
               "listed-" + digest([_origin(roster), db, oid])[:40])
        require(key not in entries)
        entries[key] = fleet.Entry(key, "databases", generation)
        aliases[db] = (key, grant)
    index = fleet.assign(batch, entries, now)
    for db, (key, grant) in aliases.items():
        _, member = index[key]
        member.database = {"driver": roster["driver"], "member": key, "authorized": bool(grant),
                           "at": grant[1] if grant else now}
        member.level = "audit" if grant else "metadata"
        if activity:
            _measure(batch, key, member, measurements.get(db), now)
        elif not grant:
            member.stage = "awaiting_grant" if guarded else "listed"
        elif now - grant[1] >= cfg["max_age"]:
            member.stage = "database_stale"
    seen = set()
    for db, generation, event_id, code, stamp, actor in events:
        require(guarded and fleet.label(db).startswith(roster["prefix"]) and GENERATION.fullmatch(generation))
        if db not in aliases or not aliases[db][1] or aliases[db][1][0] != generation:
            continue  # Historical rows for retired databases can still be in the rolling view.
        key, grant = aliases[db]
        parts, member = index[key]
        if member.stage:
            continue
        require(type(stamp) is int and now - WINDOW < stamp <= grant[1] and LABEL.fullmatch(code))
        require((key, fleet.label(event_id)) not in seen and fleet.label(actor))
        seen.add((key, event_id))
        batch.put(parts, {"event": code, "actor": actor, "time": stamp, "id": event_id}, scope=member.scope)
    # Only the explicit local app-profile export consumes this mapping. Never attach it to inventory state.
    return {key: (db, grant[0]) for db, (key, grant) in aliases.items() if grant and not index[key][1].stage}


def register(add):
    command = add("database-config", "prepare a PostgreSQL or MySQL inventory without connecting",
                  "tenant", "group", "output")
    command.add_argument("--driver", choices=PORTS, required=True)
    for key in ("host", "catalog", "prefix", "ca", "username-env", "key-env"):
        command.add_argument("--" + key, required=True)
    command.add_argument("--port", type=int)
    command.add_argument("--max-age", type=int, default=120)
    command.add_argument("--activity", action="store_true", help="read aggregate database counters")
    command.add_argument("--notify-above", type=int, default=0, help="optional activity surge floor per second")
    command.add_argument("--channel")
    command.add_argument("--zone")
    command.add_argument("--map", action="append", default=[], metavar="EVENT=database.FACT")
    add("database-check", "check one authorized TLS inventory without signing or retaining records", "inventory")
    apps = add("database-apps", "draft private application profiles for currently granted database generations",
               "inventory", "group", "directory")
    for key in ("node", "endpoint", "dns-suffix", "username-env", "key-env"):
        apps.add_argument("--" + key, required=True)


def prepare(args):
    roster = {key: getattr(args, key) for key in ("driver", "host", "catalog", "prefix", "ca", "username_env", "key_env")}
    roster["port"] = PORTS[args.driver] if args.port is None else args.port
    role = {"domain": "database"}
    cfg = {"kind": "sql", "id": args.group, "max_age": args.max_age, "roster": roster,
           "profiles": {"databases": role}}
    require(args.activity or not args.notify_above, "enable activity sampling before notifications")
    if args.activity:
        cfg["activity"] = args.notify_above
    if args.channel or args.zone or args.map:
        mapping = {}
        for item in args.map:
            code, _, value = item.partition("=")
            require(code not in mapping)
            mapping[code] = value
        require(args.channel and args.zone and mapping, "provide a channel, zone and reviewed event map together")
        cfg.update(zone=args.zone, source={"sql": digest(_origin(roster))}, group_by="/database")
        role["signal"] = {"channel": args.channel, "map": mapping}
    guarded = validate(cfg)
    target = Path(args.output)
    require(target.suffix == ".json")
    fleet._write(target, {"tenant": name(args.tenant), "catalogs": [cfg]})
    return {"stage": "prepared", "active": False, "driver": args.driver, "audit": guarded, "activity": args.activity,
            "username_env": args.username_env, "key_env": args.key_env}


def check(path, now):
    from .catalogs import Batch, source_binding
    root, config = sources.inventory(path, None)
    require(not config["systems"] and len(config["catalogs"]) == 1)
    cfg, = config["catalogs"]
    scope = source_binding(root, name(config["tenant"]), cfg)
    batch = Batch(config["tenant"], cfg, scope, {})
    load(batch, root, now)
    members = list(batch.members.values())
    ready = members and all(m.stage in ("", "listed") for m in members)
    return {"stage": "ready" if ready else "attention", "audit": "source" in cfg,
            "listed": len(members), "granted": sum(m.database["authorized"] and not m.stage for m in members),
            "sampled": sum("activity" in m.database for m in members),
            "events": sum(len(m.rows) for m in members), "checks": 0,
            "systems": [{"id": key, **m.database, "stage": m.stage or "current"}
                        for key, m in batch.members.items()]}


def applications(args, now):
    """Project only application configuration, without copying any observer or site credentials."""
    from ..control import service
    from . import catalogs, membership, receiver
    root, inventory = sources.inventory(args.inventory, None)
    cfg, = [group for group in inventory["catalogs"] if group["id"] == args.group]
    require(validate(cfg), "application profiles require reviewed audit grants")
    tenant, node = name(inventory["tenant"]), name(args.node)
    roster = cfg["roster"]
    require(oauth.KEY.fullmatch(args.username_env) and oauth.KEY.fullmatch(args.key_env)
            and len({args.username_env, args.key_env, roster["username_env"], roster["key_env"]}) == 4,
            "use separate reader and application credentials")
    origin = oauth.origin(args.endpoint)
    require(origin.scheme == "https" and origin.port and receiver.DNS.fullmatch(args.dns_suffix))
    forward = service.read(sources.local(root, inventory["forward"]))
    channel, pin = fleet.channel(cfg, "databases")
    require(forward["tenant"] == tenant and forward["audience"] == "central" and forward["sources"][channel] == pin)
    grants = forward["fleet_sites"]
    require(forward["guards"] == membership.grants(tenant, grants, forward["guards"]) and node in forward["guards"])
    expected = fleet._destination(tenant, node, [channel], {channel: pin})
    require(grants[node]["sources"][channel] == expected["sources"][channel], "check the database channel and site")
    destination = Path(args.directory)
    require(not destination.exists() and not destination.is_symlink())
    batch = catalogs.Batch(tenant, cfg, catalogs.source_binding(root, tenant, cfg), {})
    active = load(batch, root, now)
    require(active, "no current database grants")
    suffix = "." + cfg["id"] + "." + args.dns_suffix
    require(all(receiver.DNS.fullmatch(member + suffix) for member in active))
    client = {"tenant": tenant, "node": node, "channel": channel, "origin": args.endpoint.rstrip("/"),
              "cert": "client.pem", "key": "client.key", "ca": "site-ca.pem"}
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    for member, (db, generation) in active.items():
        folder = destination / member
        folder.mkdir(mode=0o700)
        fleet._write(folder / "identity.json", {"member": member, "dns": member + suffix})
        fleet._write(folder / "client.json", client)
        fleet._write(folder / "database.json", {"driver": roster["driver"], "host": roster["host"],
                     "port": roster["port"], "database": db, "generation": generation, "ca": "database-ca.pem",
                     "username_env": args.username_env, "key_env": args.key_env})
    return {"stage": "prepared", "active": False, "profiles": len(active),
            "skipped": len(batch.members) - len(active), "certificates_issued": 0}
