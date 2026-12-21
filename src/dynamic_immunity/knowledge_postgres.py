"""Optional, write-only publication of a local read model. No policy reads from Postgres."""
from __future__ import annotations

from .control.model import name, require
from .knowledge_view import ready

SCHEMA = """
CREATE TABLE IF NOT EXISTS di_sites (
    site text PRIMARY KEY, captured double precision NOT NULL
);
CREATE TABLE IF NOT EXISTS di_nodes (
    site text NOT NULL REFERENCES di_sites, id text NOT NULL, scope text NOT NULL, kind text NOT NULL,
    status text NOT NULL, first_seen double precision NOT NULL, updated double precision NOT NULL,
    expires double precision NOT NULL, details jsonb NOT NULL, PRIMARY KEY(site,scope,id)
);
CREATE TABLE IF NOT EXISTS di_edges (
    site text NOT NULL, scope text NOT NULL, src text NOT NULL, relation text NOT NULL, dst text NOT NULL,
    updated double precision NOT NULL, expires double precision NOT NULL,
    PRIMARY KEY(site,scope,src,relation,dst),
    FOREIGN KEY(site,scope,src) REFERENCES di_nodes(site,scope,id) ON DELETE CASCADE,
    FOREIGN KEY(site,scope,dst) REFERENCES di_nodes(site,scope,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS di_reverse_edges ON di_edges(site,scope,dst);
CREATE INDEX IF NOT EXISTS di_recent_nodes ON di_nodes(site,kind,updated DESC);
"""


def publish(engine, site, dsn):
    """One atomic site replacement. Use a dedicated DB per tenant and trusted publishing credentials."""
    import psycopg
    from . import knowledge
    name(site)
    require(dsn and knowledge.enabled(engine) and ready(engine.store), "missing graph or DSN")
    require(engine.store.get("knowledge_incomplete") is None, "incomplete index")
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.execute("SET LOCAL lock_timeout = '5s'")
        db.execute("SET LOCAL statement_timeout = '60s'")
        db.execute(SCHEMA)
        db.execute("INSERT INTO di_sites VALUES(%s,0) ON CONFLICT DO NOTHING", (site,))
        previous = db.execute("SELECT captured FROM di_sites WHERE site=%s FOR UPDATE", (site,)).fetchone()[0]
        when = engine.clock()
        require(when >= previous, "clock rollback")
        # Release the local snapshot before any network transfer. No remote lock in the guard.
        store = engine.store
        with store.atomic():
            nodes = store._all("SELECT id,scope,kind,status,first_seen,updated,expires,details FROM knowledge_nodes "
                               "WHERE updated<=? AND expires>?", (when, when))
            links = store._all("SELECT scope,src,relation,dst,updated,expires FROM knowledge_edges "
                               "WHERE updated<=? AND expires>?", (when, when))
        ids = {(r["scope"], r["id"]) for r in nodes}
        db.execute("DELETE FROM di_nodes WHERE site=%s", (site,))
        with db.cursor().copy("COPY di_nodes (site,id,scope,kind,status,first_seen,updated,expires,details) "
                              "FROM STDIN") as writer:
            for item in nodes:
                writer.write_row((site, *item))
        count = 0
        with db.cursor().copy("COPY di_edges (site,scope,src,relation,dst,updated,expires) FROM STDIN") as writer:
            for item in links:
                if (item["scope"], item["src"]) in ids and (item["scope"], item["dst"]) in ids:
                    writer.write_row((site, *item))
                    count += 1
        db.execute("UPDATE di_sites SET captured=%s WHERE site=%s", (when, site))
    return dict(site=site, captured=when, nodes=len(nodes), edges=count, enforcement=False)
