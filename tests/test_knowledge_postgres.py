"""Optional database integration. A random, test-owned schema is always removed."""
import os
import secrets
import unittest

import test_engine
from dynamic_immunity import knowledge as kg, knowledge_postgres as pg


def tearDownModule():
    test_engine.tearDownModule()


@unittest.skipUnless(os.getenv("DI_TEST_GRAPH_POSTGRES"), "requires a disposable PostgreSQL instance")
class Mirror(unittest.TestCase):
    def test_local_commit_does_not_depend_on_mirror(self):
        import psycopg
        schema = "di_test_" + secrets.token_hex(8)
        base = os.environ["DI_TEST_GRAPH_POSTGRES"]
        dsn = psycopg.conninfo.make_conninfo(base, options="-c search_path=" + schema)
        db = psycopg.connect(dsn, autocommit=True)
        self.addCleanup(db.close)
        identifier = psycopg.sql.Identifier(schema)
        db.execute(psycopg.sql.SQL("CREATE SCHEMA {}").format(identifier))
        self.addCleanup(db.execute, psycopg.sql.SQL("DROP SCHEMA {} CASCADE").format(identifier))
        engine, clock = test_engine.make_engine()
        self.addCleanup(engine.store.close)
        graph = kg.Graph(engine)
        graph.link(graph.node("incident", "private"), "tested", graph.node("test", "proof"))
        for site in ("alpha", "beta"):
            self.assertEqual(pg.publish(engine, site, dsn)["edges"], 1)
        graph.node("service", "a")
        db.execute("ALTER TABLE di_nodes ADD CONSTRAINT deliberate_failure CHECK(kind <> 'service')")
        with self.assertRaises(psycopg.errors.CheckViolation):
            pg.publish(engine, "alpha", dsn)
        self.assertEqual(db.execute("SELECT count(*) FROM di_edges").fetchone()[0], 2)
        db.execute("ALTER TABLE di_nodes DROP CONSTRAINT deliberate_failure")
        self.assertEqual(pg.publish(engine, "alpha", dsn)["nodes"], 3)
        self.assertEqual(db.execute("SELECT count(*) FROM di_nodes").fetchone()[0], 5)
        clock.now += kg.MAX_AGE+1
        self.assertEqual(pg.publish(engine, "alpha", dsn)["nodes"], 0)
        self.assertEqual(db.execute("SELECT site FROM di_edges").fetchall(), [("beta",)])
