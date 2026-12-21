"""Authenticated evidence views, stale coverage and no hidden policy authority."""
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

import test_coverage
import test_dashboard
import test_engine
from dynamic_immunity import cli, config, knowledge as kg, knowledge_view as view
from dynamic_immunity.engine import Engine


def tearDownModule():
    test_engine.tearDownModule()


class Views(unittest.TestCase):
    def test_live_coverage_degrades_without_disclosing_the_inventory(self):
        sample = test_coverage.Coverage("test_dashboard_counts_expire_on_the_oldest_operation_without_names")
        self.addCleanup(sample.doCleanups)
        sample.setUp()
        row = sample.peer()
        row["gate"]["target_at"]["service.access"] -= 299
        self.assertEqual(sample.collect()["stage"], "met")
        data = view.overview(sample.engine)
        self.assertEqual(data["stage"], "ready")
        self.assertEqual(data["protection"]["assets"][0]["stage"], "checked")
        self.assertEqual(data["protection"]["checked"], 1)
        for text in ("estate", "private-a", "service.access", "branch", "sales"):
            self.assertNotIn(text, json.dumps(data))
        sample.clock.now += 1
        stale = view.protection(sample.engine)
        self.assertEqual((stale["stage"], stale["checked"], stale["assets"]), ("expired", 0, []))
        sample.collect()
        self.assertEqual(view.protection(sample.engine)["assets"][0]["stage"], "missing_checks")

    def test_no_public_paths_and_no_approval_data(self):
        login = test_dashboard.Login("test_unused_code_expires")
        self.addCleanup(login.doCleanups)
        login.setUp()
        root = kg.Graph(login.engine).node("incident", "private")
        routes = ("/api/knowledge", "/api/knowledge/trace?id="+root)
        auth = login.login()
        for path in routes:
            login.request(path, 403)
            for key, value in auth.items():
                login.request(path, 403, {key:value})
            text = login.request(path, 200, auth)[0]
            self.assertIn(root, text)
            self.assertNotIn(login.ticket, text)
        login.request("/api/knowledge/trace?id=invalid", 400, auth)

    def test_cli_read_only_across_restart(self):
        with TemporaryDirectory() as home:
            config.init_home(Path(home))
            engine = Engine.open(home)
            graph = kg.Graph(engine)
            key = graph.node("incident", "case")
            graph.link(key, "tested", graph.node("test", "sample"))
            engine.store.close()
            for args in (["status"], ["trace","--incident","case"], ["list","incident"]):
                out = StringIO()
                with redirect_stdout(out):
                    self.assertEqual(cli.main(["--home",home,"knowledge", *args]), 0)
                self.assertIn(key, out.getvalue())
                self.assertNotIn(home, out.getvalue())
                json.loads(out.getvalue())
