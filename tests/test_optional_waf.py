"""Optional local WAF comparisons, untrusted evidence and non-blocking observation."""
from __future__ import annotations

from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import cli, waf, waf_install
from dynamic_immunity.adapters import http_proxy
from test_adapters import QuietServer, Upstream, request, start
from test_engine import make_engine


class Waf(unittest.TestCase):
    def setUp(self):
        self.engine, _ = make_engine(mode="observe")
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home
        self.input = self.root / "review.jsonl"

    def test_verdict_is_not_an_independent_label(self):
        comparisons = waf.Comparisons()
        for first in (True,False):
            for second in (True,False):
                comparisons.add(first,second)
        self.assertEqual(comparisons.report()["unknown"], dict.fromkeys(waf.CELLS,1) | {"total":4})
        with self.assertRaises(ValueError):
            comparisons.add(1,False)
        rows = [dict(method="GET",target="/calendar",waf_blocked=True),
                dict(method="GET",target="/orders",waf_blocked=False,label="normal")]
        self.input.write_text("".join(json.dumps(x)+"\n" for x in rows),encoding="utf-8")
        result = waf.replay(self.engine,self.input,None)
        self.assertEqual(result["pairs"]["unknown"]["waf_only"],1)
        self.assertEqual(result["pairs"]["normal"]["neither"],1)
        self.assertEqual(result["pairs"]["restricted"]["total"],0)
        self.assertEqual(self.engine.store.count_events(),0)

    def test_rejects_incomplete_or_mixed_evidence(self):
        row = dict(method="GET",target="/calendar",waf_blocked=False)
        for change in (dict(waf_blocked="false"),dict(headers={"Host":"a","HOST":"b"}),
                       dict(body="x"*65537),dict(label="allow"),dict(score=1)):
            self.input.write_text(json.dumps(dict(row,**change)),encoding="utf-8")
            with self.assertRaises(ValueError):
                waf.replay(self.engine,self.input,None)
        self.input.write_text(json.dumps(row),encoding="utf-8")
        with self.assertRaises(ValueError):
            waf.replay(self.engine,self.input,Mock())
        self.assertEqual(self.engine.store.count_events(),0)

    def test_only_fixed_digest_can_start_and_failure_preserves_pointer(self):
        self.assertFalse(waf.status(self.root)["installed"])
        home=self.root / "waf"
        home.mkdir(mode=0o700)
        key=hashlib.sha256(b"inert").hexdigest()
        target=home/(key+waf_install.EXE)
        target.write_bytes(b"changed")
        receipt=dict(sha256=key,version=waf_install.VERSION,rules=waf_install.RULES)
        waf_install.write(home/"current.json",receipt)
        with self.assertRaises(ValueError):
            waf_install.installed(self.root)
        target.write_bytes(b"inert")
        self.assertTrue(waf.status(self.root)["installed"])
        with patch.object(waf_install,"_assets",return_value={"../untrusted":b"invalid"}):
            with self.assertRaises(ValueError):
                waf_install.install(self.root)
        self.assertEqual(waf_install.installed(self.root),(target,key))
        self.assertFalse((home/"untrusted").exists())
        target.write_bytes(b"changed")
        with redirect_stderr(io.StringIO()),patch.object(waf,"Shadow") as worker:
            code=cli.main(["--home",str(self.root),"proxy","--upstream","http://127.0.0.1:1","--waf-shadow"])
            self.assertEqual(code,2)
            worker.assert_not_called()

    def test_nonblocking_shadow_accounts_for_queue_errors_and_never_stores_content(self):
        (self.root/"waf").mkdir()
        entered, release = threading.Event(), threading.Event()
        worker = Mock()
        worker.proc.poll.return_value = None
        def wait(items):
            entered.set()
            release.wait(3)
            return [True]*len(items)
        worker.batch.side_effect = wait
        with patch.object(waf,"Worker",return_value=worker),patch.object(
                waf_install,"installed",return_value=(self.input,"d"*64)):
            observer=waf.Shadow(self.root)
        args=("GET","/secret-example","HTTP/1.1",{"X-Test":"hidden"})
        try:
            observer.submit(*args,b"request-value",False)
            self.assertTrue(entered.wait(3))
            for i in range(33):
                observer.submit(*args,b"",False)
            observer.submit(*args,b"x"*65537,False)
            observer.submit(*args,b"",None)
            self.assertEqual(observer.counts["queue_full"],1)
            release.set()
            observer.pending.join()
            worker.batch.side_effect=OSError("private")
            observer.submit(*args,b"",True)
            observer.pending.join()
        finally:
            release.set()
            observer.close()
        data = (self.root/"waf/shadow.json").read_text(encoding="utf-8")
        self.assertFalse(any(x in data for x in ("secret-example","hidden","request-value","private")))
        snap=json.loads(data)
        self.assertEqual(snap["pairs"]["waf_only"],33)
        self.assertEqual(snap["counts"]["worker_errors"],1)
        self.assertEqual(snap["counts"]["no_decision"],1)
        self.assertEqual(snap["counts"]["oversized"],1)
        self.assertFalse(snap["running"])
        worker.close.assert_called_once()

    def test_observer_failure_does_not_change_traffic(self):
        worker=Mock()
        worker.submit.side_effect=ValueError("disconnected")
        app=QuietServer(("127.0.0.1",0),Upstream)
        port=start(app)
        proxy=http_proxy.make_server(self.engine,("127.0.0.1",0),f"http://127.0.0.1:{port}",waf_shadow=worker)
        try:
            status, body, _ = request(start(proxy),"GET","/projects/7")
            self.assertEqual(status,200)
            self.assertEqual(json.loads(body)["path"],"/projects/7")
            worker.submit.assert_called_once()
        finally:
            for server in (proxy,app):
                server.shutdown()
                server.server_close()
