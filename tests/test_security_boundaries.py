"""Regression checks for isolated reviewers, collection continuity and fleet authenticity."""
from contextlib import redirect_stderr
import io
import json
import secrets
import unittest
from unittest.mock import MagicMock, patch

from dynamic_immunity import fleet
from dynamic_immunity.control import cli as control, model
from dynamic_immunity.defender.providers import CodexCli
from test_control import Isolated


class Collector(Isolated):
    def test_later_rows_are_checked_but_a_partial_batch_is_not_a_success(self):
        row = {"event": "high", "time": int(self.clock()), "actor": "sample", "asset": "a", "session": "b"}
        valid = model.canonical(row) + b"\n"
        source = next(iter(self.config["sources"]))
        incoming = io.BytesIO(valid + b"invalid\n" + b" " * (model.MAX_BODY+1) + valid + valid)
        errors = io.StringIO()
        with redirect_stderr(errors), patch.object(control, "_emit") as emit:
            with self.assertRaisesRegex(model.Refused, "rejected evidence rows: 2"):
                control._collect(self.config, source, incoming)
        self.assertEqual(emit.call_count, 2)
        self.assertNotIn("sample", errors.getvalue())
        for call in emit.call_args_list:
            self.assertEqual(control.adapters.verify(self.config, call.args[0], self.clock())["source"], source)


class Isolation(unittest.TestCase):
    def test_legacy_completion_uses_isolated_author_and_no_shell(self):
        provider = CodexCli({}, {"UNRELATED": "private"})
        with patch.object(CodexCli, "_exec", autospec=True, return_value="text") as execute:
            self.assertEqual(provider.complete("system", "example"), "text")
        runner = execute.call_args.args[0]
        self.assertTrue(runner.settings["isolated_author"])
        self.assertNotIn("UNRELATED", runner.env)
        self.assertEqual(execute.call_args.args[-2], "read-only")

    def test_reply_bound_to_request_and_challenge(self):
        key = secrets.token_urlsafe(32)
        send = fleet.http_sender("https://hub.example.org", key, "site")
        answer = json.dumps({"ok": True}).encode()
        receipt = None
        mode = "valid"

        def response(request, **kwargs):
            nonlocal receipt
            headers = {k.lower(): v for k, v in request.header_items()}
            if mode == "valid":
                receipt = fleet._receipt(key, headers["x-immunity-signature"],
                                         headers["x-immunity-challenge"], answer)
            value = MagicMock()
            value.__enter__.return_value = value
            value.headers = {"X-Immunity-Response": receipt} if mode != "missing" else {}
            value.read.return_value = answer if mode != "changed" else b"{}"
            return value

        with patch.object(fleet.urllib.request, "urlopen", side_effect=response), \
                patch.object(fleet.time, "time", return_value=1000):
            self.assertTrue(send(b"{}")["ok"])
            for mode in ("replay", "changed", "missing"):
                with self.assertRaises(ValueError):
                    send(b"{}")
