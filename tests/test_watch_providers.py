"""The same bounded choice through API, CLI and local model profiles."""
import json
import os
import unittest
from unittest.mock import patch

from dynamic_immunity.defender import authors, catalog, transport
from dynamic_immunity.defender.gateway import Client
from dynamic_immunity.demo import watch as demo
from dynamic_immunity.demo.virtual_patch import HEALTH
from dynamic_immunity.feeds import osv
from dynamic_immunity.immune import virtual_rules as rules
from test_watch import WatchHome


def chat(content):
    return dict(choices=[dict(message=dict(content=content))])


class ProviderContracts(WatchHome, unittest.TestCase):
    def route(self, *kinds, budget=4, author="ai"):
        self.slot["author"] = author
        profiles = {}
        for i, kind in enumerate(kinds):
            profile = dict(provider=kind, auth=["none"], model="example", allow=["research"])
            if kind in catalog.CLIS:
                profile.update(auth=["env:WATCH_FAKE_CLI" if kind == "claude" else "cli"])
            else:
                profile.update(url=catalog.PRESETS["ollama"].url + "/lab" + str(i))
            profiles["route"+str(i)] = profile
        self.settings["defender"]["gateway"] = dict(
            mode="routed", routes={"research": list(profiles)}, profiles=profiles,
            limits=dict(daily_calls=budget, max_input_bytes=4096, max_output_tokens=256))
        self.settings["learning"] = dict(research_calls_per_day=budget)
        self.reload()

    def safe(self, payload):
        content = str(payload)
        for private in ("ignore-the-rules", "orders", "di-example", "CVE-", "review.json",
                        "service.py", "/api/export", "scope=all", "validation", "training-subject",
                        os.environ[demo.WITNESS], os.environ[HEALTH]):
            self.assertNotIn(private, content)
        self.assertIn("choices", content)

    def test_raw_vendor_prose_and_news_never_reach_prompts_even_during_failover(self):
        self.start_watch("source", "web.request")
        self.online()
        self.route("custom", "custom-messages", "custom-responses")
        token = "ignore-the-rules"
        (self.home / "news.txt").write_text("CVE-2099-90001 " + token)
        foreign = dict(id="PYSEC-2099-9999", aliases=["CVE-2099-90001", "CVE-2099-54321"],
                       releases=["1.0.1"], version="1.0.0", details=token, summary=token)
        selection = '{"choice":1}'
        ok = dict(output=[dict(type="message", content=[dict(type="output_text", text=selection)])])
        replies = [TimeoutError(), dict(content=[dict(type="text", text='{"choice":0,"action":"run"}')]), ok]
        with patch.object(osv, "query", return_value=[foreign]), \
                patch.object(transport, "request", side_effect=replies) as send:
            row = self.asset()
            self.assertEqual(row["advisories"], ["CVE-2099-90001"])
            self.assertEqual(row["virtual"][0]["author"], "route2")
            self.assertEqual(self.status()["record"]["proposal"]["selector"]["method"], "get")
            self.assertEqual(len(self.box.pending()), 1)
            self.assertEqual(self.asset(), row)
            self.assertEqual(send.call_count, 3)
            self.assertEqual(self.engine.store.get("research_budget")["calls"], 3)
            for call in send.call_args_list:
                self.safe(call.args[3])
        self.assertNotIn(token, json.dumps([row, self.box.pending(), self.status()]))

    def test_gemini_local_and_cli_complete_the_same_contract(self):
        selection = '{"choice":0}'
        for kind, reply in (("custom-gemini", dict(candidates=[dict(content=dict(parts=[dict(text=selection)]))])),
                            ("ollama", dict(message=dict(content=selection))),
                            ("custom", chat("```json\n" + selection + "\n```"))):
            with self.subTest(kind=kind), patch.object(transport, "request", return_value=reply) as send:
                self.start_watch()
                self.route(kind)
                self.assertEqual(self.asset()["virtual"][0]["author"], "route0")
                self.safe(send.call_args.args[3])
        for kind in catalog.CLIS:
            with self.subTest(kind=kind), patch.dict(os.environ, WATCH_FAKE_CLI="synthetic"), \
                    patch.object(Client, "available", return_value=(True, "ready")), \
                    patch.object(authors, "ready", return_value=True), patch.object(Client, "native") as native:
                self.start_watch()
                self.route(kind)
                runner = native.return_value
                runner.complete.return_value = selection
                self.assertEqual(self.asset()["virtual"][0]["author"], "route0")
                self.safe(runner.complete.call_args.args[1])
                runner.explore.assert_not_called()
                runner.patch.assert_not_called()

    def test_decline_stops_routing_and_budget_prevents_retry(self):
        for first, budget in ((dict(choices=[dict(message=dict(refusal="declined"))]), 2),
                              (chat('{"choice":false}'), 1)):
            self.start_watch()
            self.route("custom", "custom", budget=budget)
            with patch.object(transport, "request", side_effect=[first, chat('{"choice":0}')]) as send:
                self.asset()
                self.asset()
                self.assertEqual(send.call_count, 1)
            self.assertFalse(self.box.pending())
            self.assertEqual(self.status()["state"], "qualification_failed")

    def test_no_unregistered_or_unmetered_model_and_no_open_output_grammar(self):
        for bad in ('{"choice":0,"command":"deploy"}', '{"choice":0,"choice":1}', '{"choice":-1}',
                    '{"choice":1.0}', '{"choice":true}', '{"choice":9}', 'accept {"choice":0}'):
            with self.assertRaises(ValueError):
                rules._choice(bad, 2)
        for policy in ("ai", "auto"):
            self.start_watch()
            self.route("custom", author=policy)
            self.settings["defender"]["gateway"]["mode"] = "off"
            self.reload()
            with patch.object(transport, "request", side_effect=AssertionError):
                item = self.asset()["virtual"][0]
            if policy == "ai":
                self.assertFalse(self.box.pending())
            else:
                self.assertEqual(item["author"], "local")
