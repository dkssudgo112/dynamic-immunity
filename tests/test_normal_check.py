import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest import mock

from dynamic_immunity import cli
from dynamic_immunity.defender.providers import Provider
from dynamic_immunity.immune import normal_check
from dynamic_immunity.store import Store


JAPANESE_MOBILE = {"client": "mobile", "language": "japanese", "encoding": "compressed"}
SAMPLE = "GET /internal-reports?view=quarterly"


class NormalCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.path = self.home / "immunity.db"
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        self.store.add_keep("server", SAMPLE, source="operator")
        self.store.add_keep("server", "GET /other-reports", source="survey")
        self.store.save_antibody({
            "id": "language-rule",
            "state": "observing",
            "surface": "server",
            "origin": "defender",
            "signature": "language-rule",
            "rule": {
                "title": "Example learned language rule",
                "surface": "server",
                "scope": "untrusted",
                "match": {"all": [
                    {"field": "path_clean", "value": "/internal-reports"},
                    {"field": "headers.accept-language", "op": "startswith", "value": "ja-JP"},
                ]},
            },
        })

    def test_model_profile_finds_a_variant_only_match_without_changing_the_store(self):
        provider = mock.Mock(spec=Provider)
        plan = json.dumps({"profiles": [JAPANESE_MOBILE]})
        provider.complete.return_value = f"```json\n{plan}\n```"
        before = self.store.antibodies()
        report = normal_check.check(self.home, provider=provider)
        self.assertEqual(report["examples_checked"], 1)
        self.assertEqual(report["rules_checked"], 1)
        self.assertEqual(report["variant_only_matches"], 1)
        self.assertEqual(report["matches"], [{
            "keep_id": 1, "rule_id": "language-rule", "state": "observing",
            "scope": "untrusted", "baseline": False, "profiles": [4],
        }])
        self.assertEqual(report["profiles"][3], JAPANESE_MOBILE)
        provider.complete.assert_called_once()
        prompt = " ".join(provider.complete.call_args.args)
        for private in ("/internal-reports", "quarterly", "language-rule", "/other-reports"):
            self.assertNotIn(private, prompt)
        self.assertNotIn("/internal-reports", json.dumps(report))
        self.assertEqual(self.store.antibodies(), before)
        self.assertEqual(self.store.events(), [])

    def test_builtin_plan_works_through_the_cli(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = cli.main(["--home", str(self.home), "check-normal"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["planner"], "builtin")

    def test_atlas_cli_sends_only_the_catalog_to_the_configured_provider(self):
        response = {"choices": [{"message": {"content": json.dumps({"profiles": [JAPANESE_MOBILE]})}}]}
        output = io.StringIO()
        with mock.patch.dict("os.environ", {"ATLASCLOUD_API_KEY": "fixture-key"}), \
                mock.patch("dynamic_immunity.defender.providers.HttpProvider._post", return_value=response) as post, \
                redirect_stdout(output):
            result = cli.main(["--home", str(self.home), "check-normal", "--provider", "atlas",
                               "--model", "fixture-model"])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())["planner"], "atlas")
        post.assert_called_once()
        url, headers, body, timeout = post.call_args.args
        self.assertEqual(url, "https://api.atlascloud.ai/v1/chat/completions")
        self.assertEqual(headers, {"Authorization": "Bearer fixture-key"})
        self.assertEqual(body["model"], "fixture-model")
        self.assertEqual(timeout, 45)
        self.assertNotIn("/internal-reports", json.dumps(body))

    def test_missing_database_is_not_created(self):
        missing = self.home / "missing"
        with redirect_stdout(io.StringIO()):
            result = cli.main(["--home", str(missing), "check-normal"])
        self.assertEqual(result, 2)
        self.assertFalse(missing.exists())

    def test_read_only_store_rejects_writes(self):
        with closing(Store(self.path, read_only=True)) as reader:
            self.assertEqual(len(reader.keeps("server")), 2)
            with self.assertRaises(sqlite3.OperationalError):
                reader.put("normal_check", True)
        self.assertIsNone(self.store.get("normal_check"))

    def test_invalid_model_plans_are_rejected(self):
        for text in (
            json.dumps({"profiles": [{**JAPANESE_MOBILE, "note": "free text"}]}),
            json.dumps({"profiles": [{**JAPANESE_MOBILE, "language": "custom"}]}),
            json.dumps({"profiles": [JAPANESE_MOBILE, JAPANESE_MOBILE]}),
            '{"profiles":[],"profiles":[]}',
            '{"profiles":[]}' + " " * normal_check.MAX_PLAN_LENGTH,
        ):
            with self.subTest(text=text[:96]), self.assertRaises(ValueError):
                normal_check.parse_plan(text)


if __name__ == "__main__":
    unittest.main()
