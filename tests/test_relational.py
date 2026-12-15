"""Independent checks on the disposable arena's field comparisons."""

from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from dynamic_immunity.events import http_event
from dynamic_immunity.immune import arena_twin, evolution, relational
from dynamic_immunity.immune.program import Invalid, Program


def view(a, b):
    args = [f"{k}={v}" for k, v in (("source", a), ("dest", b)) if v is not None]
    return {"method": "GET", "route": "/reports", "args": args}


def example():
    labels = ("cobalt", "silver", "ruby", "coral", "sienna")
    return evolution.Case(
        "server",
        "/reports",
        [view(s, s) for s in labels],
        [view(s, None) for s in labels] + [view("cobalt", "coral")],
        [],
        contract="approved",
    )


class Relations(TestCase):
    def setUp(self):
        self.program = relational.installed()
        self.case = example()

    def test_only_primitive_masks_cross_the_program_boundary(self):
        with patch.object(self.program, "run", wraps=self.program.run) as run:
            proposal, _ = relational.propose(self.case, self.program)
            run.assert_called_once_with([1] * 4, [0] * 5, fuel=180_000)
        self.assertNotIn("cobalt", repr(proposal))
        self.assertTrue(proposal.matches(view("mint", "mint")))
        self.assertFalse(proposal.matches(view("mint", "sage")))
        self.assertFalse(proposal.matches(view("mint", None)))
        self.assertFalse(proposal.matches(dict(view("mint", "mint"), method="POST")))
        self.assertFalse(proposal.matches(dict(view("mint", "mint"), route="/other")))
        self.assertFalse(
            proposal.matches(dict(view("mint", "mint"), unreadable="test"))
        )
        self.assertFalse(
            proposal.matches(
                http_event("GET", "/reports?source=mint&source=sage&dest=mint", {}).view
            )
        )

    def test_missing_values_are_not_differences(self):
        b = replace(
            self.case,
            allow=[view(x, x) for x in "abcde"],
            deny=[view(x, y) for x, y in zip("abcde", "bcdea", strict=True)],
        )
        obs, _ = relational.propose(b, self.program)
        self.assertTrue(obs.matches(view("mint", "sage")))
        for right in ("mint", None, "<redacted>", ""):
            self.assertFalse(obs.matches(view("mint", right)))

    def test_independent_relationships_require_both_normal_contrasts(self):
        def pair(i, j, k, m):
            return {
                "method": "POST",
                "route": "/transfer",
                "args": [f"a=x{i}", f"b=x{j}", f"c=y{k}", f"d=y{m}"],
            }

        case = replace(
            self.case,
            anchor="/transfer",
            deny=[pair(i, i, i, i) for i in range(5)],
            allow=[pair(i, i + 1, i, i) for i in range(5)]
            + [pair(i, i, i, i + 1) for i in range(5)],
        )
        prediction, _ = relational.propose(case, self.program)
        self.assertTrue(prediction.matches(pair(19, 19, 23, 23)))
        self.assertFalse(prediction.matches(pair(19, 19, 23, 24)))
        self.assertFalse(prediction.matches(pair(19, 20, 23, 23)))
        self.assertFalse(prediction.matches(pair(19, 20, 23, 24)))

    def test_disagreement_or_insufficient_evidence_abstains(self):
        a = self.case
        for candidate in (
            replace(a, surface="agent"),
            replace(a, contract=""),
            replace(a, evidence=["history"]),
            replace(a, deny=[view("red", "red")] * 4),
            replace(a, deny=a.deny[:-1] + [view("blue", "green")]),
            replace(a, allow=a.allow[:-1] + [view("red", "red")]),
            replace(a, allow=a.allow[:-1]),
            replace(a, deny=a.deny[:-1] + [dict(a.deny[-1], method="POST")]),
        ):
            self.assertIsNone(relational.propose(candidate, self.program)[0])
        other = replace(a, allow=[view("gold", "gold")] + a.allow)
        self.assertEqual(relational.observations([a, other]), [])
        self.assertEqual(
            relational.observations([a], protected=[view("gold", "gold")]), []
        )

    def test_no_secret_or_ambiguous_fields(self):
        self.assertEqual(
            relational._values({"args": ["access_token=green", "password=red"]}), {}
        )
        self.assertEqual(relational._values({"args": ["left=green", "left=1"]}), {})
        self.assertEqual(
            relational._values(
                {"args": ["left=green"], "_kept": {"args": ["left=<redacted>"]}}
            ),
            {},
        )

    def test_bad_code_and_incomplete_operator_controls_do_not_count(self):
        bad = Program("def learn(denied, normal):\n    return [4]", "learn")
        with self.assertRaises(Invalid):
            relational.propose(self.case, bad)
        with patch.object(relational, "installed", return_value=bad):
            self.assertEqual(
                arena_twin._relation_report([self.case], [], [], True),
                {"status": "unavailable"},
            )
        self.assertEqual(
            arena_twin._relation_report([self.case], [], [], False),
            {"status": "incomplete_normal_evidence"},
        )
