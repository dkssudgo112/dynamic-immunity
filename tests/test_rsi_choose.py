"""A learning method is replaced only by one that taught better. No model is called."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

FOLDER = str(Path(__file__).resolve().parents[1] / "benchmarks" / "rsi")
with patch.object(sys, "path", [FOLDER, *sys.path]):
    import choose


def rows(**stopped):
    return [{"task": "near-%s/0/0" % k, "hit": [True] * v + [False] * (10 - v), "false": 0, "ordinary": 100, "error": 0}
            for k, v in stopped.items()]


class Choice(unittest.TestCase):
    def test_consistent_gain_replaces(self):
        out = choose.better([rows(a=3, b=4, c=5)] * 2, [rows(a=5, b=6, c=8), rows(a=4, b=5, c=7)], {"near-c"})
        self.assertTrue(out["replaced"])

    def test_tie_luck_and_known_only_gains_do_not(self):
        same = rows(a=3, b=4, c=5)
        for new in ([same, same], [rows(a=3, b=4, c=9)] * 2, [rows(a=9, b=9, c=5)] * 2, [rows(a=9, b=9, c=9), same]):
            self.assertFalse(choose.better([same, same], new, {"near-c"})["replaced"])

    def lineage(self, arm, strength):
        """strength: score of a learner written with the study named so. Learners and studies are plain labels here."""
        calls = []

        def write(cfg, label, body, pool):
            used = body["study"]["source"]
            calls.append((label, used))
            n = int(used[1:])
            return "L%d" % strength[n], "S%d" % (n + 1), "p%d" % (n + 1), ""

        def measure(run, spec, panel):
            code = spec[1] if isinstance(spec, tuple) else spec
            return rows(**{s[1]: int(code[1:]) for s in panel})
        cfg = {"run": "x", "batches": 4}
        with patch.object(choose.m, "plan", lambda c, b: [[("near", "s%d" % (3 * i + j)) for j in range(3)] for i in range(4)]), \
                patch.object(choose.m, "first", lambda c, b: ("L1", "S0", "p0", "")), patch.object(choose.m, "write", write), \
                patch.object(choose.m, "measured", lambda *a: [1]), patch.object(choose.t, "measure", measure), \
                patch.object(choose.t, "tasks", lambda *a: []):
            return choose.lineage(cfg, 0, arm), calls

    def test_worse_method_is_discarded_and_better_one_is_kept(self):
        out, _ = self.lineage("chosen", {0: 5, 1: 2, 2: 2})
        self.assertEqual([s["duel"] and s["duel"]["replaced"] for s in out["steps"][1:]], [None, False, False])
        self.assertEqual(out["steps"][-1]["methods"][0]["study"], "S0")
        self.assertEqual(out["steps"][-1]["learner"], "L5")
        out, _ = self.lineage("chosen", {0: 3, 1: 5, 2: 7})
        self.assertEqual([s["duel"] and s["duel"]["replaced"] for s in out["steps"][1:]], [None, True, True])
        self.assertEqual(out["steps"][-1]["learner"], "L7")

    def test_arms_spend_the_same_and_differ_only_in_the_method(self):
        used = {}
        for arm in choose.ARMS:
            used[arm] = sorted((label, s) for label, s in self.lineage(arm, {0: 5, 1: 2, 2: 2})[1])
        self.assertEqual({len(v) for v in used.values()}, {12})
        self.assertEqual({s for _, s in used["frozen"]}, {"S0"})
        self.assertEqual([s for _, s in used["revised"]], ["S%d" % n for n in (0, 1, 2) for _ in range(4)])
        self.assertEqual([s for _, s in used["chosen"]], ["S0"] * 4 + ["S0", "S0", "S1", "S1"] * 2)


if __name__ == "__main__":
    unittest.main()
