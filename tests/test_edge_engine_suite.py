"""The engine's own tests, with the Rust engine doing the judging.

The tests named below were written for the Python engine, most of them before there was another one.
Here they run again with every server request judged by ``immunity-edge`` (see ``edge_shim``), on the
store the test looks into afterwards. A test that passes with either engine says the two behave
alike in what that test cares about; together they are a description of the engine that nobody wrote
with the port in mind.

Tests that are about how the Python engine is built, not about what an engine does, cannot pass
this way. They are listed with the reason. A test in that list that does pass is reported too, so
that the list stays true.
"""

import importlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import edge_shim  # noqa: E402

MODULES = ("test_engine", "test_hot_path", "test_immune", "test_poisoning", "test_classic_attacks",
           "test_cycle_extras", "test_reader_total", "test_fleet")

# test id -> why it is about the Python engine and not about an engine
LOCK = "holds the Python engine's lock to stand for a busy engine; the edge has no such lock"
WRITES = "counts what the Python engine writes by wrapping its store; the edge writes to the store itself"
OUTSIDE = ("blocks or releases the client from the Python process and expects the judging engine to know at once; "
           "an engine in another process learns of it from the store, one request or two seconds later")
PYTHON_ONLY: dict[str, str] = {
    "test_hot_path.Overload.test_a_blocked_client_is_refused_even_then": LOCK,
    "test_hot_path.Overload.test_a_request_that_would_wait_too_long_is_not_judged": LOCK,
    "test_hot_path.Overload.test_agent_calls_wait_and_zero_means_wait_as_long_as_it_takes": LOCK,
    "test_hot_path.Overload.test_it_can_be_set_to_refuse_instead": LOCK,
    "test_hot_path.Overload.test_whoever_floods_the_guard_is_the_one_turned_away": LOCK,
    "test_hot_path.Metrics.test_the_counters_can_be_scraped": LOCK,
    "test_hot_path.QuietRequests.test_a_request_something_is_noted_about_is_always_written": WRITES,
    "test_hot_path.QuietRequests.test_an_established_clients_record_is_not_rewritten_for_every_request": WRITES,
    "test_hot_path.QuietRequests.test_zero_writes_every_request": WRITES,
    "test_hot_path.BlockedClients.test_a_blocked_client_that_keeps_sending_is_refused_from_memory": OUTSIDE,
    "test_hot_path.BlockedClients.test_a_release_takes_effect_at_once_here_and_soon_everywhere_else": OUTSIDE,
}


def run(modules=MODULES):
    """Run the modules with the edge judging. Returns (number of tests, {test id: what went wrong})."""
    undo = edge_shim.install()
    wrong: dict[str, str] = {}
    count = 0
    try:
        for name in modules:
            module = importlib.import_module(name)
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            result = unittest.TestResult()
            suite.run(result)
            count += result.testsRun
            for test, text in result.failures + result.errors:
                wrong[test.id()] = text
    finally:
        undo()
    return count, wrong


@unittest.skipUnless(edge_shim.BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class EnginesOwnTests(unittest.TestCase):
    def test_the_engines_own_tests_pass_with_the_edge_judging(self):
        count, wrong = run()
        unexpected = {name: text for name, text in wrong.items() if name not in PYTHON_ONLY}
        self.assertGreaterEqual(count, 150)
        self.assertEqual(sorted(unexpected), [], "\n\n".join(f"{name}\n{text}" for name, text in unexpected.items()))
        passing = sorted(name for name in PYTHON_ONLY if name not in wrong)
        self.assertEqual(passing, [], "listed as about the Python engine only, but they pass")


if __name__ == "__main__":
    # ``python tests/test_edge_engine_suite.py --list`` shows what fails and why, one line each.
    if "--list" in sys.argv:
        total, failed = run()
        print(f"{total} tests, {len(failed)} not passing")
        for name, text in sorted(failed.items()):
            print(" ", name, "|", text.strip().splitlines()[-1][:160])
    else:
        unittest.main()
