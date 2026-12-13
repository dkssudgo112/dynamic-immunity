"""Run the Windows Edge checks without letting a missing executable turn CI green."""
import os
import sys
import unittest

from dynamic_immunity import edge


def main():
    os.environ.pop("IMMUNITY_EDGE", None)
    if not edge.release_binary().is_file():
        raise SystemExit("missing release build")
    suite = unittest.defaultTestLoader.loadTestsFromNames([
        "test_edge_check.OneCommand", "test_edge_commands",
        "test_edge_proxy_review", "test_edge_engine_suite",
    ])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() and result.testsRun and not result.skipped else 1


if __name__ == "__main__":
    sys.exit(main())
