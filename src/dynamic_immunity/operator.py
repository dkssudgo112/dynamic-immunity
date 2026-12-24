"""Operator boundary shared by command classification and dispatch. Parsing never runs a command."""
from __future__ import annotations

import argparse
from functools import lru_cache
import os


def agent_session():
    # Defense in depth for recognizable sessions. Do not use inheritance as an OS identity check.
    return any(os.environ.get(key) for key in (
        "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_SESSION_ID", "GEMINI_CLI",
    ))


def read_only(args):
    command = getattr(args, "command", None)
    if command in ("status", "incidents"):
        return True
    actions = {"antibody": ("list", "show"), "keep": ("list",), "approvals": ("list", "show"), "mcp": ("pins",),
               "spots": ("list",)}
    if isinstance(command, str) and command in actions:
        return args.action in actions[command]
    return (command in ("respond", "virtual", "watch") and getattr(args, "task", None) == "status"
            and not getattr(args, "html", None))


class _QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid command")

    def _print_message(self, message, file=None):
        pass

    def exit(self, status=0, message=None):
        raise ValueError("non-dispatching command")


@lru_cache(maxsize=1)
def _parser():
    from .cli import build_parser
    return build_parser(_QuietParser)


def allows(arguments):
    if arguments in (["--help"], ["-h"], ["--version"]):
        return True
    try:
        return read_only(_parser().parse_args(arguments))
    except (ValueError, TypeError, AttributeError, argparse.ArgumentError, SystemExit):
        return False
