"""Configuration and on-disk layout.

Everything lives in one directory (the "home"): ``config.json``, the SQLite
store, operator rules, imported vaccine packs. It is resolved in this order:

1. the ``IMMUNITY_HOME`` environment variable,
2. the nearest ``.immunity`` directory at or above the working directory,
3. ``~/.immunity``.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
from pathlib import Path
from typing import Any

HOME_ENV = "IMMUNITY_HOME"
DIR_NAME = ".immunity"

DEFAULTS: dict[str, Any] = {
    "mode": "enforce",  # enforce | observe (observe never blocks, it only records)
    "stages": {
        "watch": 25,
        "quarantine": 60,
        "blocked": 100,
        "half_life_seconds": 1800,
        "hold_seconds": 900,       # a stage, once reached, lasts at least this long
        "block_seconds": 900,
        "block_max_seconds": 86400,
    },
    "fever": {
        "trigger": 5,           # escalations within the window that start a fever
        "window_seconds": 300,
        "duration_seconds": 900,
        "multiplier": 1.5,
    },
    "server": {
        "authz_proxy": "nginx",  # pin one trusted header contract per authorization listener
        "trust_forwarded_for": False,
        "forwarded_hops": 1,     # proxies in front that each add an address to X-Forwarded-For
        "max_inspect_bytes": 1048576,
        "sensitive_prefixes": ["/admin", "/login", "/api/auth", "/api/admin"],
        "tarpit_ms": 1500,
        # Whose records the application hands out, learned from its JSON answers (by either proxy). "off" reads no answers,
        # "observe" learns and reports an answer with somebody else's records, "enforce" withholds it. See docs/owners.md.
        "owners": {"mode": "off"},
        "burst": {"requests": 60, "seconds": 10},
        "probe": {"misses": 15, "seconds": 60},
        # How often the stored record of an established client is rewritten for requests nothing is
        # noted about. In between they are counted in memory. 0 rewrites it on every request.
        "touch_seconds": 60,
        # Opt-in: keep a bounded recent request log (per installation) so an incident can show the
        # client's earlier, unflagged requests as context. 0 turns it off.
        "recent_context_seconds": 0.0,
        "recent_context_requests": 15,
        "recent_context_keep": 2000,
        # A blocked client that keeps sending: this many of its requests a minute are judged and recorded
        # in full (the next rule is written from them), and after that one every so many seconds, which
        # is also how soon a release takes effect. The rest are refused from memory and counted.
        # "blocked_recheck_seconds": 0 judges every request in full.
        "blocked_recorded_per_minute": 30,
        "blocked_recheck_seconds": 2,
        # How long a request may wait for the engine, in milliseconds. One that would wait longer is not
        # judged: it gets the answer named in "overload" ("allow" or "deny") and an alert is recorded.
        # While that lasts, a client that sends faster than "burst" allows is refused either way.
        # 0 = wait as long as it takes.
        "max_wait_ms": 50,
        "overload": "allow",
        "decoys": {
            "enabled": True,
            "paths": [
                "/.env", "/.env.bak", "/.git/config", "/.aws/credentials",
                "/config.php.bak", "/backup.sql", "/wp-login.php", "/phpmyadmin/",
                "/actuator/env", "/server-status", "/admin/config.json", "/.ssh/id_rsa",
            ],
        },
    },
    "agent": {
        "headless": False,       # True turns every "ask" into "deny"
        "confirm_after_untrusted": "linked",  # linked | off | suspicious | egress | writes (MCP, subsequent calls)
        "trusted_mcp": [],       # MCP server names whose results and annotations are taken at face value
        "egress_allow": ["localhost", "127.0.0.1", "::1"],
        "mcp_require_pin": False,      # refuse calls to tools that never appeared in a tools/list
        "mcp_shutdown_seconds": 2.0,
    },
    "defender": {
        "enabled": True,
        "providers": ["auto"],   # or a list from: claude, codex, agy, gemini, anthropic, openai, google
        "models": {},            # per provider, for example {"anthropic": "claude-opus-5-5"}
        "roles": {},             # per role, for example {"investigate": ["claude"], "review": ["codex"]}
    },
    "sensors": {"logs": [], "canaries": True, "ignore_ips": [], "max_resume_age_seconds": 3600},
    "dreaming": {"enabled": True, "suppress": [], "share_research_focus": False},
    "control": {"enabled": False},  # optional cross-domain worker, see docs/enterprise.ko.md
    "feeds": {"paths": [], "sboms": [], "nginx": {}, "kev": False, "installed_python": [],
              "vendor_files": [], "osv_enabled": True},  # opt-in inventories and reference feeds
    "updates": {},               # named commands that may run after a person approves; see docs/deployment.md
    "patch": {},                 # source, test_command, deploy_command, ... for drafted fixes and versions; see docs/deployment.md
    "learning": {
        "enabled": True,
        "contracts": [],  # operator-approved allow/deny examples for offline experiments
        "strategy_search": True,  # compare bounded search policies offline, even without incidents
        "asset_routes": [],  # explicit local package-to-capability bindings
        "authored": True,  # re-use an independently qualified classifier
        "research_calls_per_day": None,  # a ceiling, if wanted. Only API providers selected for defender.roles.research are called
        "arena_red_models": 0,  # opt in to 1..3 synthetic problem designers on the daily timer
        "min_support": 3,
        "observe_seconds": 86400,
        # A match only counts as "normal traffic" when it comes from a client with a clean history this
        # long and this many requests. A first-time visitor proves nothing either way.
        "established_seconds": 600,
        "established_requests": 5,
        # After something was held against a client, this long without another incident restores its standing.
        "standing_recovery_seconds": 7 * 86400,
        # How many independent clients in good standing it takes to (a) stop a learned rule from applying to
        # such clients, and (b) throw a rule out because it matches what many of them normally do.
        "clean_quorum": 2,
        "reject_quorum": 5,
        # Passes per rule and window that a client in good standing gets for a scoped learned rule. 0 = none.
        "clean_pass_budget": 5,
        "clean_pass_window_seconds": 86400,
        # Normal samples on the same route or tool that must exist, and leave a rule alone, before the rule
        # may refuse clients in good standing.
        "precedent_samples": 3,
        "antibody_ttl_seconds": 30 * 86400,
        "max_antibodies": 500,
        "corpus_size": 5000,
        "corpus_per_client": 200,
        "corpus_sample": 1.0,
        # The sample of normal traffic is spread over this many windows of this length, and "several
        # independent clients do this" only throws a rule out when it was seen in this many of them.
        # One burst of requests, however many addresses it comes from, is one window.
        "normal_window_seconds": 7200,
        "corpus_windows": 12,
        "normal_support_windows": 3,
        # ...and when the clients doing it outnumber the clients that were caught doing it by this factor.
        "normal_to_hostile_ratio": 4,
        # A rule written from an attack recorded here refuses clients without standing at once, while it
        # still only observes clients in good standing. Off by default; see docs/arena.md.
        "contain_while_observing": False,
    },
    # Experience from other services without anybody's hand; see docs/defender.md. "hub" is the guard that keeps the guide.
    "experience": {"auto": False, "hub": "", "service": "", "cafile": "", "lessons_per_day": None},
    "drill": {"interval_seconds": 6 * 3600, "variants": 6},
    "notify": {"min_stage": "quarantine"},
    # Notifications and approvals over Slack, Discord, Telegram and a generic webhook; see docs/channels.md.
    "outbox": {"approval_timeout_seconds": 1800, "dedupe_seconds": 600, "http_timeout_seconds": 8,
               "max_attempts": 6, "retry_seconds": 15, "announce_results": True,
               "retention_seconds": 1209600, "project_url": "", "channels": {}},
    "audit": {"max_events": 50000},
    # Several machines, one defence; see docs/fleet.md. The token is the shared secret every machine
    # signs with; it may also come from the environment (IMMUNITY_FLEET_TOKEN).
    # Graph reads never authorize an operation. Sharing requires an explicit mapping at both ends.
    "knowledge": {"enabled": True, "recall": True, "publish": {}, "subscribe": {}},
    "fleet": {"token": "", "node": "", "interval_seconds": 5, "max_clock_skew_seconds": 300},
}


# What a new installation starts with beyond the defaults above. It is written into config.json, where the operator sees it and can
# turn it off. An installation that exists keeps what it has: an update must not change what happens to a running service.
# Left out on purpose, see docs/deployment.md#what-to-turn-on: withholding answers, running a drafted fix before somebody approved it, a
# refusal in place of every question to a person, and whatever needs a secret or an address first. The settings of ``patch`` do nothing
# until the operator says where the code is (sources.py).
NEW_HOME: dict[str, Any] = {
    "server": {"owners": {"mode": "observe"}, "recent_context_seconds": 900},
    "agent": {"mcp_require_pin": True},
    "defender": {"roles": {"research": ["anthropic", "openai"]}, "timers": {"source": 600}},
    "learning": {"contain_while_observing": True, "arena_red_models": 1},
    "feeds": {"kev": True},
    "experience": {"auto": True},
    "patch": {"automatic": True, "versions": True, "test_before_approval": False},
}


def find_home(start: Path | None = None) -> Path:
    env = os.environ.get(HOME_ENV)
    if env:
        return Path(env).expanduser()
    here = (start or Path.cwd()).resolve()
    for candidate in (here, *here.parents):
        if (candidate / DIR_NAME).is_dir():
            return candidate / DIR_NAME
    return Path.home() / DIR_NAME


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def load(home: Path) -> dict[str, Any]:
    config = copy.deepcopy(DEFAULTS)
    path = home / "config.json"
    if path.is_file():
        try:
            _merge(config, json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"immunity: cannot read {path}: {exc}") from exc
    return config


def new_home(home: Path, overrides: dict[str, Any] | None = None, *, again: bool = False) -> dict[str, Any]:
    """``init_home`` for an operator: a home that does not exist yet starts with ``NEW_HOME``. ``again`` brings that to one that does,
    except where its operator has set something else."""
    path = home / "config.json"
    if again or not path.is_file():
        stored = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        overrides = _merge(_merge(copy.deepcopy(NEW_HOME), stored), overrides or {})
    return init_home(home, overrides)


def init_home(home: Path, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Create the home directory with a config file and per-install honeytokens."""
    home.mkdir(parents=True, exist_ok=True)
    (home / "rules").mkdir(exist_ok=True)
    (home / "vaccines").mkdir(exist_ok=True)
    path = home / "config.json"
    stored: dict[str, Any] = {}
    if not path.exists() and Path(__file__).with_name("_web").is_dir():
        # Applied only to HTTP proxy listeners. Installing a web wheel over a
        # previous installation must never opt its existing sites into inspection.
        stored["waf"] = {"mode": "observe"}
    if path.is_file():
        stored = json.loads(path.read_text(encoding="utf-8"))
    if overrides:
        _merge(stored, overrides)
    if "honeytokens" not in stored:
        # Fake credentials served only by decoys. Nothing legitimate ever holds
        # them, so seeing one again identifies whoever read a decoy.
        stored["honeytokens"] = [
            # No recognisable prefix: this source is public, and a prefix would tell a careful reader
            # which credentials not to touch.
            secrets.token_hex(20),
            secrets.token_urlsafe(30),
        ]
    path.write_text(json.dumps(stored, indent=2) + "\n", encoding="utf-8")
    gitignore = home / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text("immunity.db*\nconfig.json\nai-keys/\n", encoding="utf-8")
    return load(home)
