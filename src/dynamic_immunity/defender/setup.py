"""One installation flow for model discovery, credentials, verification, grants and spending policy."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
import tempfile
from copy import deepcopy
from pathlib import Path

from .. import sources
from . import credentials
from .catalog import ACTIONS, CLIS, DEFAULT_LIMITS, PRESETS, ROLES, check, discovery, endpoint, valid_id
from .gateway import PROBE, Gateway, local_only, validate
from .providers import ProviderError, Roster

MODES = ("off", "local", "routed")
LIMITS = (*DEFAULT_LIMITS, "daily_calls", "daily_tokens", "daily_usd")
LONG, WIDE = 16384, 200_000     # what a review of the code takes


def _list(raw):
    return [v.strip() for v in raw.split(",") if v.strip()]


def _auth_flags(p):
    p.add_argument("--storage", choices=("file", "keyring"), default="file" if os.name == "posix" else "keyring",
                   help="where to save a key supplied by hidden prompt or stdin")
    choice = p.add_mutually_exclusive_group()
    choice.add_argument("--auth", action="append", metavar="REF",
                        help="ordered env:NAME, file:/path, dotenv:NAME:/path, keyring:ID, aws:PROFILE, cli or none")
    choice.add_argument("--key-env", metavar="NAME")
    choice.add_argument("--key-file", metavar="PATH")
    choice.add_argument("--key-stdin", action="store_true", help="read a raw key from stdin into private storage")
    choice.add_argument("--prompt-key", action="store_true", help="save a key from a hidden TTY prompt")
    choice.add_argument("--no-auth", action="store_true", help="only for numeric loopback")


def _limits(p):
    for key in LIMITS:
        p.add_argument("--"+key.replace("_", "-"), type=float if key.endswith("usd") else int)


def _prices(p):
    for key in ("flat-usd", "input-per-million", "output-per-million"):
        p.add_argument("--"+key, type=float, help="operator price in USD")


def register(p):
    commands = p.add_subparsers(dest="task")
    commands.add_parser("catalog", help="list presets and detect CLIs and key variables offline")
    commands.add_parser("setup", help="guided model and credential setup")
    commands.add_parser("status", help="inspect routing, readiness and the last real checks")
    commands.add_parser("off", help="stop all managed model requests, keeping profiles")
    commands.add_parser("usage", help="show aggregate usage and blocked requests").add_argument("--days", type=int, default=1)
    probe = commands.add_parser("test", aliases=["probe"], help="verify a text inference using a random challenge")
    probe.add_argument("name", help="profile ID or 'all'")
    commands.add_parser("models", help="query a configured endpoint for model IDs").add_argument("name")
    route = commands.add_parser("route", help="replace an ordered role allowlist, empty disables the role")
    route.add_argument("role", choices=ROLES)
    route.add_argument("profiles", nargs="*")
    policy = commands.add_parser("policy", help="change global egress and daily limits")
    policy.add_argument("--mode", choices=MODES)
    policy.add_argument("--clear", choices=LIMITS, action="append", default=[], help="remove a custom limit")
    _limits(policy)
    commands.add_parser("remove", help="detach a profile without deleting secrets").add_argument("name")
    for task in ("add", "auth", "edit"):
        cmd = commands.add_parser(task, help={"add": "configure a new named model",
                                  "auth": "replace or append a credential reference",
                                  "edit": "change a profile's model, permissions, limits or price"}[task])
        cmd.add_argument("name")
        cmd.add_argument("--probe", action="store_true", help="verify with synthetic data before committing")
        if task != "edit":
            _auth_flags(cmd)
        if task == "auth":
            cmd.add_argument("--append", action="store_true")
            continue
        if task == "add":
            cmd.add_argument("--provider", choices=PRESETS, required=True)
            cmd.add_argument("--url", help="fixed custom API base URL")
            cmd.add_argument("--region", help="AWS region for Bedrock")
            cmd.add_argument("--mode", choices=MODES, help="explicitly select the gateway egress mode")
        else:
            cmd.add_argument("--clear", choices=LIMITS, action="append", default=[], help="remove a limit of this profile")
        cmd.add_argument("--model")
        cmd.add_argument("--roles", help="comma-separated roles, new assignments go last")
        cmd.add_argument("--allow", help="comma-separated data classes permitted for this profile")
        cmd.add_argument("--actions", help="comma-separated permissions: notify, propose, contain")
        _prices(cmd)
        _limits(cmd)


def _emit(value):
    print(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2))


def _ask(label, default=""):
    print(label + (f" [{default}]" if default else "") + " ", file=sys.stderr, end="", flush=True)
    answer = input().strip()
    return answer or default


def _yes(label, default="no"):
    return _ask(label, default).lower() in ("y", "yes", "예", "네")


def _gateway(engine, policy=None):
    settings = engine.config.get("defender", {})
    if policy is None:
        return Gateway(settings, engine.store)
    return Gateway({**settings, "gateway": policy}, engine.store, staging=True)


def _profile(gw, name):
    check(gw.managed and name in gw.policy["profiles"], "unknown profile, use immunity ai setup")
    return gw.client(name)


def _probe(gw, name):
    client = _profile(gw, name)
    before = gw.meter.usage()["calls"]
    try:
        check(client.ready(), "client or credential unavailable")
        nonce = "DI-" + secrets.token_hex(8)
        client.complete(PROBE, nonce, role="probe", timeout=60)
        result = {"provider": name, "state": "verified"}
    except ProviderError as exc:
        result = {"provider": name, "state": "check_failed", "reason": str(exc)}
    result["model_calls"] = gw.meter.usage()["calls"] - before
    return result


def probe_profile(engine, name):
    return _probe(_gateway(engine), name)


def status(engine):
    gw = _gateway(engine)
    if not gw.managed:
        roster = Roster(engine.config, store=engine.store)
        return {"mode": "legacy" if gw.allowed("", "triage") else "off", "model_calls": 0,
                "providers": [{"name": p.name, "state": "unchecked"} for p in roster.providers],
                "next": "immunity ai setup"}
    providers = []
    for name, cfg in gw.policy["profiles"].items():
        client = gw.client(name)
        health = gw.meter.health(client.verification)
        eligible, _ = client.available()
        keys = [gw.meter.health(client.slot(i)) for i in range(len(cfg["auth"]))]
        providers.append({"name": name, "driver": client.driver, "model": client.model,
                          "state": health.get("state", "unchecked") if eligible else "unavailable",
                          "last_check": health.get("checked"), "endpoint": cfg.get("url") or cfg.get("region"),
                          "auth": [v.split(":", 1)[0] for v in cfg["auth"]], "allow": cfg["allow"],
                          "actions": cfg.get("actions", []), "key_health": keys, "limits": cfg.get("limits", {}),
                          "price": cfg.get("price", {}), "local": local_only(cfg)})
    return {"mode": gw.policy["mode"], "providers": providers, "routes": gw.policy["routes"],
            "limits": gw.limits, "model_calls": 0, "role_data": ROLES}


def _commit(home, old, policy):
    validate(policy)
    path = home / "config.json"
    obj = json.loads(old)
    obj.setdefault("defender", {})["gateway"] = policy
    obj["defender"]["providers"] = [] if policy["mode"] == "off" else list(policy["profiles"])
    raw = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=home) as tmp:
        staged = Path(tmp)/"config.json"
        with open(staged, "xb", opener=lambda f, flags: os.open(f, flags, 0o600)) as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        lock = home/".ai-save"
        try:
            lock.mkdir(mode=0o700)
        except FileExistsError:
            raise ProviderError("AI configuration is being saved") from None
        try:
            check(not path.is_symlink() and path.read_bytes() == old, "configuration changed, retry")
            staged.replace(path)
        finally:
            lock.rmdir()


def _default_ref(provider, url):
    preset = PRESETS[provider]
    if provider in CLIS and provider != "claude":
        return "cli"
    if provider == "bedrock":
        return "aws:default"
    if not preset.env and url and endpoint(url)[1]:
        return "none"
    if provider == "google" and not os.environ.get("GEMINI_API_KEY") and os.environ.get("GOOGLE_API_KEY"):
        return "env:GOOGLE_API_KEY"
    if url != preset.url and preset.url and preset.env:
        return ""
    return "env:" + preset.env if preset.env else ""


def _refs(args, home, provider, url, cleanup):
    if args.prompt_key or args.key_stdin:
        check(not args.prompt_key or sys.stdin.isatty(), "a hidden prompt needs a terminal")
        value = getpass.getpass("API key: ") if args.prompt_key else sys.stdin.readline(8194)
        secret = credentials.save(home, value, args.storage)
        cleanup.append(secret)
        return [secret]
    if args.key_file:
        return ["file:" + str(Path(args.key_file).expanduser().absolute())]
    if args.key_env:
        return ["env:" + args.key_env]
    if args.no_auth:
        return ["none"]
    if args.auth:
        return args.auth
    ref = _default_ref(provider, url)
    check(ref and args.task != "auth", "choose a credential reference")
    return [ref]


def _values(args, names):
    return {k: getattr(args, k) for k in names if getattr(args, k, None) is not None}


def _change(home, policy, args, cleanup):
    profiles, routes = policy["profiles"], policy["routes"]
    name = getattr(args, "name", None)
    if args.task == "route":
        routes[args.role] = args.profiles
    elif args.task == "off":
        policy["mode"] = "off"
    elif args.task == "policy":
        for key in args.clear:
            policy["limits"].pop(key, None)
        policy["limits"].update(_values(args, LIMITS))
        if args.mode:
            policy["mode"] = args.mode
    else:
        check(valid_id(name) and name != "all", "choose a short lowercase profile ID")
        if args.task == "add":
            check(name not in profiles, "profile exists, use edit or auth")
            preset = PRESETS[args.provider]
            url = (args.url or preset.url).rstrip("/")
            cfg = {"provider": args.provider, "model": args.model or "", "url": url, "allow": [],
                   "actions": [], "auth": _refs(args, home, args.provider, url, cleanup)}
            if args.region:
                cfg["region"] = args.region
            profiles[name] = cfg
            if args.mode:
                policy["mode"] = args.mode
        check(name in profiles, "unknown profile")
        cfg = profiles[name]
        if args.task == "remove":
            del profiles[name]
            for row in routes.values():
                if name in row:
                    row.remove(name)
        elif args.task == "auth":
            refs = _refs(args, home, cfg["provider"], cfg.get("url"), cleanup)
            cfg["auth"] = (cfg["auth"] if args.append else []) + refs
        else:
            if args.model is not None:
                cfg["model"] = args.model
            if args.roles is not None:
                roles = _list(args.roles)
                check(all(role in ROLES for role in roles), "unknown AI role")
                for role, row in routes.items():
                    if name in row and role not in roles:
                        row.remove(name)
                for role in roles:
                    if name not in routes.setdefault(role, []):
                        routes[role].append(name)
                if args.task == "add" and args.allow is None:
                    cfg["allow"] = sorted({ROLES[k] for k in roles})
            if args.allow is not None:
                cfg["allow"] = _list(args.allow)
            if args.actions is not None:
                cfg["actions"] = _list(args.actions)
            if price := _values(args, ("input_per_million", "output_per_million", "flat_usd")):
                cfg["price"] = price
            for key in getattr(args, "clear", ()):
                cfg.get("limits", {}).pop(key, None)
            if limits := _values(args, LIMITS):
                cfg.setdefault("limits", {}).update(limits)
    validate(policy)


def _edit(engine, args, *, interactive=False):
    home = engine.home
    old = (home/"config.json").read_bytes()
    original = json.loads(old).get("defender", {})
    policy = deepcopy(original.get("gateway", {"mode": "routed", "profiles": {}, "routes": {}, "limits": {}}))
    cleanup = []
    try:
        _change(home, policy, args, cleanup)
        if getattr(args, "long_answers", False):        # a review lists weak spots, rules and typical requests
            policy["limits"]["max_output_tokens"] = max(LONG, policy["limits"].get("max_output_tokens", 0))
            policy["limits"]["max_input_bytes"] = max(WIDE, policy["limits"].get("max_input_bytes", 0))
        if interactive:
            cfg = policy["profiles"][args.name]
            if args.list_models:
                ids = _profile(_gateway(engine, policy), args.name).models()
                check(ids, "the endpoint listed no usable models, enter a model ID manually")
                for i, model in enumerate(ids[:100], 1):
                    print(f"{i:3}  {model}", file=sys.stderr)
                selected = _ask("Model ID or number")
                if selected.isdecimal() and 1 <= int(selected) <= min(len(ids), 100):
                    selected = ids[int(selected)-1]
                check(selected in ids, "choose a listed model ID")
                cfg["model"] = selected
                validate(policy)
            print(json.dumps({"profile": args.name, "model": cfg["model"], "endpoint": cfg["url"],
                              "mode": policy["mode"], "routes": policy["routes"], "allow": cfg["allow"],
                              "actions": cfg["actions"], "limits": {**DEFAULT_LIMITS, **policy["limits"]},
                              "profile_limits": cfg.get("limits"), "prices": cfg.get("price")},
                             indent=2), file=sys.stderr)
            check(_yes("Apply this plan if checks succeed? Existing legacy fallbacks will be disabled."), "cancelled")
        result = {"state": "saved", "mode": policy["mode"], "routes": policy["routes"],
                  "profiles": list(policy["profiles"]), "restart_existing_workers": True}
        if getattr(args, "probe", False):
            result["test"] = _probe(_gateway(engine, policy), args.name)
            if result["test"]["state"] != "verified":
                return dict(result, state="check_failed", saved=False)
        _commit(home, old, policy)
        cleanup.clear()
        return result
    finally:
        for ref in cleanup:
            credentials.discard(ref)


def wizard(engine):
    """A terminal is mandatory for key entry, and every external probe is explicit."""
    check(sys.stdin.isatty(), "run immunity ai setup in a terminal or use immunity ai add")
    print("Dynamic Immunity  /  AI setup\nNo network calls during discovery. A test may incur charges.", file=sys.stderr)
    original = engine.config["defender"].get("gateway", {})
    mode = _ask("Mode (local = loopback only, routed = explicit profiles, off)", original.get("mode", "local"))
    check(mode in MODES, "choose local, routed or off")
    if mode == "off":
        return _edit(engine, argparse.Namespace(task="off"))
    rows = sorted(discovery(), key=lambda p: not (p["installed"] or p["key_present"]))
    if mode == "local":
        rows = [r for r in rows if r["protocol"] != "cli" and r["provider"] != "bedrock"
                and (not r["endpoint"] or endpoint(r["endpoint"])[1])]
    for i, row in enumerate(rows, 1):
        hint = " · key detected" if row["key_present"] else " · installed" if row["installed"] else ""
        print(f"{i:2}  {row['provider']}{hint}", file=sys.stderr)
    choice = _ask("Model provider (name or number)")
    if choice.isdecimal() and 1 <= int(choice) <= len(rows):
        choice = rows[int(choice)-1]["provider"]
    check(choice in {row["provider"] for row in rows}, "choose a provider from the list")
    preset = PRESETS[choice]
    name = _ask("Profile ID", choice)
    check(valid_id(name) and name not in original.get("profiles", {}), "choose a new ID")
    options = ["add", name, "--provider", choice, "--mode", mode]
    url = preset.url
    if choice == "bedrock":
        options.extend(["--region", _ask("AWS region")])
    elif choice not in CLIS and (not url or endpoint(url)[1]):
        url = _ask("API base URL (include the API prefix)", url).rstrip("/")
        check(endpoint(url)[1] or mode == "routed", "local mode permits numeric loopback only")
        options.extend(["--url", url])
    if choice in CLIS and choice != "claude":
        print("Uses this CLI's existing sign-in. The agent CLI may contact its cloud.", file=sys.stderr)
    else:
        ref = _ask("Credential (env:NAME, file:/path, dotenv:NAME:/path, keyring:ID, aws:NAME, none, save or vault)",
                   _default_ref(choice, url))
        if ref in ("save", "vault"):
            options.append("--prompt-key")
            if ref == "vault":
                options.extend(["--storage", "keyring"])
        else:
            credentials.validate(ref)
            options.extend(["--auth", ref])
    default = engine.config["defender"].get("models", {}).get(choice, "")
    can_list = preset.protocol not in ("cli", "bedrock", "vertex")
    hint = " (? requests the provider's model list)" if can_list else ""
    model = _ask("Model ID" + (" (empty uses CLI default)" if choice in CLIS else hint), default)
    list_models = model == "?" and can_list
    if list_models:
        model = "pending"
    if model:
        options.extend(["--model", model])
    print("Data disclosed by each role", file=sys.stderr)
    for role, data in ROLES.items():
        print(f"  {role:16} {data}", file=sys.stderr)
    print("1 Events and advisories   2 Research   3 Adapter writer   4 Independent review", file=sys.stderr)
    print("5 Events, advisories and research (includes automatic rule selection)", file=sys.stderr)
    roles = _ask("Role group number or comma-separated roles", "1")
    roles = {"1": "triage,investigate,advisory", "2": "research", "3": "adapter", "4": "review",
             "5": "triage,investigate,advisory,research"}.get(roles, roles)
    # Reading the code is a disclosure of its own, so the profile gets it only together with an answer to this.
    source, folder = (engine.config.get("patch") or {}).get("source"), ""
    reads = f"and {name} reads the code to find weak spots" + (" and drafts fixes" if choice in ("claude", "codex") else "")
    if source:
        reading = _yes(f"May {name} read the source code in {source}" + (" and draft fixes in a copy of it?" if choice in ("claude", "codex") else "?"), "yes")
    else:
        folder = sources.ask(reads, _ask)
        reading = bool(folder)
    if reading:
        roles = ",".join(dict.fromkeys([*_list(roles), "survey", *(["patch"] if choice in ("claude", "codex") else [])]))
        if choice in CLIS and choice not in ("claude", "codex"):        # reads the files by itself instead of being shown some of them
            options.extend(["--allow", ",".join(sorted({*(ROLES.get(r, r) for r in _list(roles)), "workspace"}))])
    options.extend(["--roles", roles])
    actions = _ask("Allowed actions (notify,propose,contain or none)", "notify")
    options.extend(["--actions", "" if actions == "none" else actions])
    print("There is no daily limit unless you set one. A long attack can keep a model busy all day.", file=sys.stderr)
    if ceiling := _ask("Daily ceiling in USD (empty: none)"):
        options.extend(["--daily-usd", ceiling])
        if choice in CLIS:
            options.extend(["--flat-usd", _ask("Budget charge per CLI invocation in USD")])
        else:
            options.extend(["--input-per-million", _ask("USD per million input tokens"),
                            "--output-per-million", _ask("USD per million output tokens")])
    if _yes("Verify one synthetic challenge before saving? Key retries may incur charges.", "yes"):
        options.append("--probe")
    parser = argparse.ArgumentParser(prog="immunity ai")
    register(parser)
    args = parser.parse_args(options)
    args.list_models = list_models
    args.long_answers = reading and choice not in CLIS
    result = _edit(engine, args, interactive=True)
    if folder and result.get("saved", True):
        result["source"] = str(sources.name(engine.home, folder))
    return result


def run(args):
    from ..cli import _engine
    from ..config import find_home, new_home

    try:
        if args.task == "catalog":
            _emit({"providers": discovery(), "role_data": ROLES, "actions": ACTIONS, "model_calls": 0})
            return 0
        home = Path(args.home) if args.home else find_home()
        if not (home/"config.json").exists() and args.task in ("setup", "add", "off"):
            new_home(home, {"defender": {"providers": []}})
        engine = _engine(args)
        if args.task in ("status", None):
            result = status(engine)
        elif args.task == "usage":
            result = _gateway(engine).meter.usage(args.days)
        elif args.task in ("test", "probe"):
            gw = _gateway(engine)
            check(gw.managed, "configure at least one profile")
            selected = list(gw.policy["profiles"]) if args.name == "all" else [args.name]
            check(selected, "no profiles")
            results = [_probe(gw, name) for name in selected]
            _emit(results if args.name == "all" else results[0])
            return 0 if all(result["state"] == "verified" for result in results) else 2
        elif args.task == "models":
            result = {"models": _profile(_gateway(engine), args.name).models()}
        elif args.task == "setup":
            result = wizard(engine)
        else:
            result = _edit(engine, args)
        _emit(result)
        return 2 if result.get("state") == "check_failed" else 0
    except (EOFError, KeyboardInterrupt):
        return 130
    except (ValueError, TypeError, OSError, KeyError, ProviderError) as exc:
        _emit({"state": "configuration_error", "error": str(exc) if isinstance(exc, ProviderError) else type(exc).__name__})
        return 2
