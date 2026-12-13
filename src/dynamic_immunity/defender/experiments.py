"""Keep disposable practice databases separate from the operator's AI authority and usage ledger."""
from __future__ import annotations

from types import SimpleNamespace

from .. import config
from .catalog import check
from .gateway import select
from .providers import OpenAICompatible, Roster


def owner():
    home = config.find_home().resolve()
    settings = config.load(home)["defender"]
    if not home.exists():
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
    return settings, SimpleNamespace(path=home/"immunity.db")


def attach(engine):
    settings, account = owner()
    engine.store.ai_account = account
    # A training job's explicit model selection still applies to legacy homes.
    engine.config["defender"] = {**engine.config["defender"], **settings,
                                "models": {**engine.config["defender"].get("models", {}), **settings.get("models", {})}}


def planner(role, model, maximum):
    settings, account = owner()
    if "gateway" in settings:
        profiles = settings["gateway"]["profiles"]
        candidates = [p for p in settings["gateway"]["routes"].get(role, [])
                      if profiles[p]["model"] == model and profiles[p]["provider"] in ("openai", "openai-responses")]
        check(candidates, "no matching approved experiment route")
        return select(settings, account, role, name=candidates[0])
    provider = OpenAICompatible({**settings.get("settings", {}).get("openai", {}),
                                 "model": model, "max_tokens": maximum})
    return select(settings, account, role, legacy=provider)


def live(name):
    settings, account = owner()
    roster = Roster({"defender": settings}, store=account, scope="demo")
    roster.providers = [p for p in roster.providers if p.name == name]
    check(roster.providers, "requested live exercise provider unavailable")
    return roster
