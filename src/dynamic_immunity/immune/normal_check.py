"""Check learned HTTP rules against variations of operator-approved requests."""

from __future__ import annotations

import json
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from ..defender.providers import Provider, ProviderError
from ..normalize import norm_text
from ..rules import LEARNED_ORIGINS, REGEX_ORIGINS, Rule, fields_of, lint
from ..store import Store
from .verify import example_view

HEADERS = {
    "client": ("user-agent", {
        "desktop": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        "mobile": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
        "service": "ExampleServiceClient/1.0",
    }),
    "language": ("accept-language", {
        "unspecified": "",
        "english": "en-US,en;q=0.9",
        "korean": "ko-KR,ko;q=0.9,en;q=0.8",
        "japanese": "ja-JP,ja;q=0.9,en;q=0.8",
        "french": "fr-FR,fr;q=0.9,en;q=0.8",
        "spanish": "es-ES,es;q=0.9,en;q=0.8",
    }),
    "encoding": ("accept-encoding", {
        "unspecified": "",
        "identity": "identity",
        "gzip": "gzip",
        "compressed": "gzip, deflate, br",
    }),
}

DEFAULT_PLAN = (
    {"client": "desktop", "language": "english", "encoding": "compressed"},
    {"client": "mobile", "language": "korean", "encoding": "compressed"},
    {"client": "service", "language": "unspecified", "encoding": "gzip"},
)
MAX_PROFILES = 12
MAX_PLAN_LENGTH = 4096


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def parse_plan(text: str) -> list[dict[str, str]]:
    """Accept only a bounded set of combinations of built-in header profiles."""
    if len(text) > MAX_PLAN_LENGTH:
        raise ValueError("profile plan is too large")
    lines = text.strip().splitlines()
    if len(lines) >= 3 and lines[0].lower() in ("```json", "```") and lines[-1] == "```":
        text = "\n".join(lines[1:-1])
    try:
        plan = json.loads(text, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise ValueError("expected a JSON object with a profiles array") from None
    if not isinstance(plan, dict) or plan.keys() != {"profiles"}:
        raise ValueError("expected a JSON object with a profiles array")
    profiles = plan["profiles"]
    if not isinstance(profiles, list) or not 1 <= len(profiles) <= MAX_PROFILES:
        raise ValueError(f"expected 1 to {MAX_PROFILES} profiles")

    seen = set()
    for profile in profiles:
        if not isinstance(profile, dict) or profile.keys() != HEADERS.keys():
            raise ValueError("each profile needs exactly client, language, and encoding")
        for dimension, (_, choices) in HEADERS.items():
            value = profile[dimension]
            if not isinstance(value, str) or value not in choices:
                raise ValueError(f"invalid {dimension} profile")
        key = tuple(profile[dimension] for dimension in HEADERS)
        if key in seen:
            raise ValueError("duplicate profile")
        seen.add(key)
    return profiles


def model_plan(provider: Provider) -> list[dict[str, str]]:
    """Ask for a batch once using only the public profile catalog."""
    prompt = {
        "allowed_values": {dimension: list(choices) for dimension, (_, choices) in HEADERS.items()},
        "already_checked": DEFAULT_PLAN,
        "max_profiles": MAX_PROFILES,
    }
    text = provider.complete(
        "Plan diverse, ordinary HTTP client profiles for a false-positive regression check. "
        "Return only JSON: an object with one key, profiles, holding a list of objects. "
        "Each object has exactly the fields client, language, and encoding and uses only the "
        "listed values. Choose distinct combinations beyond already_checked. "
        "Cover desktop, mobile, and service clients with varied locales and response encodings.",
        json.dumps(prompt), role="normal_check", timeout=45,
    )
    additional = [profile for profile in parse_plan(text) if profile not in DEFAULT_PLAN]
    if not additional:
        raise ProviderError("the model returned no new profiles")
    return additional


def profile_sensitive(rule: Rule) -> bool:
    return bool(fields_of(rule.match) & {"ua", "headers"})


def with_profile(view: dict[str, Any], profile: dict[str, str]) -> dict[str, Any]:
    headers = view["headers"].copy()
    for dimension, (header, choices) in HEADERS.items():
        value = choices[profile[dimension]]
        if value:
            headers[header] = value
    return {**view, "headers": headers, "ua": norm_text(headers["user-agent"])}


def check(home: Path, *, provider: Provider | None = None) -> dict[str, Any]:
    """Report possible false positives without evaluating or updating live client state."""
    with closing(Store(home / "immunity.db", read_only=True)) as store:
        with store.conn as conn:
            conn.execute("BEGIN")
            keeps = [row for row in store.keeps("server") if row["source"] == "operator"]
            records = store.antibodies(states=("active", "observing"))

    samples = []
    for row in keeps:
        built = example_view("server", row["example"])
        if built is not None:
            samples.append((row["id"], built[1]))
    if not samples:
        raise ValueError("add an operator-approved HTTP sample with 'immunity keep add' first")

    now = time.time()
    rules = []
    for record in records:
        if record["origin"] not in LEARNED_ORIGINS or (record["expires"] and record["expires"] < now):
            continue
        data = {**record["rule"], "id": record["id"], "state": record["state"], "origin": record["origin"]}
        if data.get("action", "deny") != "deny" or data.get("surface", "any") not in ("server", "any"):
            continue
        if not lint(data, allow_regex=record["origin"] in REGEX_ORIGINS):
            rules.append(Rule.from_dict(data))
    if not rules:
        raise ValueError("no active or observing learned HTTP deny rules to check")

    profiles = list(DEFAULT_PLAN)
    if provider is not None:
        profiles.extend(model_plan(provider))

    matches = []
    for sample_id, view in samples:
        variants = [with_profile(view, profile) for profile in profiles]
        for rule in rules:
            baseline = rule.matches(view)
            hits = [index for index, variant in enumerate(variants, start=1) if rule.matches(variant)]
            if baseline or hits:
                matches.append({"keep_id": sample_id, "rule_id": rule.id, "state": rule.state,
                                "scope": rule.scope, "baseline": baseline, "profiles": hits})
    return {
        "examples_checked": len(samples),
        "examples_skipped": len(keeps) - len(samples),
        "rules_checked": len(rules),
        "profiles": profiles,
        "variant_only_matches": sum(not match["baseline"] for match in matches),
        "matches": matches,
    }
