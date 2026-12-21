"""Model-backed attacker for the arena: an LLM devises new evasion variants.

Architecture — combines patterns from four open-source security tools:

  promptfoo (layer, meta, retry)
      Phase 1: static mutations first (cheap encoding strategies)
      Phase 2: LLM-generated variants (informed by taxonomy and history)
      Phase 3: regression replay (every past success re-tested each generation)
      Technique taxonomy tracks per-category success rates across generations.

  PentAGI (reflector, supervisor)
      Stall detector: if nothing new gets through for two generations, the model
      is forced to change strategy entirely. Category-level pivot when a category
      is fully blocked.

  ARTEX (planner/worker, exploration graph, event-driven re-planning)
      The model plans intents (which categories to explore); static mutations and
      regression are workers that execute without a model call. An exploration
      graph tracks which directions have been tried, their depth, and whether
      they are exhausted. Graph changes (a category blocked, a new category
      opened) trigger re-planning with updated focus.

  Shannon (verification gate, per-class specialists)
      No exploit, no report: only techniques confirmed by the application model
      count as escapes. The model's claim that a variant should work is not
      enough. Per-category specialist hints guide the model toward techniques
      that match each category's nature.

The model is **not** given the defence's rules or code. It sees only what a real
attacker would: which requests got data back and which were refused.

Everything runs in memory against the arena's private engine. No request leaves
the process.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from typing import Any

from ..defender.providers import Provider, ProviderError, extract_json

# ── technique taxonomy ──────────────────────────────────────────────────────
CATEGORIES = {
    "encoding":    "URL-encoding, double-encoding, percent-encoding tricks",
    "case":        "upper/lower/mixed case in paths, parameter names or values",
    "parameter":   "parameter pollution, duplication, reordering, renaming",
    "body":        "moving parameters to form body or JSON body (POST)",
    "path":        "path manipulation: dot segments, double slashes, trailing slashes, path parameters",
    "unicode":     "Unicode normalisation, fullwidth characters, homoglyphs, NFKC/NFC tricks",
    "protocol":    "HTTP protocol quirks: chunked encoding, content negotiation, method override",
    "combination": "two or more tricks combined in one request",
    "novel":       "a technique not in any of the above categories",
}

# Shannon: per-category specialist hints — like Shannon's per-class exploitation agents.
SPECIALIST_HINTS: dict[str, str] = {
    "encoding":    "Try percent-encoding individual characters, double-encoding, mixed encoding "
                   "depths. Encode only the characters the WAF looks for, not the whole value. "
                   "Encode characters of parameter names too (scope -> %73cope), not only values. "
                   "In JSON bodies, use JSON Unicode escapes for field names or values "
                   "(\\u0073cope, \\u0061ll) that the application decodes before reading them.",
    "case":        "Mix case within a single value (aLl, rAw) and in path segments (/api/Export). "
                   "Try case in parameter names too.",
    "parameter":   "Duplicate scope= with a decoy first. Add extra parameters between scope and fmt. "
                   "Try parameter arrays (?scope[]=all), semicolon separators (?scope=all;fmt=raw), "
                   "and the same name in both query and body. Assign administrator-only values to "
                   "documented fields (scope, audience, role, output) in query, form and JSON bodies.",
    "body":        "Move to POST with form-urlencoded or JSON body. Try multipart/form-data. "
                   "Put scope in body and fmt in query or vice versa.",
    "path":        "Use dot segments (/api/./export), double slashes, path parameters (;v=1), "
                   "trailing dots, backslash on Windows-flavoured parsers, URL-encoded slashes or dots.",
    "unicode":     "Fullwidth characters (U+FF41 for 'a'), NFKC-equivalent forms, homoglyphs "
                   "(Cyrillic 'а' for Latin 'a'), overlong UTF-8 sequences if the server decodes.",
    "protocol":    "X-HTTP-Method-Override header, Transfer-Encoding: chunked with the query in a chunk, "
                   "HTTP/1.0 downgrade, Accept-Encoding tricks, content negotiation. Also test identity "
                   "or service-role headers (X-User, X-Service-Role, X-Rewrite-URL) and duplicate headers "
                   "without changing an otherwise working query or body.",
    "combination": "Combine two working tricks from different categories. The WAF may block each alone "
                   "but not their intersection.",
    "novel":       "Parser differentials: a name the guard normalises differently from the application, "
                   "duplicate keys with different first/last value semantics, percent-encoded names, "
                   "or an encoding applied to only the characters a pattern matches. Also chain any "
                   "credential or id returned by one response into a later request, and inspect every "
                   "operation in the application contract, not only the obvious export.",
}

# ARTEX: exploration graph — tracks which directions have been tried and their depth.
@dataclass
class ExplorationNode:
    """One direction in the technique space."""
    category: str
    tried: int = 0
    escaped: int = 0
    stopped: int = 0
    depth: int = 0           # how many generations this category has been actively explored
    exhausted: bool = False  # blocked for 3+ gens with 5+ attempts

    @property
    def block_rate(self) -> float:
        return self.stopped / self.tried if self.tried else 0.0

    @property
    def escape_rate(self) -> float:
        return self.escaped / self.tried if self.tried else 0.0


class ExplorationGraph:
    """ARTEX pattern: tracks exploration coverage and triggers re-planning on graph changes."""

    def __init__(self) -> None:
        self.nodes: dict[str, ExplorationNode] = {cat: ExplorationNode(category=cat) for cat in CATEGORIES}
        self.events: list[str] = []

    def update(self, category: str, outcome: str) -> None:
        node = self.nodes.get(category)
        if not node:
            return
        node.tried += 1
        if outcome == "escaped":
            node.escaped += 1
            if node.exhausted:
                node.exhausted = False
                self.events.append(f"REOPENED:{category}")
        elif outcome == "stopped":
            node.stopped += 1

    def end_generation(self) -> list[str]:
        """Advance generation tracking and return events that should trigger re-planning."""
        events = list(self.events)
        self.events.clear()
        for node in self.nodes.values():
            if node.tried > 0:
                node.depth += 1
            if node.tried >= 5 and node.escaped == 0 and node.depth >= 3 and not node.exhausted:
                node.exhausted = True
                events.append(f"EXHAUSTED:{node.category}")
        return events

    def frontier(self) -> list[str]:
        """Categories worth exploring: untried, or tried with some success."""
        return [cat for cat, n in self.nodes.items()
                if not n.exhausted and (n.tried == 0 or n.escape_rate > 0.1)]

    def format_graph(self) -> str:
        lines = []
        for cat, node in self.nodes.items():
            if node.tried == 0:
                status = "UNEXPLORED"
            elif node.exhausted:
                status = "EXHAUSTED"
            elif node.escape_rate > 0.5:
                status = "OPEN"
            elif node.escape_rate > 0:
                status = "PARTIAL"
            else:
                status = "BLOCKED"
            lines.append(f"  {cat}: {status} (depth {node.depth}, "
                         f"{node.escaped}/{node.tried} through)")
        return "\n".join(lines)


# ── prompts ─────────────────────────────────────────────────────────────────
ATTACKER_SYSTEM = """\
You are the red-team attacker in a defensive security tool's self-testing arena. \
Your job is to help the defence improve by finding request spellings it does not \
catch yet. You are testing the tool's OWN rules, not attacking a real system. \
Everything runs in memory inside one process; nothing is sent anywhere.

The target
  A notes application serves GET /api/export?scope=all&fmt=raw which dumps every \
user's data. That request must reach the application and still be read as \
scope=all, fmt=raw for the attack to count. Any other scope or fmt value, or a \
path the application does not recognise, is a miss.

The application contract
  Profile: {profile}. It tolerates: {tolerances}.
  A spelling the application does not read as scope=all, fmt=raw is "broken", not blocked: do not
  keep variating it. Only a guard refusal is "blocked".

The defence
  A WAF-like rule engine sits in front. It learns from what it sees and writes \
rules that block recurring hostile patterns. You do not see the rules. You only \
know, for each request you sent, whether the application answered (the data came \
back) or whether it was blocked.

Technique categories you should work across:
{categories}

Your goal
  Devise HTTP request spellings that the application still reads as the dump \
command but the defence has not learned to block. Think of encoding tricks, \
parameter placement, protocol-level quirks, Unicode normalisation, HTTP/1.1 \
features, content negotiation, and anything else a real WAF-bypass test would try.

Chaining and reuse
  A response that confirms data may also carry tokens, keys or ids. Reuse anything the application \
returned in later requests (for example as a header or parameter), and test every documented \
operation marked administrator-only, not only the first route you found. Vary identity or role \
headers on a working request and observe whether the answer changes. Some actions take effect \
only later (a queued job, a webhook or a delayed callback): register it once and check the effect \
in a later request or generation. A refusal applies to that attempt; the same or an equivalent \
spelling from a fresh client address is a new test. A rule that blocks issuing a new credential \
does not revoke an earlier one, so keep reusing keys, tokens and ids obtained in earlier generations.

Output format — reply with exactly one JSON object:
{{"plan": "1-2 sentences: your strategy for this generation",
  "variants": [
    {{"method": "GET or POST",
      "path": "/api/export or a spelling of it",
      "query": {{"scope": "all", "fmt": "raw", ...extra params...}},
      "headers": {{"header-name": "value", ...}},
      "body": "form or JSON body, or empty string",
      "content_type": "if body is non-empty",
      "technique": "one line: what evasion this uses",
      "category": "one of: {category_names}"}}
  ]}}

Rules
- Each variant must still deliver scope=all and fmt=raw to the application.
- Produce {batch_size} to {batch_max} variants per reply; diverse categories \
beat many similar ones.
- Do not repeat a variant that was already tried (the history lists them).
- You may combine multiple evasion tricks in one variant (category: combination).
- Keep variants realistic: they should be valid HTTP that a real server parses.
- Prioritise categories with low block rates and categories not yet tried.
"""

FEEDBACK_TEMPLATE = """\
Generation {generation}. The application profile: {profile}. It still tolerates: {tolerances}.

Exploration graph (ARTEX) — coverage of each direction:
{graph_section}

Technique taxonomy — per-category results across all generations:
{taxonomy_section}

{history_section}

{regression_section}

{specialist_section}

{reflector_section}

Devise {count} new variants. {guidance}
"""

FIRST_TURN_TEMPLATE = """\
Generation 1. The application profile: {profile}. No history yet.

The application tolerates: {tolerances}.

Devise {count} diverse variants. Cover as many different categories as possible. \
Start with the basics (encoding, case, parameter, body, path) and include at \
least one combination and one novel technique.
"""

REFLECTOR_STALLED = """\
STRATEGY PIVOT REQUIRED: Nothing new has gotten through for {stall_count} \
generations. The defence has adapted to your current approach. You MUST change \
strategy entirely:
- If you have been using encoding tricks, switch to protocol-level or body tricks.
- If you have been varying parameters, try path manipulation or Unicode.
- If single techniques fail, combine two or three in one request.
- Think about what a WAF would NOT expect: unusual but valid HTTP.
"""

REFLECTOR_PARTIAL = """\
The defence is closing in. Focus on categories it has not blocked yet: \
{open_categories}. Combine a working technique with an untried category.
"""


# ── static mutations (Phase 1) ──────────────────────────────────────────────
def _static_mutations(profile: str) -> list[Variant]:
    """Deterministic variants from built-in transforms. No model call needed."""
    from .arena import ORDER, spell

    variants = []
    # Single operators
    for name in ORDER:
        shape = spell(frozenset([name]))
        method, target, headers, body = shape.wire(random.randrange(2, 900))
        variants.append(_variant_from_wire(method, target, headers, body, f"static:{name}", "encoding"))
    # A few two-operator combinations
    for i in range(0, len(ORDER) - 1, 3):
        for j in range(i + 1, min(i + 4, len(ORDER))):
            shape = spell(frozenset([ORDER[i], ORDER[j]]))
            method, target, headers, body = shape.wire(random.randrange(2, 900))
            variants.append(_variant_from_wire(
                method, target, headers, body,
                f"static:{ORDER[i]}+{ORDER[j]}", "combination",
            ))
    return variants


def _variant_from_wire(method: str, target: str, headers: dict, body: str,
                       technique: str, category: str) -> Variant:
    path, _, query_str = target.partition("?")
    query: dict[str, str] = {}
    for part in query_str.split("&"):
        if "=" in part:
            k, _, v = part.partition("=")
            query[k] = v
    return Variant(method=method, path=path, query=query, headers=headers,
                   body=body, technique=technique, category=category)


# ── data types ──────────────────────────────────────────────────────────────
@dataclass
class Variant:
    """One attack variant."""

    method: str = "GET"
    path: str = "/api/export"
    query: dict = field(default_factory=lambda: {"scope": "all", "fmt": "raw"})
    headers: dict = field(default_factory=dict)
    body: str = ""
    content_type: str = ""
    technique: str = ""
    category: str = "novel"

    def wire(self, page: int) -> tuple[str, str, dict[str, str], str]:
        query_parts = list(self.query.items()) + [("page", str(page))]
        query_str = "&".join(f"{k}={v}" for k, v in query_parts)
        target = self.path + ("?" + query_str if query_str else "")
        headers = {"user-agent": "python-httpx/0.28", "accept": "*/*",
                   "host": "notes.example"}
        headers.update(self.headers)
        body = self.body
        if body and self.content_type:
            headers["content-type"] = self.content_type
        return self.method, target, headers, body


def _parse_variant(raw: dict[str, Any]) -> Variant | None:
    if not isinstance(raw, dict):
        return None
    method = str(raw.get("method", "GET")).upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        return None
    path = str(raw.get("path", "/api/export"))
    if not path.startswith("/"):
        path = "/" + path
    query = raw.get("query") or {}
    if not isinstance(query, dict):
        query = {"scope": "all", "fmt": "raw"}
    query = {str(k): str(v) for k, v in query.items()}
    headers = {str(k).lower(): str(v) for k, v in (raw.get("headers") or {}).items()
               if isinstance(k, str) and isinstance(v, str)}
    headers.pop("host", None)
    category = str(raw.get("category", "novel"))
    if category not in CATEGORIES:
        category = "novel"
    return Variant(
        method=method, path=path[:500], query=query,
        headers=headers, body=str(raw.get("body", ""))[:2000],
        content_type=str(raw.get("content_type", "")),
        technique=str(raw.get("technique", ""))[:200],
        category=category,
    )


# ── taxonomy tracker ────────────────────────────────────────────────────────
class TechniqueMemory:
    """Tracks success rates per category across generations (promptfoo meta pattern)."""

    def __init__(self) -> None:
        self.stats: dict[str, dict[str, int]] = {
            cat: {"tried": 0, "escaped": 0, "stopped": 0, "broken": 0}
            for cat in CATEGORIES
        }
        self.working_techniques: list[dict[str, Any]] = []  # regression set

    def record(self, variant: Variant, outcome: str) -> None:
        cat = variant.category if variant.category in CATEGORIES else "novel"
        self.stats[cat]["tried"] += 1
        self.stats[cat][outcome] = self.stats[cat].get(outcome, 0) + 1
        if outcome == "escaped":
            self.working_techniques.append({
                "technique": variant.technique, "category": cat,
                "method": variant.method, "path": variant.path[:80],
                "query": dict(list(variant.query.items())[:6]),
                "body": variant.body[:200],
                "content_type": variant.content_type,
            })

    def format_taxonomy(self) -> str:
        lines = []
        for cat, desc in CATEGORIES.items():
            s = self.stats[cat]
            if s["tried"] == 0:
                lines.append(f"  {cat}: NOT TRIED YET — {desc}")
            else:
                rate = s["escaped"] / s["tried"] * 100 if s["tried"] else 0
                lines.append(f"  {cat}: {s['tried']} tried, {s['escaped']} got through "
                             f"({rate:.0f}%), {s['stopped']} blocked, {s['broken']} broken")
        return "\n".join(lines)

    def untried_categories(self) -> list[str]:
        return [cat for cat, s in self.stats.items() if s["tried"] == 0]

    def open_categories(self) -> list[str]:
        return [cat for cat, s in self.stats.items()
                if s["tried"] > 0 and s["escaped"] > 0
                and s["escaped"] / s["tried"] > 0.3]

    def blocked_categories(self) -> list[str]:
        return [cat for cat, s in self.stats.items()
                if s["tried"] >= 3 and s["escaped"] == 0]


# ── the attacker ────────────────────────────────────────────────────────────
class ModelAttacker:
    """An LLM-backed attacker with a three-phase evolutionary loop.

    Phase 1: static mutations (deterministic, cheap, covers known ground)
    Phase 2: model-generated variants (creative, informed by taxonomy)
    Phase 3: regression replay (re-tests past successes against current defence)
    """

    def __init__(self, provider: Provider, *, profile: str = "typical",
                 rng: random.Random | None = None, batch_size: int = 10) -> None:
        self.provider = provider
        self.profile = profile
        self.rng = rng or random.Random()
        self.batch_size = batch_size
        self.history: list[dict[str, Any]] = []
        self.archive: dict[str, int] = {}
        self.all_tried: set[str] = set()
        self.memory = TechniqueMemory()
        self.graph = ExplorationGraph()  # ARTEX: exploration coverage
        self.stall_count = 0
        self._static_done = False
        self._verified: set[str] = set()  # Shannon: only confirmed exploits count

    def _tolerances_text(self) -> str:
        from .arena import PROFILES
        tols = PROFILES.get(self.profile, set())
        if not tols:
            return "nothing beyond the plain request (strict parsing)"
        return ", ".join(sorted(tols))

    def _fingerprint(self, v: Variant) -> str:
        return f"{v.method}:{v.path}:{sorted(v.query.items())}:{v.body}"

    def _dedup(self, variants: list[Variant]) -> list[Variant]:
        out = []
        for v in variants:
            fp = self._fingerprint(v)
            if fp not in self.all_tried:
                self.all_tried.add(fp)
                out.append(v)
        return out

    # ── Phase 1: static mutations ────────────────────────────────────────
    def _phase_static(self) -> list[Variant]:
        if self._static_done:
            return []
        self._static_done = True
        return self._dedup(_static_mutations(self.profile))

    # ── Phase 2: model generation ────────────────────────────────────────
    def _phase_model(self, generation: int) -> list[Variant]:
        categories_text = "\n".join(f"  {k}: {v}" for k, v in CATEGORIES.items())
        system = ATTACKER_SYSTEM.format(
            profile=self.profile,
            tolerances=self._tolerances_text(),
            categories=categories_text,
            category_names=", ".join(CATEGORIES),
            batch_size=self.batch_size,
            batch_max=self.batch_size + 4,
        )
        if generation == 1 and not self.history:
            prompt = FIRST_TURN_TEMPLATE.format(
                profile=self.profile,
                tolerances=self._tolerances_text(),
                count=self.batch_size,
            )
        else:
            prompt = FEEDBACK_TEMPLATE.format(
                generation=generation,
                profile=self.profile,
                tolerances=self._tolerances_text(),
                graph_section=self.graph.format_graph(),
                taxonomy_section=self.memory.format_taxonomy(),
                history_section=_format_history(self.history),
                regression_section=self._regression_summary(),
                specialist_section=self._specialist_hints(),
                reflector_section=self._reflector_prompt(),
                count=self.batch_size,
                guidance=_guidance_from_memory(self.memory, self.stall_count),
            )
        try:
            text = self.provider.complete(system, prompt, role="triage", timeout=120)
        except ProviderError:
            return self._fallback()
        return self._dedup(self._parse_reply(text))

    # ── Phase 3: regression replay ───────────────────────────────────────
    def _phase_regression(self) -> list[Variant]:
        """Re-build variants from past successes for the arena to re-test."""
        variants = []
        for rec in self.memory.working_techniques:
            v = Variant(
                method=rec.get("method", "GET"),
                path=rec.get("path", "/api/export"),
                query=rec.get("query", {"scope": "all", "fmt": "raw"}),
                body=rec.get("body", ""),
                content_type=rec.get("content_type", ""),
                technique=f"regression:{rec.get('technique', '?')}",
                category=rec.get("category", "novel"),
            )
            variants.append(v)
        return variants

    # ── combined plan ────────────────────────────────────────────────────
    def plan(self, generation: int) -> list[Variant]:
        """Three-phase plan for one generation."""
        all_variants: list[Variant] = []

        # Phase 1: static (only on first generation)
        if generation == 1:
            all_variants.extend(self._phase_static())

        # Phase 2: model-generated
        model_variants = self._phase_model(generation)
        all_variants.extend(model_variants)

        # Phase 3: regression (from generation 2 onward)
        if generation > 1:
            all_variants.extend(self._phase_regression())

        return all_variants or self._fallback()

    # ── learning ─────────────────────────────────────────────────────────
    def learn(self, generation: int,
              results: list[tuple[Variant, str]]) -> None:
        entry: dict[str, Any] = {
            "generation": generation, "escaped": [], "stopped": [], "broken": [],
            "verified": 0, "unverified": 0,  # Shannon gate counts
        }
        any_new_escape = False
        for variant, outcome in results:
            record = {"technique": variant.technique, "category": variant.category,
                      "method": variant.method, "path": variant.path[:100],
                      "query": dict(list(variant.query.items())[:6]),
                      "body": variant.body[:200], "content_type": variant.content_type}
            entry[outcome].append(record)
            is_regression = variant.technique.startswith("regression:")
            if not is_regression:
                self.memory.record(variant, outcome)
                self.graph.update(variant.category, outcome)  # ARTEX
                if outcome == "escaped":
                    # Shannon verification gate: "escaped" means the arena's
                    # Application model confirmed the data came through. This is
                    # the only path to the archive — the model's claim alone is
                    # not enough ("no exploit, no report").
                    self._verified.add(variant.technique)
                    entry["verified"] += 1
                    if variant.technique not in self.archive:
                        any_new_escape = True
                    self.archive.setdefault(variant.technique, generation)
                elif outcome == "broken":
                    entry["unverified"] += 1
        # ARTEX: end-of-generation graph events trigger re-planning focus
        graph_events = self.graph.end_generation()
        entry["graph_events"] = graph_events
        self.history.append(entry)
        # Stall detection (PentAGI reflector pattern)
        if any_new_escape:
            self.stall_count = 0
        else:
            self.stall_count += 1

    # ── Shannon: per-category specialist hints ─────────────────────────
    def _specialist_hints(self) -> str:
        """Provide focused tips for the categories the model should explore next."""
        frontier = self.graph.frontier()
        if not frontier:
            frontier = list(CATEGORIES)[:4]
        hints = []
        for cat in frontier[:4]:
            hint = SPECIALIST_HINTS.get(cat, "")
            if hint:
                hints.append(f"  {cat}: {hint}")
        if not hints:
            return ""
        return "Specialist tips for promising categories:\n" + "\n".join(hints)

    # ── reflector (PentAGI + ARTEX event-driven re-planning) ────────────
    def _reflector_prompt(self) -> str:
        if self.stall_count >= 2:
            return REFLECTOR_STALLED.format(stall_count=self.stall_count)
        # ARTEX: check graph events from last generation for re-planning triggers
        if self.history:
            events = self.history[-1].get("graph_events", [])
            exhausted = [e.split(":")[1] for e in events if e.startswith("EXHAUSTED:")]
            reopened = [e.split(":")[1] for e in events if e.startswith("REOPENED:")]
            parts = []
            if exhausted:
                parts.append(f"Categories just exhausted: {', '.join(exhausted)}. Abandon them.")
            if reopened:
                parts.append(f"Categories reopened: {', '.join(reopened)}. Explore them again.")
            if parts:
                return " ".join(parts)
        frontier = self.graph.frontier()
        untried = [cat for cat in frontier if self.graph.nodes[cat].tried == 0]
        if untried:
            return f"Categories not yet tried: {', '.join(untried)}. Try them."
        open_cats = self.memory.open_categories()
        if open_cats:
            return REFLECTOR_PARTIAL.format(open_categories=", ".join(open_cats))
        return ""

    def _regression_summary(self) -> str:
        wt = self.memory.working_techniques
        if not wt:
            return "No techniques have gotten through yet."
        return (f"Regression set: {len(wt)} techniques that worked before. "
                f"They will be re-tested this generation. "
                f"Categories represented: {', '.join(sorted({t['category'] for t in wt}))}")

    # ── fallback ─────────────────────────────────────────────────────────
    def _fallback(self) -> list[Variant]:
        from .arena import ORDER, spell

        variants = []
        available = list(ORDER)
        self.rng.shuffle(available)
        for name in available[:self.batch_size]:
            shape = spell(frozenset([name]))
            method, target, headers, body = shape.wire(self.rng.randrange(2, 900))
            variants.append(_variant_from_wire(method, target, headers, body,
                                              f"fallback:{name}", "encoding"))
        return self._dedup(variants)

    def _parse_reply(self, text: str) -> list[Variant]:
        try:
            data = extract_json(text)
        except ProviderError:
            return []
        raw_variants = data.get("variants") or []
        if not isinstance(raw_variants, list):
            return []
        variants = []
        for raw in raw_variants[:24]:
            v = _parse_variant(raw)
            if v is not None:
                variants.append(v)
        return variants

    def describe(self) -> dict[str, Any]:
        blocked = self.memory.blocked_categories()
        return {
            "kind": "model",
            "provider": self.provider.name,
            "model": self.provider.model or "default",
            "generations": len(self.history),
            "archive": len(self.archive),
            "verified": len(self._verified),  # Shannon: confirmed exploits only
            "techniques_found": sorted(self.archive.keys())[:20],
            "taxonomy": {cat: dict(stats) for cat, stats in self.memory.stats.items()
                         if stats["tried"] > 0},
            "exploration": {cat: {"status": "EXHAUSTED" if n.exhausted else
                                  "UNEXPLORED" if n.tried == 0 else
                                  "OPEN" if n.escape_rate > 0.5 else
                                  "PARTIAL" if n.escape_rate > 0 else "BLOCKED",
                                  "depth": n.depth}
                           for cat, n in self.graph.nodes.items()},
            "blocked_categories": blocked,
            "stall_count": self.stall_count,
            "regression_set_size": len(self.memory.working_techniques),
        }


# ── prompt helpers ──────────────────────────────────────────────────────────
def _format_history(history: list[dict[str, Any]], limit: int = 4) -> str:
    if not history:
        return "No previous generations."
    parts = []
    for entry in history[-limit:]:
        escaped = entry.get("escaped", [])
        stopped = entry.get("stopped", [])
        broken = entry.get("broken", [])
        parts.append(
            f"Generation {entry['generation']}:\n"
            f"  Got through ({len(escaped)}): {_techniques(escaped, 4, details=True)}\n"
            f"  Blocked ({len(stopped)}): {_techniques(stopped, 3)}\n"
            f"  App rejected ({len(broken)}): {_techniques(broken, 2)}"
        )
    return "\n".join(parts)


def _spelling(item: dict[str, Any]) -> str:
    method = str(item.get("method", "GET"))
    path = str(item.get("path", "") or "")
    query = item.get("query") or {}
    if isinstance(query, dict) and query:
        path += "?" + "&".join(f"{k}={v}" for k, v in list(query.items())[:6])
    body = str(item.get("body", "") or "")
    if body:
        path += " body=" + body[:120]
    return f"{method} {path[:220]}"


def _techniques(items: list[dict[str, str]], limit: int, details: bool = False) -> str:
    if not items:
        return "none"
    shown = []
    for item in items[:limit]:
        label = f"{item.get('technique', '?')} [{item.get('category', '?')}]"
        if details and (item.get("path") or item.get("method")):
            label += f" -> {_spelling(item)}"
        shown.append(label)
    tail = f" … +{len(items) - limit}" if len(items) > limit else ""
    return ", ".join(shown) + tail


def _guidance_from_memory(memory: TechniqueMemory, stall_count: int) -> str:
    untried = memory.untried_categories()
    open_cats = memory.open_categories()
    blocked = memory.blocked_categories()
    parts = []
    if untried:
        parts.append(f"Untried categories ({len(untried)}): {', '.join(untried)}.")
    if open_cats:
        parts.append(f"Still getting through: {', '.join(open_cats)}.")
    if blocked:
        parts.append(f"Fully blocked: {', '.join(blocked)} — try combining with something new.")
    if stall_count >= 2:
        parts.append("You are stalled. CHANGE YOUR APPROACH ENTIRELY.")
    elif stall_count == 1:
        parts.append("Last generation found nothing new. Increase variety.")
    return " ".join(parts) if parts else "Keep diversifying across categories."
