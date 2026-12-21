"""Private fixture for a real request veto and separate, file-backed update."""
from __future__ import annotations

import json
from pathlib import Path

from .. import config
from ..control.model import canonical, SIGNALS
from ..feeds import code_review
from ..immune import virtual_rules as rules
from . import response

NAME = "export"
HEALTH = "DI_VIRTUAL_HEALTH"


def examples(target):
    if target == rules.WEB:
        risk = dict(path_clean="/api/export", method="get", args="scope=all")
        return risk, dict(risk, args="scope=mine"), dict(risk, path_clean="/other")
    if target == rules.TOOL:
        risk = dict(tool="reports", source="agent-lab", labels="external_send")
        return risk, dict(risk, source="review-lab", labels="read"), dict(risk, tool="status")
    if target == rules.MCP:
        risk = dict(mcp_server="reports", mcp_tool="export", source="mcp-proxy")
        return risk, dict(risk, mcp_tool="read"), dict(risk, mcp_server="other")
    risk = dict(resource="orders", qualifier="private_notes")
    return risk, dict(risk, qualifier="title"), dict(risk, resource="other")


def alternatives(target, risk):
    if target == rules.WEB:
        return dict(risk, args="scope=archive")
    if target == rules.TOOL:
        return dict(risk, source="sync-lab", labels="bulk")
    if target == rules.MCP:
        return dict(risk, mcp_tool="archive")
    return dict(risk, qualifier="archive_notes")


def create(directory, mode, target, fail_health=False, *, grouped=False):
    rules.fields(target)
    home = Path(directory).resolve()
    response.create(home, fail_health, with_source=mode == "source")
    live = json.loads((home / "runtime.json").read_bytes())
    binding = dict(service=response.PLAN, version=live["version"], runtime_sha256=live["sha256"],
                   advisory=response.CVE, target=target)
    plan = dict(update=response.PLAN, advisory=response.CVE, mode=mode, target=target,
                health=str(home / "health.json"), health_env=HEALTH, author="local",
                automatic=False, pilot_percent=20, soak_seconds=30, ttl_seconds=3600)
    risk, allowed, other = examples(target)
    risks = [risk, risk]
    if grouped:
        risks.extend([alternatives(target, risk)] * 2)
    for group in ("training", "validation"):
        rows = [dict(id=f"{group}-event-{n}", subject=f"{group}-subject-{n}",
                     expect="protect" if n < len(risks) else "allow", fields=values)
                for n, values in enumerate((*risks, allowed, other))]
        path = home / (group + ".json")
        path.write_bytes(canonical(dict(binding=binding, cases=rows)))
        plan[group] = response.pin(path)
    if mode == "source":
        doc = home / "review.json"
        doc.write_bytes(canonical(dict(analysis_summary=dict(review_completed=True),
                                       findings=[dict(file="service.py", severity="HIGH", line=1)])))
        domain = target.split(".")[0]
        fact = domain + "." + SIGNALS[domain][0]
        plan["source"] = code_review.pin(None, home / "sample", {"service.py": fact}, doc)
    config.init_home(home, dict(mode="enforce", virtual_service=response.PLAN, virtual_patches={NAME: plan},
                                server=dict(trust_forwarded_for=True, tarpit_ms=0)))
    return dict(synthetic=True, name=NAME, mode=mode, target=target, update=response.PLAN,
                external_calls=0, health_env=HEALTH, state="not_prepared")
