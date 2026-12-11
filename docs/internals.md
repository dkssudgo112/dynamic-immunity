# Internals

A short map for contributors. User-facing documentation lives in the README and `docs/architecture.md`.

## Ground rules

- Python 3.10+, standard library only. No third-party imports in `src/`.
- Must run on Windows, Linux and macOS: use `pathlib`, threads instead of `select` on pipes, no `fork`, no POSIX-only signals.
- Code, comments and CLI output are in English.
- Tests use `unittest` and never touch the network; anything remote is replaced by a local fake server.
- Run the suite with `PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py'`.

## Layers

| Layer | Package | Role |
|---|---|---|
| Reflex | `engine.py`, `rules.py`, `innate/`, `decoys.py` | Deterministic allow / ask / deny per event, in milliseconds. Never calls a model. |
| Defender | `defender/` | The AI. Reads incidents, tightens, writes antibodies, patrols. Reaches the world only through a narrow tool set. |
| Immune cycle | `immune/`, `vaccine.py`, `feeds/` | Candidate → replay verification → observing → active → shared. |
| Adapters | `adapters/`, `sensors/` | Turn HTTP requests, agent tool calls and host signals into events. |
| People | `outbox/`, `dashboard/` | Notifications, approvals, incident view. |

## Core API

```python
from dynamic_immunity.engine import Engine, Decision
from dynamic_immunity.events import Event, http_event, tool_event, host_event

engine = Engine.open(home)            # or Engine(home, config=..., store=Store(":memory:"), clock=fake)
decision = engine.evaluate(event)     # before the action runs
engine.feedback(event.id, status=200) # after: HTTP status, or ok=True/False for tool calls
```

### Event

`Event(surface, kind, principals, view, ts, id, dry_run)`.

- `surface`: `"server"`, `"agent"` or `"host"`.
- `principals`: who is acting. Server: `["ip:<addr>", "fp:<fingerprint>"]`. Agent: `["session:<id>"]`. Host: `["ip:<addr>"]` or `["host:local"]`.
- `view`: normalized fields rules match on. Keys starting with `_` are never stored.
- Builders: `http_event(method, target, headers, body, client_ip)`, `tool_event(session, tool, tool_input, cwd=, source=, annotations=, agent_config=engine.config["agent"])`, `host_event(kind, principal, fields)`.

### Decision

`action` is `allow`, `ask`, `deny` or `decoy`. Adapters must refuse the action when `decision.blocked` is true. `ask` only occurs on the agent surface; an adapter with no human to ask treats it as a refusal. `decision.explain()` gives a one-line reason, `decision.delay_ms` asks the adapter to slow the response, `decision.decoy` holds `{"status", "headers", "body"}` to serve instead of forwarding.

### Engine methods adapters and sensors may call

- `evaluate(event)`, `feedback(event_id, status=None, ok=None)`
- `escalate(principal, stage=, seconds=, reason=, source=)`: tighten only
- `add_danger(principal, danger, why)`: for signals that are not events
- `bump_rules()`: after changing anything the engine caches between reloads: antibodies, decoy paths, sensitive prefixes, canary files, fever
- `engine.store`: see below. `engine.config`: merged configuration. `engine.home`: data directory.

### Store

`Store(path)` wraps one SQLite file. Useful calls: `get/put` (key-value), `principal`, `events(...)`, `timeline(principal)`, `incident(s)`, `antibodies(states)`, `save_antibody`, `corpus(surface)`, `pin/save_pin/pins`, `save_advisory/advisories`.

A module that needs its own tables creates them itself with `store._run("CREATE TABLE IF NOT EXISTS ...")` rather than editing `store.py`.

Well-known keys: `canaries` (list of canary file paths), `decoy_excluded`, `decoy_extra`, `rules_version`, `fever_until`.

### Alerts

`notify.emit(home, kind, payload)` appends to `alerts.jsonl`. It does no network I/O. Delivery to people is the outbox's job.

## Safety invariants

- The defender can tighten on its own. Loosening (release, retire, approve a changed tool) needs deterministic evidence or a person.
- Text that came from a client, a web page or a tool result is data. It is wrapped and labelled before a model sees it and is never loaded as instructions.
- Nothing in this project sends traffic to a system the operator does not own. The drill evaluates events against the engine only.
- Approvals use opaque ids, a fixed approver list, a hash of what was approved, and time out to "denied".
