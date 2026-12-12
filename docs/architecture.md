# Architecture

## One sentence

A fast rule engine enforces decisions on every request and tool call; an AI defender reads what happened and changes those decisions while the system runs.

## The pieces

```mermaid
flowchart TB
  subgraph Adapters["Adapters: where events come from"]
    P["reverse proxy"]
    Z["authz endpoint<br/>(nginx, Envoy, Traefik)"]
    W["WSGI / ASGI middleware"]
    H["Claude Code hook"]
    X["MCP proxy"]
    L["log tail, canary files"]
  end
  subgraph Reflex["Reflex layer"]
    E["engine.evaluate(event)<br/>→ allow · ask · deny · decoy"]
    I["innate rules"]
    AB["antibodies<br/>active · observing"]
    ST["client and session state<br/>normal → watch → quarantine → blocked"]
  end
  subgraph Defender["AI defender"]
    IN["inbox + timers"]
    LO["bounded run:<br/>one JSON tool call per step"]
    TB["tools: look · test · tighten · ask a person"]
    PR["providers: claude, codex, agy, gemini, API keys"]
  end
  subgraph Cycle["Immune cycle"]
    V["replay verification"]
    O["observe → promote → expire"]
    DR["drill"]
    VP["vaccine packs"]
    F["OSV feed"]
  end
  subgraph People
    OB["outbox: Slack, Discord, Telegram, webhook"]
    DB["dashboard, CLI"]
  end
  DBF[("immunity.db<br/>one SQLite file")]

  Adapters --> E
  E --- I & AB & ST
  E -- "flagged events grouped into incidents" --> IN --> LO --> TB
  LO --- PR
  TB -- "escalate, decoy, fever" --> ST
  TB -- "propose rule" --> V --> O --> AB
  DR --> V
  F --> IN
  O --> VP
  TB -- "request approval" --> OB
  OB -- "decision" --> IN
  Reflex --- DBF
  Defender --- DBF
  Cycle --- DBF
  People --- DBF
```

## Reflex layer

`engine.evaluate(event)` runs before the action. It:

1. loads the state of whoever is acting (a client address, a browser fingerprint, an agent session) and applies time decay,
2. refuses immediately if that principal is blocked,
3. runs the built-in reflexes: decoy paths, decoy credentials, request bursts, probing, the agent exfiltration check, pinned-tool checks,
4. matches innate rules, operator rules and active antibodies; observing antibodies are matched too, but only recorded,
5. adds the matched danger to the principal, which may move it to the next stage,
6. records the event if anything objected or if the principal was already under suspicion.

`engine.feedback(event_id, status=...)` runs after the action. It is how the engine learns what normal looks like (a sample of allowed, unflagged, successful requests is kept as "self") and how it notices probing (many 404s).

### Stages

| Stage | Reached by | Effect on a server client | Effect on an agent session |
|---|---|---|---|
| normal | default | none | none |
| watch | danger ≥ 25 | recorded in full | outbound calls need confirmation |
| quarantine | danger ≥ 60, or the defender | slowed down; sensitive paths refused; any further suspicious request refused | read-only |
| blocked | danger ≥ 100, or the defender | everything refused until the block expires | everything refused until an operator releases it |

Danger halves every 30 minutes. A stage, once reached, holds for at least 15 minutes, so a client that lands exactly on a threshold does not slip back below it a second later. Blocks double in length with each repeat offence, up to a day.

A browser fingerprint collects danger too, but it affects nobody until someone escalates that fingerprint on purpose, because many unrelated people share one browser build.

### The agent exfiltration check

For each agent session the engine remembers three things: has untrusted content been read, has sensitive data been touched, and is this call able to send data out. The first two alone are ordinary work. When both are true, a call of the third kind needs the user's confirmation (or is refused when nobody can be asked). This follows the "rule of two" idea: an agent should not hold all three at once without a person in between.

## AI defender

The defender is not a process that thinks continuously. It is a series of short runs.

- **Inbox.** Every source writes to one durable table: incidents that need a look, timers that came due, a person's answer to an approval request, new advisories. Source ids de-duplicate. One worker reads it.
- **Timers.** Recurring (cycle, patrol, sensors, drill, feed) and one-off follow-ups. A timer never starts a run; it puts an event in the inbox.
- **A run.** The worker takes one event and works on it for a bounded number of steps. At each step the model is shown the tools and what happened so far and replies with one JSON object naming a tool. The loop executes it and shows the result. The same loop works with every provider because it does not rely on any provider's own tool-calling format.
- **Limits.** Ten steps, ten minutes, eight tightening actions per run, 400 model-backed runs per day by default. The same call three times ends the run. Three unreadable replies end the run. A provider that fails is rested for ten minutes.
- **Second opinions.** Large actions (blocking a fingerprint shared by several addresses, raising engine-wide sensitivity, promoting a rule to blocking) go to a second, different provider when one is connected. With a single provider they require evidence the engine recorded itself.
- **Fallback.** With no provider, the worker runs model-free synthesis: tokens that recur in hostile events and never in normal traffic become a candidate rule. It goes through the same verification.

## Immune cycle

| Step | What happens | Who can do it |
|---|---|---|
| propose | lint the rule (schema, no unsafe regular expressions), refuse duplicates | defender, synthesis, vaccine import, advisory, survey |
| verify | refuse exceptions and client addresses in a learned rule; replay against the recorded attack events and the sample of normal traffic (must stop the first and leave alone what clients in good standing did); check against the requests on record that must keep working, to which the AI defender adds with every rule | automatic |
| scope | decide whom the rule may refuse: everyone, or only clients without good standing | automatic |
| observe | match live traffic without blocking; count matches from hostile clients, from clients in good standing (disputes), and from unknown ones | automatic |
| promote | after the observation period; two disputes narrow the scope | automatic, plus a second model's review when two are connected |
| reject | five clients in good standing matched while it observed, or an operator reports a false positive | automatic or operator |
| expire | no match for 30 days | automatic |
| share | export, as a vaccine pack, the rules that were learned here, stopped something here and were not disputed; an imported rule is not passed on | operator |

"Good standing" on a server means at least five requests over at least ten minutes, a normal stage and nothing held against the client in the last week; for an agent it means a session that has read nothing from outside. A first-time visitor's match proves nothing either way: it may be the next address of the same campaign. Why a learned rule has a scope, and what disputes do, is in [rules.md](rules.md#scope-whom-a-learned-rule-may-refuse); what was measured is in [evaluation.md](evaluation.md).

## What is stored

Everything lives in one directory (`.immunity/`): `config.json`, `immunity.db`, `alerts.jsonl`, operator rules, imported packs.

| Table | Contents | Bound |
|---|---|---|
| principals | per client or session: danger, stage holds, block expiry, labels | grows with distinct clients |
| events | flagged or suspect events with the normalized request view; agent tool calls | 50,000 rows |
| incidents | events grouped per principal, with the defender's verdict and actions | |
| antibodies | learned rules, their state and match counts | |
| corpus | sample of normal requests ("self") | 5,000 rows |
| pins | approved MCP tool definitions | |
| inbox, timers | the defender's queue | trimmed |
| approvals, outbox messages | requests to people and their outcomes | 14 days |

Secret-bearing headers are stored as short hashes. Parameters whose names look like credentials are redacted in the query and in `args` when a request is written down, not before: rules see them whole. A body is kept up to the first such parameter's value. A body is kept with a flagged request and with a sample of normal traffic, cut to 4 KB.
