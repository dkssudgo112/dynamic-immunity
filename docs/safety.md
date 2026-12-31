# Safety

What this project will and will not do, and what it stores.

## It will not

- **Send traffic to a system you do not own.** There is no scanner and no exploit runner in this project. The drill rewrites requests the guard already stopped and evaluates them inside the engine in dry-run mode. They are not forwarded, not even to your own server.
- **Let the AI defender loosen anything.** Releasing a client, retiring a rule, approving a changed tool definition and changing configuration are operator commands. The defender has no tool for them.
- **Run a command a model wrote.** Updates run a command you registered, after a person approved it, and only if it still matches what was approved. Patches are drafted in a separate working copy and merged only after approval. The project's tests are the exception: a registered `test_command` runs in that copy before anybody is asked, on code that the model wrote ([code fixes](deployment.md#code-fixes)).
- **Call a model on the request path.** Decisions on requests and tool calls are made by deterministic code.
- **Answer "allow" from the Claude Code hook.** It only adds `deny` and `ask`. Your own permission prompts stay in charge of everything it does not object to.
- **Phone home.** There is no telemetry. The optional nginx and CISA KEV monitors download public lists from nginx.org and cisa.gov and compare the records locally. Other connections include the upstream server, configured model providers, OSV.dev for dependency checks, enabled fleet peers and notification channels. Approved maintenance commands have the network permissions of the account running them.

## It can be wrong

- A built-in rule can match a legitimate request. Start in observe mode, read `immunity incidents`, and list a rule's id in `disabled_rules` if it does not fit your application.
- A model can misjudge an incident. What it can do with a wrong judgement is limited to tightening: a block that expires, a rule that must survive replay and observation, a decoy on a path nobody uses.
- A learned rule can be too broad, and an attacker can try to make it so: one real attack on an endpoint invites the lesson that the endpoint is dangerous. A learned rule therefore refuses everyone only when normal use of the same route or tool was seen and left alone. Otherwise it leaves clients in good standing alone and, on an agent, asks instead of refusing. Refusals that only learned rules asked for cannot lock a client out. Replay, the observation period, expiry and `immunity antibody false-positive <id>` are still there. [evaluation.md](evaluation.md) has the measurements and the cases that remain: a client without a history is still refused by an over-broad rule until it has one.
- Learning can be obstructed. A client that is never flagged can send the shape of an attack as ordinary traffic, so that the right rule looks as if it matched normal use. One such client in good standing can stop a rule when it is proposed; the refusal names the sample, and blocking that client removes it.

## If the guard fails

| Where | What happens |
|---|---|
| Reverse proxy, middleware, authz endpoint | The request is forwarded and an alert is recorded. |
| nginx `auth_request` cannot reach the endpoint | The supplied configuration forwards to your upstream. |
| Claude Code hook | The call is turned into a question for the user. |
| MCP proxy | The call is answered with a refusal; the proxy keeps running. |
| No model connected, or every model fails | The engine keeps enforcing; model-free synthesis takes over learning. |

## What is stored

One directory, `.immunity/`, holding `config.json`, `immunity.db` (SQLite) and `alerts.jsonl`.

- Events are stored only when something objected or the client was already under suspicion, plus all agent tool calls. At most 50,000 rows.
- A sample of up to 5,000 normal requests is kept so that new rules can be checked against it. When a client turns out to be hostile, its newest 40 requests in the sample become events: they show what it got through before.
- A new installation also keeps the last 2,000 requests, harmless ones as well. A model that investigates an incident reads what the same client sent in the 15 minutes before it. Set `server.recent_context_seconds` to 0 to keep none.
- Of the application's answer only the status and the length are kept. A request also lists which parameters were sent in another spelling, such as capitals or added spaces, without the original spelling.
- With [`server.owners.mode`](owners.md) on, both proxies read JSON answers. It keeps keyed digests of short values and of the credentials that got them, with counts, for 30 days. It also keeps the wording of requests it can use to introduce a new client. The answers themselves are not kept. The key is in `immunity.db.users-key`.
- A case written by [`immunity experience case`](cli.md#experience) and a guide with its cases hold recorded requests of the service, without addresses. Of the headers only those are kept that somebody chose to send, such as `x-role`. They leave this directory as files, so treat them like the store.
- With [`experience.auto`](defender.md#by-itself) and a `hub`, the worker sends such a case to the guard that teaches after an attack. It gets the guide in return.
- `Authorization`, `Cookie` and similar headers are stored as short hashes. Parameters with credential-like names are replaced by `<redacted>` in the query and in `args` before anything is written down, and a body is kept up to the first such parameter's value and no further. Rules are matched against the request as it was sent: an attack in a parameter called `token` or `password` is an attack. The built-in rules do not look into the `Authorization` and `Cookie` headers.
- A request body is kept with a flagged request and with a sample of normal traffic, cut to 4 KB. Rules see the [inspected prefix](deployment.md#what-is-read-of-a-body) before storage redaction. A credential under a name that does not look like one (`pin`, `otp`) can be kept as it was sent.
- The fake credentials used by decoys are generated per installation and kept in `config.json`. They are not real secrets, but treat the file as private so attackers cannot learn which values are bait.
- Bot tokens for chat channels are read from environment variables and never written to the store.

Do not commit `.immunity/` to a repository. The supplied `.gitignore` excludes it.

## What the model sees

When an incident is investigated, the model receives the normalized request lines of that incident (method, path, query, a body excerpt for flagged requests, user agent), the engine's decisions, and aggregate counts. A patrol also shows it requests that nothing objected to: those of a client, in good standing or not, that sent at least three which differ from what others do on the same page, how long it has been around, and ordinary requests to that page. Set `defender.timers.patrol` to `0` to turn patrols off. `immunity experience foresee` shows ordinary requests of this service to two models, and `immunity experience learn` shows the cases you name: ordinary requests, the requests that got through and the rules that proved right on other services. For a code survey it reads the project you point it at. If you have [named the folder of the source code](deployment.md#code-fixes), a new installation does that by itself after a change, and a coding agent drafts fixes in a copy of it. That agent may read what an attacker sent. The text is marked as untrusted, a second model reads the result, and nothing of it runs before you approve, but none of this proves that a draft is harmless. Read the diff. For an advisory it receives the advisory text and a short profile of your system. Choose a provider whose data handling you accept for that content.

## Reporting a problem

Security issues in this project: see [SECURITY.md](../SECURITY.md).
