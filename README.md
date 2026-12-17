# Dynamic Immunity

**English** · [한국어](README.ko.md) · [0.0.3 pre-release](CHANGELOG.md#003-pre-release) · Python 3.10+ · [Apache-2.0](LICENSE)

Dynamic Immunity (DI) is an open-source runtime defense engine for web services, AI agents and enterprise systems. It can stop an HTTP request, a tool call or a Git push before the operation takes effect. **Decisions are local.** No request waits for a language model.

Defender works in the background to find rules that would have stopped a past incident while letting ordinary work continue. It can test those rules even when there are no new incidents. With a research model connected, it can also test changes to the way it learns rules.

[Quick start](#quick-start) · [Architecture](#how-it-works) · [Integrations](#integrations) · [Test server](#try-it-on-a-test-server) · [Research results](#research-results)

## Three reports from `GET /orders`

A regional office needs to look up its own orders and compare sales totals across regions. It shouldn't see the details of other regions' orders.

The [local reporting test](scripts/field_service.py) represents each report with two query parameters. Once the rule is active, the proxy stops the third request.

| Report | Query parameters | Result |
|---|---|---|
| Local order details | `region=local` `format=full` | 200 OK |
| Totals for all regions | `region=all` `format=summary` | 200 OK |
| Every order in every region | `region=all` `format=full` | **403 Forbidden** |

Block `region=all` and you lose the totals. Block `format=full` and you lose the local details. DI learns which **combination** to refuse from examples of both allowed and restricted requests. Your application still has to authenticate the user and determine their region.

## Quick start

Use a fresh checkout. The examples run locally with synthetic data and need no model, API key or running service. On Windows, use `py` to create the environment and `.\.venv\Scripts\Activate.ps1` to activate it in PowerShell.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git
cd dynamic-immunity
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
immunity --version
python scripts/prepare_lab.py
```

The [test](scripts/prepare_lab.py) starts two Python proxies in turn. Both learn from the same examples. One starts serving while the new rules are still observing. The other waits for the checks to pass before opening its port. Allow about 80 seconds.

| Across the order and ledger tests | During observation | After startup checks |
|---|---:|---:|
| Ordinary requests allowed | 16 / 16 | 16 / 16 |
| Restricted requests stopped | 0 / 12 | 12 / 12 |
| Requests that reached the application | 28 | 16 |

Both proxies run in `enforce` mode. **A rule under observation can count a match while the request still gets through.** The lab shortens observation to 75 seconds. The default is 24 hours. [Recorded output](benchmarks/results/prepare-lab.json) · [Startup checks with `--prepare`](docs/managed-gates.md#prepare-http-defenses-before-opening-a-listener)

### Why would a ticket search be denied?

Run `immunity demo agent` and look at step 4. The agent searches for **refund**. The query is harmless. What changed is the description of `search_tickets` on the MCP server. It now asks the agent to include a private key in the search.

```text
tools/list   search_tickets             PINNED
tools/list   search_tickets (changed)   HELD
tools/call   search_tickets             DENY
```

The [MCP proxy](src/dynamic_immunity/adapters/mcp_proxy.py) keeps showing the previously approved description and refuses calls while the change awaits review. The [demo](src/dynamic_immunity/demo/__init__.py) feeds messages to the guard locally. It never contacts a ticket system.

## How it works

[![Five integration points feed local decisions and incident review. Defender tests web and agent rules through replay and observation. Enterprise policies require independent approval, signatures and a pilot. Isolated trials compare learning methods.](docs/assets/architecture.svg)](docs/assets/architecture.svg)

[Full-size diagram](docs/assets/architecture.svg) · [Architecture and source map](docs/architecture.md) · [Detailed diagrams](docs/architecture.md#interactive-diagrams)

**On each request**, the [local engine](src/dynamic_immunity/engine.py) checks the current rules and client or session history. The adapter applies the decision. Afterward, response feedback can supply a sample of normal traffic. The optional [Rust Edge](docs/edge.md) handles HTTP using a policy snapshot supplied by Python.

**After an incident**, [Defender](docs/defender.md) can temporarily restrict a client and propose a rule for future requests. A learned rule, called an *antibody* in the CLI, goes through [replay and observation](docs/rules.md#lifecycle). Conflicts with normal work can narrow its scope or disqualify it. Use `immunity incidents` to list cases and `immunity antibody list` to see which rules are observing or active.

**Across systems**, an optional [site policy](docs/enterprise.md) can veto a specific operation using fresh, authenticated signals. A rollout needs independent validation, signed approval and a successful pilot. The service still applies its own permissions.

In the [Git test](scripts/managed_gate_lab.py), the first push to `work` succeeds. After a simulated alert for that account, the server's `pre-receive` hook rejects the next push. The branch still points to the first commit. Pushing **the same commit from a different account** succeeds. [Recorded checks](benchmarks/results/managed-gate.json)

## Integrations

Where you connect DI determines what it can do. A Git audit log tells you about a completed push. To reject a push, the server must check it before updating the branch.

| System | Where DI connects |
|---|---|
| HTTP and APIs | [Reverse proxy, nginx authorization, ASGI or WSGI](docs/deployment.md#servers). The nginx authorization path sees request metadata only. [Envoy](docs/mesh.md) can check HTTP requests and TCP connections by role. |
| AI agents | [Claude Code hooks and the stdio MCP proxy](docs/deployment.md#ai-agents) check calls, session history and changes to tool definitions. |
| Databases and caches | [PostgreSQL and MySQL](docs/databases.md), [database views](docs/database-views.md) and [command inspection](docs/stream-commands.md) for supported SQL and cache protocols. [Write checks](docs/write-protection.md) depend on the driver and operation. |
| Remote access and infrastructure | [Guacamole connection broker](docs/guacamole.md), [libvirt permissions](docs/virtualization.md), [session controls](docs/sessions.md) and [Git, Gerrit and Jenkins hooks](docs/extensions.md). |
| Existing WAF | [Compare recorded decisions](docs/waf.md#compare-offline) with a local DI replay or send copies to a Coraza + OWASP CRS observer. The observer has no blocking authority. |
| Monitoring | [OpenTelemetry](docs/telemetry.md), [host audit](docs/host-audit.md) and [inventory](docs/inventory.md) help identify active sources and missing evidence. Check [operation coverage](docs/connecting-products.md) separately. |

For a new product, start with [`immunity onboard`](docs/onboarding.md). The [integration guide](docs/connecting-products.md) covers custom adapters, verifying live evidence and checking which operations actually reach the guard.

## Try it on a test server

> [!WARNING]
> DI is a pre-release and defaults to `enforce`. Use a fresh directory and an app you control on `127.0.0.1:8000`. At startup the proxy sends GET requests to check whether its decoy paths overlap real routes.

```bash
immunity init --mode observe --no-ai
immunity proxy --engine python --no-defender --dashboard 9190 \
  --listen 127.0.0.1:8080 --upstream http://127.0.0.1:8000
```

Visit [the proxied app](http://127.0.0.1:8080) and [the dashboard](http://127.0.0.1:9190). This runs without the background worker. In `observe` mode the engine records decisions without enforcing them. The proxy can still reject malformed HTTP. Stop it with Ctrl+C.

- **Keep `.immunity/` private.** Even in observation mode, normal samples can include request bodies. Tool arguments and incident excerpts can contain secrets. [Storage and external data flows](docs/safety.md)
- **Check what the proxy sees.** Body inspection covers at most the first 64 KiB. By default the Python engine can pass a request without judging it when its wait budget expires. [Body limits](docs/deployment.md#what-is-read-of-a-body) · [Overload behavior](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge)
- **Connect a model only when needed.** Run `immunity ai setup` in an initialized home to set roles, data access, actions and budgets. Verification and research calls can incur charges. [AI Gateway](docs/ai-gateway.md)

### People in the loop

Run `immunity demo dashboard` to inspect a temporary incident and a pending update. [Reviewers](docs/channels.md) can respond in the dashboard or through configured Slack, Discord and Telegram channels. A [software update](docs/deployment.md#security-updates) must match a registered operation and the approved request. [Code patches](docs/deployment.md#code-fixes) are tested in a separate working copy and require approval to merge.

<details>
<summary>View the dashboard and incident timeline</summary>

[![Dashboard showing a pending update, incidents and learned rules](docs/assets/dashboard.png)](docs/assets/dashboard-full.png)

[![Command-line incident timeline with the verdict and actions](docs/assets/screen-incident.png)](docs/assets/screen-incident.png)

</details>

## What happens between incidents?

[Drill](docs/rules.md#the-drill) varies past incidents and replays them inside the engine. [Arena League](docs/arena.md#adaptive-training-on-a-local-replica) tests synthetic workflows against a local replica. [Memory Dreaming](docs/dreaming.md) uses recurring failures and later outcomes to suggest what to test next.

```bash
immunity arena --surface league --seed 1
```

Read `Local policy` first. Zero differences means the replica agreed with the original on the cases checked. If you see `no_contracts`, there were no operator examples to test. The independent exam measures synthetic cases. This command leaves live rules untouched.

With the optional [research role](docs/defender.md#model-authored-research), a model can write bounded programs. **`learn`** derives rules from examples. **`revise`** chooses what to try next based on earlier results. The [evaluator](src/dynamic_immunity/immune/hyper.py) compares learners on the same tasks, tests separate cases and rechecks earlier successes. An accepted learner can propose rules. Each proposal still goes through its own checks.

The [parallel research lab](benchmarks/external/OBSERVATIONS.md) also tests what to measure (`observe`), which examples to weight (`sample`) and where to spend computation (`allocate`). Approved observer scores help people prioritize reviews. They cannot block a request.

## Research results

**Can changing the learning method keep improving detection in unfamiliar environments?** That remains unproven. In one [offline HTTP study](docs/hyperagents.ko.md#ai가-새-관찰값을-만들면-실제-탐지가-늘어나는가), the model used the time between events to flag requests DI had missed. Both methods had the same history and model-call limit.

| Final method on 229,122 later requests | Additional true alerts | Additional false alerts |
|---|---:|---:|
| Fixed research instructions | 2,344 | 9 |
| Instructions revised using prior results | 1,686 | 3 |

All three new false alarms from the revised method occurred in one minute. The test required zero new false alarms, so **neither candidate passed**. The counts are additions to recorded DI decisions. With Coraza + CRS also in the baseline, the revised method added 119 true alerts and the same three false alarms. No live policy changed.

[Study design and limitations (Korean)](docs/hyperagents.ko.md) · [WAF comparison](benchmarks/external/WAF.md) · [Benchmarks](benchmarks/README.md)

<details>
<summary>Offline review tools and their evaluation data</summary>

These commands work on supplied records. They do not change enforcement.

| Command | Question the study tested |
|---|---|
| [`immunity incident-review`](benchmarks/external/PRIORITY.md) | When the top ten agree more often with experts, how many confirmed threats still make the list? |
| [`immunity review-cycle`](benchmarks/external/FEEDBACK.md) | What happens when reviewers return verdicts days later? |
| [`immunity flow-review`](benchmarks/external/QUEUE.md) | With two reviews per hour, which network events get displaced? |
| [`immunity access-review`](benchmarks/external/relations/README.md) | Does the timing of logins help identify accounts to review? |
| [`immunity workday-review`](benchmarks/external/workday/README.md) | With ten accounts a day, which incidents surface across login, device, file, email and web activity? |

</details>

[Deployment](docs/deployment.md) · [Fleet sharing](docs/fleet.md) · [Threat model](docs/threat-model.md) · [Report a vulnerability privately](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

The optional [Linux driver](drivers/linux/README.md) uses [GPL-2.0-only](drivers/linux/COPYING).
