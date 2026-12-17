# Dynamic Immunity operator manual

**English** · [한국어](README.ko.md) · [Project](../README.md) · [CLI reference](cli.md) · [Product connectors](cli-onboard.md) · [Enterprise control](cli-control.md)

[Install](#installation) · [First deployment](#first-deployment) · [Agents](#agent-protection) · [Model connections](#model-connections) · [Messaging](#messaging) · [Operations](#operations) · [Integration directory](#integration-directory)

## Installation

Use Python 3.10 or later. Keep the virtual environment separate from the private directory that holds policies and evidence. These commands install the tagged source release.

**Linux and macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.0.3.zip
immunity --version
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.0.3.zip
immunity --version
```

In PowerShell, join the lines of multi-line shell commands and remove the trailing backslashes. For a source checkout, use `python -m pip install .` from the repository root. Run `immunity demo dashboard` for a temporary, local installation with scripted responses. Visit [127.0.0.1:9190](http://127.0.0.1:9190) and press Ctrl+C in the terminal to stop it. The demo does not initialize a persistent deployment.

### Optional packages

From a checkout, install only the extras your integration needs. Combine names in one command such as `python -m pip install ".[telemetry,mesh]"`. The [package manifest](../pyproject.toml) lists version constraints.

| Extra | Use |
|---|---|
| `keyring` | Store credentials in the operating system keyring. |
| `bedrock` · `anthropic` | AWS Bedrock support or the optional Anthropic SDK path. |
| `buttons` | Verify Discord interaction signatures for native buttons. |
| `databases` | PostgreSQL, MySQL and SQLAlchemy integrations. |
| `telemetry` | OTLP/HTTP Protobuf and static Collector YAML. |
| `mesh` | gRPC, Protobuf and certificate support for Envoy. |
| `windows` | Windows-specific client and service integrations. |

[Rust Edge](edge.md) builds separately with Cargo. The optional [Coraza observer](waf.md) needs Go and a verified CRS distribution. Review the [enterprise prerequisites](enterprise.md#try-it-locally) before working with signed policies.

## First deployment

### Create a private home

From a fresh working directory, initialize an observation-only installation. Keep the resulting `.immunity/` outside any tree served to clients or shared with an agent.

```sh
immunity init --mode observe --no-ai
immunity status
immunity ai status
```

Check the home path, mode and model state. Use `immunity --home HOME status` to inspect a specific installation. Set `IMMUNITY_HOME` for services or hooks launched from another directory. Use different homes for a central collector, reviewer and enforcement site.

### Connect HTTP

For a test service you control at `127.0.0.1:8000`, run the following in the initialized directory. The proxy probes the upstream with GET requests for decoy paths before it starts listening.

```sh
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 \
  --engine python --no-defender --dashboard 9190
```

Use [the proxy](http://127.0.0.1:8080) to reach the application. Inspect [the dashboard](http://127.0.0.1:9190) and [Prometheus metrics](http://127.0.0.1:9190/metrics) from the same host. This command pins the Python engine and omits the background worker. Remove `--no-defender` when ready to process incidents, timers and messages.

- `mode` (Default `enforce`) `observe` records engine decisions. Protocol validation and independent site policies still apply.
- `proxy --listen` (Default `0.0.0.0:8080`) Specify a loopback address to avoid listening on every IPv4 interface.
- `--engine` (Default `auto`) Selects Rust Edge when supported and available. Use Python for proxy TLS.
- `server.trust_forwarded_for` (Default `false`) Set only behind trusted proxies. Verify `forwarded_hops` against the actual chain.
- `server.max_wait_ms` · `server.overload` (Default `50` · `allow`) The Python engine may pass requests it cannot judge in time. Watch `not_judged`.
- `learning.observe_seconds` (Default `86400`) New rules normally observe matches for a day before promotion. This is separate from the installation mode.
- `control.enabled` (Default `false`) Enterprise collection and signed site deployments require separate setup.

For an existing ingress, print the configuration with `immunity authz --print-nginx` and review its failure behavior. The [authorization service](deployment.md#behind-nginx-envoy-or-traefik) receives request metadata only. Use the [proxy or middleware](deployment.md#what-is-read-of-a-body) for bounded body checks. [Proxy flags](cli.md#proxy) · [Readiness checks](managed-gates.md#prepare-http-defenses-before-opening-a-listener)

### Before enabling enforcement

1. Confirm client identity, trusted proxy hops and the operation that actually reaches the check.
2. Register normal requests with [`immunity keep`](cli.md#keep). Inspect `immunity keep list`, `immunity antibody list` and `immunity check-normal`. A clean report with no examples or learned deny rules gives no coverage evidence.
3. Inspect [overload behavior](deployment.md#when-there-is-more-traffic-than-the-guard-can-judge), backups and the recovery path. Check for sensitive data in stored samples.
4. After review, set `"mode": "enforce"` in that home's `config.json` and restart affected services. Start with limited traffic. Monitor client impact and restore the prior configuration if needed.

## Agent protection

Run `immunity install-hooks` to preview the Claude Code settings. After review, `immunity install-hooks --write --scope project` merges the hooks and backs up the existing file. The hooks run before and after tool use. In unattended environments, review the effect of `agent.headless` on prompts.

For a stdio MCP server, set the client's executable to `immunity` and its arguments to `mcp-proxy --name SERVER -- COMMAND ARGUMENTS`. Keep the real server's arguments separate. Run `immunity mcp pins` to inspect definitions and review changes before `immunity mcp approve SERVER TOOL`. [Hook and proxy setup](deployment.md#ai-agents) · [CLI flags](cli.md#agent-protection)

## Model connections

Run `immunity ai catalog` for offline discovery and `immunity ai setup` for the wizard. The gateway has a shared routing mode. `off` stops managed inference, `local` limits destinations to numeric loopback and `routed` permits explicitly configured CLI and remote routes. A local server may forward requests elsewhere.

### Scripted setup

Choose **one** of the following registration commands in a fresh home. All three define the same profile, `analyst`. Replace `MODEL_ID` with an available model. These commands omit the optional inference probe. They allow incident investigation and rule proposals with four calls per UTC day. They grant no containment permission.

**Codex CLI**

```sh
immunity ai add analyst --provider codex --mode routed --auth cli \
  --roles investigate --allow events --actions propose --daily-calls 4
```

**Local Ollama server**

```sh
immunity ai add analyst --provider ollama --mode local --model MODEL_ID --no-auth \
  --roles investigate --allow events --actions propose --daily-calls 4
```

**OpenAI Responses API**

```sh
immunity ai add analyst --provider openai-responses --model MODEL_ID \
  --key-env OPENAI_API_KEY --mode routed \
  --roles investigate --allow events --actions propose --daily-calls 4
```

Codex, Gemini CLI and Antigravity use the service account's own login. Claude Code automation needs a dedicated `IMMUNITY_CLAUDE_CLI_API_KEY`. Never paste secret values into commands. The gateway accepts environment, private file and keyring references. [Authentication options](cli.md#ai-auth) · [All supported profiles](ai-gateway.md#providers-and-authentication)

### Verify and operate

`immunity ai status` reads local state. An `unchecked` profile can still receive work. For an actual, potentially billable inference, run `immunity ai test analyst` after checking the model, destination and cost limits. Restart the worker after configuration changes.

| Task | Command |
|---|---|
| Inspect the last seven days | `immunity ai usage --days 7` |
| Inspect profile limits and routing | `immunity ai status` |
| Inspect available role and data controls | `immunity ai edit --help` |
| Stop managed calls and keep the profiles | `immunity ai off` |

The default gateway limit is 100 calls per UTC day across profiles. A profile can have a lower limit. CLI profiles require a flat cost for a USD cap and cannot enforce daily token ceilings. See [cost accounting](ai-gateway.md#costs-and-deployment). Permissions for `research`, `review`, `survey` and `patch` cover different data and actions. Review [role boundaries](ai-gateway.md#roles-and-actions) before enabling them.

## Messaging

Configure the bot under the worker's service account. Store the token in its environment. Merge the desired entries under `outbox.channels` in `config.json` using the [configuration template](channels.md#configuration). Channel keys must be unique.

- **[Slack](channels.md#slack)** · `IMMUNITY_SLACK_TOKEN`<br>Put the conversation ID in `channel` and member IDs in `approvers`. Invite the bot.
- **[Discord](channels.md#discord)** · `IMMUNITY_DISCORD_TOKEN`<br>Use numeric channel and user IDs as strings. Check message visibility and history permissions.
- **[Telegram](channels.md#telegram)** · `IMMUNITY_TELEGRAM_TOKEN`<br>Use `chat` for the chat ID and `approvers` for user IDs. Avoid concurrent update consumers.
- **[Webhook](channels.md#webhook)** · Variable named by `url_env`<br>Outbound JSON only. The receiver cannot cast votes.

Restart the worker. The proxy and authorization service start one by default. With standalone middleware or hooks, run `immunity defender run` against the same home. Replies and reactions use polling. Optional [Slack and Discord buttons](channels.md#optional-native-slack-and-discord-buttons) require signed callbacks. The default `review-buttons` port and `authz` port are both 9191. Assign distinct ports if both run on one host.

### Human review

- Use `"approvers": []` for notifications only. Set `"approvals": false` to keep requests out of a channel entirely. Changes to the reviewer list apply to new requests.
- Check `immunity approvals list` and `immunity approvals show ID`. The list shows local request state. Verify delivery separately in the intended private channel.
- Reply to the request with `info`, `analyze`, `research` or `ask`. The question leaves the payload and deadline intact. Optional AI commentary is off by default.
- A designated reviewer can reply `approve ID` or `deny ID`. The first valid decision resolves the request. A conflicting pair in the same poll resolves to denial. Expired requests are denied after 30 minutes by default.
- Verify the result in the audit history. An approval authorizes the specified step only. Enterprise releases require an independent signature and pilot evidence.

[Decision flow](architecture.md#human-review) · [Questions and analysis](channels.md#questions-before-a-decision) · [Delivery troubleshooting](channels.md#when-something-does-not-work)

## Operations

| Task | Inspect | Details |
|---|---|---|
| Worker health | `immunity defender status` | [Timers and background jobs](defender.md) |
| Incident investigation | `immunity incidents ID` | [Timeline capture](assets/screen-incident.png) |
| Learned rules | `immunity antibody list` | [Scope, disputes and expiry](rules.md#lifecycle) |
| False positives | `immunity check-normal` | [Protected workflows](deployment.md#requests-that-must-keep-working) |
| Replica verification | `immunity arena --surface league --replica-only` | [Replica limits](arena.md#adaptive-training-on-a-local-replica) |
| Training history | `immunity evolve --lineage` · `immunity dream` | [Learning](architecture.md#learning-algorithms) · [Memory](memory.md) |
| Service outcomes | `immunity outcomes --days 30 --daily` | [Observation gaps](cli.md#outcomes) |
| Software inventory | `immunity update list` · `immunity patch list` | [Advisories](deployment.md#security-updates) · [Patches](deployment.md#code-fixes) |

The dashboard binds to loopback and includes approval controls. Keep it private. Protect `config.json`, the SQLite stores, backups and credentials. Review [storage](safety.md#what-is-stored), [external data flows](safety.md#what-the-model-sees) and [failure behavior](safety.md#if-the-guard-fails).

## Integration directory

| Area | Manuals |
|---|---|
| Deployment | [HTTP and agents](deployment.md) · [Edge](edge.md) · [WAF](waf.md) · [Fleet](fleet.md) · [Threat model](threat-model.md) |
| Managed sites | [Enterprise](enterprise.md) · [Site gates](managed-gates.md) · [Managed assets](managed-assets.md) · [Catalogs](catalogs.md) |
| New products | [Onboarding](onboarding.md) · [Custom adapters](connecting-products.md) · [Extensions](extensions.md) · [Integration tests](inventory-labs.md) |
| Monitoring | [OpenTelemetry](telemetry.md) · [Host audit](host-audit.md) · [Inventory](inventory.md) · [Ingress](ingress.md) |
| Identity and infrastructure | [Sessions](sessions.md) · [Guacamole](guacamole.md) · [Virtualization](virtualization.md) · [Envoy](mesh.md) · [Recovery](recovery.md) |
| Data access | [Databases](databases.md) · [Direct clients](database-views.md) · [Session checks](stream-access.md) · [Windows](windows-stream.md) · [Commands](stream-commands.md) · [Write protection](write-protection.md) |

## Evaluation and research

Start with [benchmark scope](../benchmarks/README.md), [paired HTTP and agent studies](../benchmarks/external/README.md) and [performance limits](performance.md). The [offline commands](cli.md#offline-review) use supplied records. They do not enforce traffic decisions.

[Network flows](../benchmarks/external/QUEUE.md) · [Incident review](../benchmarks/external/PRIORITY.md) · [Delayed feedback](../benchmarks/external/FEEDBACK.md) · [Access review](../benchmarks/external/relations/README.md) · [Workday review](../benchmarks/external/workday/README.md) · [Research scheduling](../benchmarks/external/OBSERVATIONS.md) · [Predictions](hypotheses.md)

[Architecture](architecture.md) · [Code map](internals.md) · [Security reporting](../SECURITY.md) · [Contributing](../CONTRIBUTING.md) · [Release history](../CHANGELOG.md)
