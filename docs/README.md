# Dynamic Immunity operator manual

**English** · [한국어](README.ko.md) · [Project](../README.md) · [CLI reference](cli.md) · [Product connectors](cli-onboard.md) · [Enterprise control](cli-control.md)

[Install](#installation) · [First deployment](#first-deployment) · [Agents](#agent-protection) · [Model connections](#model-connections) · [Messaging](#messaging) · [Operations](#operations) · [Integration directory](#integration-directory) · [Evaluation and research](#evaluation-and-research)

[Defense knowledge graph](knowledge.md) · [Rule lifecycle](rules.md#lifecycle) · [Protect workflows](cli.md#keep) · [Isolated training](arena.md) · [Continuous learning](../README.md#continuous-learning) · [Human review](#human-review) · [Recovery](recovery.md)

## Installation

Use Python 3.10 or later and install pre-release 0.2.0 in a virtual environment. Keep the site home for policies and events separate from the Python environment. For a checkout, use `python -m pip install .` from the root of this version in place of the archive URL.

**Linux and macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity --version
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity --version
```

In PowerShell, join continued shell commands on one line without trailing backslashes. To try a temporary service with scripted responses, run `immunity demo dashboard` and enter the terminal code on the [dashboard](http://127.0.0.1:9190). Ctrl+C removes demo data.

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

[Rust Edge](edge.md) builds separately with Cargo. The [web wheel](waf.md) bundles Coraza and CRS. A new home observes until approval and restart. Go is needed for source builds. Review the [enterprise prerequisites](enterprise.md#try-it-locally) before working with signed policies.

## First deployment

### Upgrading an existing site

For 0.2.0, back up the site home, upgrade the proxy and worker together and rebuild Rust Edge if used. Both editions on the [release page](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0) install the same package. To switch editions at the same version, use `python -m pip install --force-reinstall --no-deps` with the chosen wheel. Existing homes retain their WAF settings.

When upgrading from before 0.1.0, [reinstall Claude Code hooks](cli.md#install-hooks) with a trusted home and [select the proxy type](cli.md#authz) for Traefik or Envoy. Use the terminal’s one-time code to access the [dashboard](cli.md#dashboard). Upgrade the Fleet hub before its nodes. Existing CVE drafts are observation-only, so review [temporary protection](virtual-patching.md) before switching.

### Create a private home

Set a private home in an operator terminal, outside web roots and agent workspaces. Skip initialization if you already started `protect --ai` with this home. For local rules on a fresh site, use `--no-ai` in place of `--ai`. Setup asks once for the folder of the source code. With it, the guard checks the packages for published vulnerabilities, and a model that you permit reviews the code and drafts fixes. [Nothing is changed without your approval](deployment.md#code-fixes). If you skip the question, `immunity init --source FOLDER` answers it later.

```sh
immunity --home "$HOME/.immunity-site" init --ai
immunity --home "$HOME/.immunity-site" status
immunity --home "$HOME/.immunity-site" ai status
```

Set the same home in each terminal and service used below. Use `export IMMUNITY_HOME="$HOME/.immunity-site"` on Linux or macOS and `$env:IMMUNITY_HOME = "$HOME/.immunity-site"` in PowerShell. An explicit `--home` takes priority. Give the collector, independent reviewer and site nodes separate homes.

### Connect HTTP

Use an HTTP service you own on local port 8000. Fresh homes enforce by default. Startup checks registered examples and sends GETs to the origin to identify real pages at decoy paths. Only one worker processes the site queue at a time.

```sh
immunity protect --upstream http://127.0.0.1:8000
```

Route traffic through the [proxy](http://127.0.0.1:8080) and restrict direct origin access. After sending a normal request, wait a few seconds and run the following in a second terminal with the same home.

```sh
immunity status --json
immunity dashboard --port 9190
```

Check that `engine.protect_last_decision.proxy` advances after a new request. Inspect `defender.worker.lease` separately. Open the [dashboard](http://127.0.0.1:9190) and enter the one-time terminal code within five minutes. The signed-in tab is valid for one hour. Data endpoints including `/metrics` require both the session cookie and the tab token.

- `mode` (Default `enforce`) `observe` records engine decisions. Protocol validation and independent site policies still apply.
- [`protect`](cli.md#protect) uses the Python engine. The HTTP proxy defaults to `127.0.0.1:8080` and the authorization listener to `127.0.0.1:9191`. Change either with `--port`.
- Use the separate `proxy` command for Rust Edge, direct TLS termination or a custom listener. It defaults to `0.0.0.0:8080`. Its `--engine auto` prefers Rust where supported and uses Python when the proxy handles TLS.
- `server.trust_forwarded_for` (Default `false`) Set only behind trusted proxies. Verify `forwarded_hops` against the actual chain.
- `server.max_wait_ms` · `server.overload` (Default `50` · `allow`) The Python engine may pass requests it cannot judge in time. Watch `not_judged`.
- `learning.observe_seconds` (Default `86400`) New rules normally observe matches for a day before promotion. This is separate from the installation mode.
- `control.enabled` (Default `false`) Enterprise collection and signed site deployments require separate setup.

For an existing proxy, choose the correct header contract with `immunity protect --authz nginx`, `--authz traefik` or `--authz envoy`. Preview nginx with `immunity authz --print-nginx`. [External authorization](cli.md#authz) sees metadata only. For body checks use a [proxy or middleware](deployment.md#servers). See [startup checks](cli.md#prepare).

### Before enabling enforcement

To observe before enforcing, use this separate home and port 8081. Supply the same `--home` when inspecting observations. `protect` leaves existing observation homes unchanged.

```sh
immunity --home "$HOME/.immunity-observe" init --mode observe --no-ai
immunity --home "$HOME/.immunity-observe" proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8081
```

1. Confirm client identity, trusted proxy hops and the operation that actually reaches the check.
2. Register normal requests with [`immunity keep`](cli.md#keep). Inspect `immunity keep list`, `immunity antibody list` and `immunity check-normal`. A clean report with no examples or learned deny rules gives no coverage evidence.
3. Inspect [overload behavior](deployment.md#when-there-is-more-traffic-than-the-guard-can-judge), backups and the recovery path. Check for sensitive data in stored samples.
4. After review, set `"mode": "enforce"` in that home's `config.json` and restart affected services. Start with limited traffic. Monitor client impact and restore the prior configuration if needed.

## Agent protection

Run `immunity install-hooks` to preview the Claude Code settings. After review, `immunity install-hooks --write --scope project` merges the hooks and backs up the existing file. The hooks run before and after tool use. In unattended environments, review the effect of `agent.headless` on prompts. When upgrading, reinstall hooks against the trusted home. For a hook-only site run `immunity protect --worker` with that home.

For a trusted stdio MCP server, configure the client to launch `immunity --home SITE protect --mcp SERVER -- COMMAND ARGUMENTS`. Use an absolute site path and pass each argument separately. Provide server credentials separately. Keep `mcp-proxy --name SERVER -- COMMAND ARGUMENTS` for a standalone proxy without an embedded worker. Check `immunity mcp pins` before approving changed tools. [Agents](deployment.md#ai-agents) · [MCP options](cli.md#mcp-proxy)

## Model connections

Run `immunity ai catalog` for offline discovery and `immunity ai setup` for the wizard. The gateway has a shared routing mode. `off` stops managed inference, `local` limits destinations to numeric loopback and `routed` permits explicitly configured CLI and remote routes. A local server may forward requests elsewhere. Wizard group 5 combines events, advisories and research. Choose 2 for research only. Review the research route and budget for [automatic monitoring](watch.md).

### Scripted setup

Choose **one** of the following registration commands in a fresh home. All three define the same profile, `analyst`. Replace `MODEL_ID` with an available model. These commands omit the optional inference probe. They allow incident investigation and rule proposals. They grant no containment permission.

**Codex CLI**

```sh
immunity ai add analyst --provider codex --mode routed --auth cli \
  --roles investigate --allow events --actions propose
```

**Local Ollama server**

```sh
immunity ai add analyst --provider ollama --mode local --model MODEL_ID --no-auth \
  --roles investigate --allow events --actions propose
```

**OpenAI Responses API**

```sh
immunity ai add analyst --provider openai-responses --model MODEL_ID \
  --key-env OPENAI_API_KEY --mode routed \
  --roles investigate --allow events --actions propose
```

Codex, Gemini CLI and Antigravity use the service account login. Register a dedicated key for Claude Code automation. The default reference is `env:IMMUNITY_CLAUDE_CLI_API_KEY`. See [credential storage options](ai-gateway.md).

### Verify and operate

`immunity ai status` reads local state. An `unchecked` profile can still receive work. For an actual, potentially billable inference, run `immunity ai test analyst` after checking the model, destination and cost limits. Restart the worker after configuration changes.

| Task | Command |
|---|---|
| Inspect the last seven days | `immunity ai usage --days 7` |
| Inspect profile limits and routing | `immunity ai status` |
| Inspect available role and data controls | `immunity ai edit --help` |
| Stop managed calls and keep the profiles | `immunity ai off` |

There is no daily limit unless you set one. [The same work is done once](defender.md#the-same-work-is-done-once), but new attacks all day long are new work. `immunity ai policy --daily-usd 20` sets a ceiling in money. CLI profiles require a flat cost for a USD cap and cannot enforce daily token ceilings. See [cost accounting](ai-gateway.md#costs-and-deployment). Permissions for `research`, `review`, `survey` and `patch` cover different data and actions. Review [role boundaries](ai-gateway.md#roles-and-actions) before enabling them.

## Messaging

Configure the bot under the worker's service account. Store the token in its environment. Merge the desired entries under `outbox.channels` in `config.json` using the [configuration template](channels.md#configuration). Channel keys must be unique.

- **[Slack](channels.md#slack)** · `IMMUNITY_SLACK_TOKEN`<br>Put the conversation ID in `channel` and member IDs in `approvers`. Invite the bot.
- **[Discord](channels.md#discord)** · `IMMUNITY_DISCORD_TOKEN`<br>Use numeric channel and user IDs as strings. Check message visibility and history permissions.
- **[Telegram](channels.md#telegram)** · `IMMUNITY_TELEGRAM_TOKEN`<br>Use `chat` for the chat ID and `approvers` for user IDs. Avoid concurrent update consumers.
- **[Webhook](channels.md#webhook)** · Variable named by `url_env`<br>Outbound JSON only. The receiver cannot cast votes.

Restart the worker. The proxy and authorization service start one by default. With standalone middleware or hooks, run `immunity protect --worker` against the same home. Replies and reactions use polling. Optional [Slack and Discord buttons](channels.md#optional-native-slack-and-discord-buttons) require signed callbacks. The default `review-buttons` port and `authz` port are both 9191. Assign distinct ports if both run on one host. An existing `protect` worker is sufficient. Requests limited to channel approvers require a decision in the designated channel.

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
| Last recorded decision | `immunity status --json` | [Connection check](cli.md#protect) |
| Worker health | `immunity defender status` | [Timers and background jobs](defender.md) |
| Incident investigation | `immunity incidents ID` | [Timeline capture](assets/screen-incident.png) |
| Learned rules | `immunity antibody list` | [Scope, disputes and expiry](rules.md#lifecycle) |
| False positives | `immunity check-normal` | [Protected workflows](deployment.md#requests-that-must-keep-working) |
| Replica verification | `immunity arena --surface league --replica-only` | [Replica limits](arena.md#adaptive-training-on-a-local-replica) |
| Training history | `immunity evolve --lineage` · `immunity dream` | [Learning](architecture.md#learning-algorithms) · [Memory](memory.md) |
| Service outcomes | `immunity outcomes --days 30 --daily` | [Observation gaps](cli.md#outcomes) |
| Software inventory | `immunity update list` · `immunity patch list` | [Advisories](deployment.md#security-updates) · [Patches](deployment.md#code-fixes) |
| Weaknesses of the application | `immunity spots` · `immunity spots repair` | [Weak spots](defender.md#weak-spots) |
| Experience from other services | `immunity experience` | [Before the first attack](defender.md#experience-from-other-services) |
| Records of others in an answer | `immunity owners` | [Whose records an answer holds](owners.md) |
| Features that are off at first | `config.json` | [What to turn on](deployment.md#what-to-turn-on) |
| Advisories and temporary protection | `immunity watch status` · `immunity virtual status NAME` | [Collection](watch.md) · [Pilot and withdrawal](virtual-patching.md) |
| Missed incidents and persistent activity | `immunity adapt status NAME` | [Gaps](gaps.md) · [Additional alerts](adapt.md) · [Persistence](persistence.md) |
| Staged update | `immunity respond status NAME` | [Approval and recovery](response.md) |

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

[Research evidence](research-evidence.md) separates 13 primary sources from the product checks. Start with [benchmark scope](../benchmarks/README.md), [paired HTTP and agent studies](../benchmarks/external/README.md) and [performance limits](performance.md). The [offline commands](cli.md#offline-review) use supplied records. They do not enforce traffic decisions.

[Network flows](../benchmarks/external/QUEUE.md) · [Incident review](../benchmarks/external/PRIORITY.md) · [Delayed feedback](../benchmarks/external/FEEDBACK.md) · [Access review](../benchmarks/external/relations/README.md) · [Workday review](../benchmarks/external/workday/README.md) · [Research scheduling](../benchmarks/external/OBSERVATIONS.md) · [Predictions](hypotheses.md)

[Architecture](architecture.md) · [Code map](internals.md) · [Security reporting](../SECURITY.md) · [Contributing](../CONTRIBUTING.md) · [Release history](../CHANGELOG.md)
