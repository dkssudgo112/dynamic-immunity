<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="Dynamic Immunity — Attacks now move at AI speed. Your defense has to move too.">
</p>

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml"><img src="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.0.3"><img src="https://img.shields.io/badge/release-v0.0.3%20pre--release-d29922" alt="v0.0.3 pre-release"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-39c5cf" alt="Python 3.10+"></a>
  <a href="docs/README.md#installation"><img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-64748b" alt="Linux, macOS, Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-3fb950" alt="Apache 2.0"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.ko.md">한국어</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#quick-start"><b>Quick&nbsp;start</b></a> · <a href="docs/README.md"><b>Documentation</b></a> · <a href="docs/cli.md"><b>CLI&nbsp;reference</b></a> · <a href="#ai-connections"><b>AI</b></a> · <a href="#people-in-the-loop"><b>Messaging</b></a> · <a href="#architecture"><b>Architecture</b></a> · <a href="CHANGELOG.md"><b>Changelog</b></a>
</p>

# Dynamic Immunity

**Dynamic Immunity blocks risky operations at connected web, agent and enterprise gates.** Local rules decide each request. An authorized AI worker investigates incidents and gaps in existing controls. New virtual patches go through separate checks and operator approval.

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.0.3/dynamic-immunity-0.0.3-en.mp4">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/demo.en.jpg">
      <img src="docs/assets/demo.en.webp" width="100%" alt="12-second preview of Dynamic Immunity showing the dashboard, attack replay, rule learning and independent evaluation">
    </picture>
  </a>
  <br>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.0.3/dynamic-immunity-0.0.3-en.mp4"><b>▶ Download 60-second demo</b></a> · <sub>MP4 · 1080p · 62 MB</sub>
</p>

## Connect a service

Install from this checkout. For an HTTP service you own on port 8000, start a local guard. Startup sends GETs to check for real pages at decoy paths.

```sh
python -m pip install .
immunity --home ~/.immunity-site protect --ai --upstream http://127.0.0.1:8000
```

Choose a model, permissions and budget once. Omit `--ai` on a new home for local enforcement without model calls. **Route requests through `127.0.0.1:8080` and restrict direct access to the origin.** Send a normal request and run `immunity --home ~/.immunity-site status` from a second terminal in the same directory to see the last decision time and worker lease.

[Proxy, MCP and existing gates](docs/cli.md#protect) · [13 papers and product evidence](docs/research-evidence.md) · [Temporary protection](docs/virtual-patching.md)

## Work alongside existing security tools

Use the current checkout for [gap analysis and rule validation](docs/gaps.md). This synthetic walkthrough runs locally. Use `--ai` with an authorized research profile and budget to request a model proposal. Results go to a human reviewer. No rules are installed.

```sh
python -m pip install .
immunity gaps demo example
immunity gaps audit example/train
immunity gaps propose example/train --local --out local.json
immunity gaps verify example/train example/check --candidate local.json --html review.html
```

## Approve and improve supplemental alerts

[Supplemental alerts](docs/adapt.md) can use a Claude security review or an existing local survey to connect reviewed files to runtime signals. Without source, use runtime evidence and independent verdicts alone. Each replacement needs to preserve previous hits, reduce misses or false alerts on separate data, and receive human approval.

This offline example stops at an approval request. Use a fresh directory with `--mode source` for the code review example.

```sh
immunity adapt demo example-runtime --mode runtime
immunity --home example-runtime adapt learn reports
immunity --home example-runtime adapt status reports
```

## Detect long-term intrusion signals

[Long-term review and site protection](docs/persistence.md) connect identity, host and data access over months. Review additions to the approved inventory even during quiet periods. A temporary veto requires fresh independent evidence and a separately approved and signed site policy.

```sh
immunity adapt demo history-lab --mode runtime --long-term
immunity --home history-lab adapt learn reports
```

## Virtual patching before an upgrade

[Virtual patching](docs/virtual-patching.md) checks the running deployment against an advisory, with a pinned review when source is available. Independent tests and human approval precede a monitored veto on web requests, tool calls, SQLite or integrated operations. Withdraw on false positives, service failure or verified repair. Legacy CVE drafts now observe only. Review existing coverage before migrating.

After installing this checkout, run the isolated web example or generate a synthetic database home.

```sh
immunity demo cve
immunity virtual demo db-lab --mode runtime --target database.read
```

## From a bulletin to a verified update

[Advisory watch](docs/watch.md) checks bulletin IDs against registered assets every five minutes when enabled. Articles stay out of model prompts. Independent evidence is required to prepare separate approvals for temporary protection and permanent updates.

Connect published advisories to deployed versions, code review findings and detector evidence. [Response plans](docs/response.md) stage a pinned release, request human approval, then verify rollout and recovery. After installing this checkout, try the following synthetic example through the approval request.

```sh
immunity respond demo sample
immunity --home sample respond prepare orders --news sample/news.txt
immunity --home sample respond status orders --html review-update.html
```

## Quick start

This dashboard demo uses the earlier release. Install the current checkout for `protect`.

Install the [0.0.3 pre-release](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.0.3) in a Python 3.10+ virtual environment. The core uses the standard library.

```sh
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.0.3.zip
immunity demo dashboard
```

Open [localhost:9190](http://127.0.0.1:9190). The demo starts its own app and proxy, uses scripted model responses and stores data in a temporary directory. No API key is required. Press Ctrl+C to exit.

[Linux, macOS and Windows installation](docs/README.md#installation) · [Optional packages](docs/README.md#optional-packages) · [Build Rust Edge](docs/edge.md) · [Connect a model](docs/ai-gateway.md)

## Deployment

**Upgrading an existing site**  [Reinstall Claude Code hooks](docs/cli.md#install-hooks), [select the proxy](docs/cli.md#authz) for Traefik or Envoy, and use the terminal code to access the [dashboard](docs/cli.md#dashboard). Upgrade the Fleet hub before its nodes for authenticated replies.

### Evaluate in observation mode

Use a separate directory for this walkthrough. It disables model calls and enforcement.

```sh
immunity init --mode observe --no-ai
immunity status
```

For an HTTP service you control at `127.0.0.1:8000`, start a loopback proxy and dashboard. Startup sends GET requests to check for existing decoy routes.

```sh
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --dashboard 9190
```

For an existing proxy, preview the nginx configuration with `immunity authz --print-nginx`. For Claude Code, preview the project hooks with `immunity install-hooks`. Both commands print configuration without installing it.

Choose the integration that owns the operation. A log feed provides evidence after the fact. Blocking requires a proxy, hook or authorization check before the operation completes.

| Workload | Integration and setup |
|---|---|
| HTTP APIs | Python or Rust reverse proxy, nginx authorization, ASGI and WSGI<br>[Servers](docs/deployment.md#servers) · [WAF comparison](docs/waf.md) |
| AI agents | Claude Code hooks, stdio MCP proxy, tool definition review<br>[Agent setup](docs/deployment.md#ai-agents) · [Permissions](docs/ai-gateway.md#roles-and-actions) |
| Databases and caches | PostgreSQL, MySQL, SQLite, Redis, Valkey and Memcached<br>[Connections](docs/databases.md) · [Command inspection](docs/stream-commands.md) · [Writes](docs/write-protection.md) |
| Git and CI | Git, Gerrit, Jenkins, Kubernetes and Envoy<br>[Product hooks](docs/extensions.md) · [Admission](docs/catalogs.md) · [Service mesh](docs/mesh.md) |
| Remote access | Guacamole, managed sessions, QEMU and libvirt<br>[Desktop broker](docs/guacamole.md) · [Sessions](docs/sessions.md) · [VMs](docs/virtualization.md) |
| Monitoring | Signed inventories, host audit, OpenTelemetry and coverage checks<br>[Inventory](docs/inventory.md) · [Telemetry](docs/telemetry.md) · [Coverage](docs/connecting-products.md) |

[Register a product](docs/onboarding.md) · [Onboarding commands](docs/cli-onboard.md) · [Enterprise policy commands](docs/cli-control.md) · [Multi-server deployment](docs/fleet.md)

## Operations

The CLI and dashboard read the same local store. Inspect client state, trace an incident to the rules that matched it, and compare the active policy with its replica.

<p align="center">
  <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard.png" width="100%" alt="Dynamic Immunity 0.0.3 dashboard with client and agent session states, the incident queue and Defender's actions"></a>
  <br><sub><b>Operator dashboard</b> · Local demo data · <a href="docs/assets/dashboard-full.png">Full dashboard and event timeline</a></sub>
</p>

[![Terminal output from immunity status, antibody list and the Arena League policy comparison](docs/assets/screen-cli.png)](docs/assets/screen-cli.png)

## AI connections

Defender can use a command-line client, a local model server or a remote API. Run setup as the account that runs Defender.

```sh
immunity ai catalog
immunity ai setup
immunity ai status
```

| Route | Mode and supported tools |
|---|---|
| **CLI** | `routed` · Codex, Claude Code, Gemini CLI, Antigravity (`agy`) |
| **Local** | `local` · Ollama, LM Studio, vLLM, llama.cpp, LocalAI, MLX |
| **API** | `routed` · OpenAI, Anthropic, Google, Azure, Vertex AI, Bedrock, LiteLLM or a custom endpoint |

Codex, Gemini and `agy` use the service account’s CLI login. Automated Claude Code calls require `IMMUNITY_CLAUDE_CLI_API_KEY`. For local inference, use a numeric loopback address. For a remote endpoint, bind a credential reference to the profile.

Choose a model and assign roles. Grant only the actions each profile needs — `notify`, `propose` or `contain` — and set a daily budget. Restart the worker after saving. `immunity ai test PROFILE` makes a real, potentially billable call. Inspect usage with `immunity ai usage --days 7`.

The [Claude Code hook](docs/deployment.md#claude-code) checks an agent's tool calls. The Claude CLI profile lets Defender consult a model. You can enable either independently.

[CLI, local and API setup commands](docs/README.md#scripted-setup) · [AI Gateway](docs/ai-gateway.md) · [Profile options](docs/cli.md#ai-add) · [Provider catalog](src/dynamic_immunity/defender/catalog.py)

## People in the loop

Defender sends requests and supporting evidence through the local outbox. Reviewers can use the dashboard, the CLI or a messaging channel.

1. Create a bot for [Slack](docs/channels.md#slack), [Discord](docs/channels.md#discord) or [Telegram](docs/channels.md#telegram). Give the worker access to the corresponding `IMMUNITY_SLACK_TOKEN`, `IMMUNITY_DISCORD_TOKEN` or `IMMUNITY_TELEGRAM_TOKEN` environment variable.
2. Merge the channels you use into `.immunity/config.json`. Replace the placeholders with platform IDs. Use `"approvers": []` for notifications only.
3. Restart the worker. For a standalone installation, run `immunity defender run`. Check pending requests with `immunity approvals list`.

```json
{
  "outbox": {
    "channels": {
      "slack":    {"type": "slack",    "channel": "CHANNEL_ID", "approvers": ["MEMBER_ID"]},
      "discord":  {"type": "discord",  "channel": "CHANNEL_ID", "approvers": ["USER_ID"]},
      "telegram": {"type": "telegram", "chat": "CHAT_ID",       "approvers": ["USER_ID"]}
    }
  }
}
```

Reply to the original request with `info`, `analyze` or `research` to inspect the evidence. A designated reviewer replies `approve ID` or `deny ID` to decide. The default deadline is 30 minutes. Denied and expired requests cannot run. Models cannot vote.

[Approval flow](docs/architecture.md#human-review) · [Chat permissions and buttons](docs/channels.md) · [Notification-only webhooks](docs/channels.md#webhook) · [Updates](docs/deployment.md#security-updates) · [Code patches](docs/deployment.md#code-fixes)

## Screenshots

<table>
  <tr>
    <td width="54%" valign="top">
      <a href="docs/assets/screen-live-defender.png"><img src="docs/assets/screen-live-defender.png" width="100%" alt="Recorded Defender run using the Claude CLI"></a>
      <p align="center"><sub><b>Live Defender</b> · Claude CLI, local test service</sub></p>
    </td>
    <td width="46%" valign="top">
      <a href="docs/assets/screen-claude-code-hook.png"><img src="docs/assets/screen-claude-code-hook.png" width="100%" alt="Tool decisions in a Claude Code session"></a>
      <p align="center"><sub><b>Claude Code</b> · <code>PreToolUse</code></sub></p>
      <a href="docs/assets/screen-incident.png"><img src="docs/assets/screen-incident.png" width="100%" alt="Incident timeline and recorded actions"></a>
      <p align="center"><sub><b>Incident timeline</b> · <code>immunity incidents &lt;id&gt;</code></sub></p>
    </td>
  </tr>
</table>

The Defender and Claude Code captures are from earlier model sessions. The 0.0.3 dashboard and CLI show local demo data and simulated hook events. Select an image for the full resolution.

## Architecture

The HTTP request path runs in Python or Rust and never waits for a language model.

[![Local decisions, Defender, CLI and API model connections, human review through chat or dashboard, and isolated experiments](docs/assets/architecture.svg)](docs/assets/architecture.svg)

[Full diagram](docs/assets/architecture.svg) · [Runtime](docs/assets/runtime.svg) · [AI Gateway](docs/assets/ai-gateway.svg) · [Enterprise rollout](docs/assets/enterprise.svg) · [Source map](docs/architecture.md)

### Rules and policy releases

- **Web and agent rules.** The local engine tracks risk per client or session. Defender can contain a client temporarily while a proposed rule goes through [replay and observation](docs/rules.md#lifecycle). A conflict with legitimate traffic can narrow the rule or cause its rejection.
- **Enterprise policies.** A site combines authenticated signals with an installed policy. [Independent validation, signed approval and a pilot](docs/enterprise.md) precede fleet rollout. A pass leaves the product's own permission checks in force.
- **Model access.** Local rules and the bundled learner work offline. The [AI Gateway](docs/ai-gateway.md) controls which models can receive incident data, propose rules or request containment. Model verification and research can incur charges.

### Continuous learning

[Drill](docs/rules.md#the-drill) replays variations of past incidents. [Arena League](docs/arena.md#adaptive-training-on-a-local-replica) compares a replica with the loaded policy and tests it on synthetic workflows. [Memory Dreaming](docs/dreaming.md) uses recurring failures and later outcomes to prioritize the next experiments.

With the optional [research role](docs/defender.md#model-authored-research), a model can propose changes to the learner (`learn`) and the procedure that chooses the next experiment (`revise`). The [evaluator](docs/architecture.md#learning-algorithms) checks new cases and retests earlier decisions. Each rule proposed by an accepted learner still goes through its own checks.

## Evaluation

[HTTP performance](docs/performance.md) · [WAF and CRS](benchmarks/external/WAF.md) · [AgentDojo](benchmarks/external/DISCOVERY.md) · [Enterprise tests](docs/enterprise.md#evidence-and-limits) · [Offline review studies](docs/README.md#evaluation-and-research)

The project reports new detections, lost detections and false positives separately. The [latest HTTP timing study](docs/hyperagents.ko.md#ai가-새-관찰값을-만들면-실제-탐지가-늘어나는가) rejected both final candidates because each introduced new false alarms. Repeated gains across unfamiliar deployments remain unproven.

## Security and privacy

- Protect `.immunity/`. Observation mode can retain request excerpts, normal traffic samples and tool arguments. Review [storage and model access](docs/safety.md) before enabling external providers.
- The proxy and middleware inspect at most the first 64 KiB of a body. The authorization endpoint sees metadata only. Check [inspection limits](docs/deployment.md#what-is-read-of-a-body) and [overload behavior](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge) before deployment.
- Report vulnerabilities through the [private disclosure process](SECURITY.md). See the [threat model](docs/threat-model.md) for coverage and exclusions.

## Contributing

See the [contribution guide](CONTRIBUTING.md) for local tests and rule review, the [code map](docs/internals.md) for implementation details and [GitHub Issues](https://github.com/dkssudgo112/dynamic-immunity/issues) for bug reports and feature requests.

## License

[Apache License 2.0](LICENSE) · [Third-party notices](NOTICE) · Optional [Linux driver](drivers/linux/README.md) under [GPL-2.0-only](drivers/linux/COPYING)
