<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="Dynamic Immunity — Attacks now move at AI speed. Your defense has to move too.">
</p>

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml"><img src="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/release-v0.2.0%20pre--release-d29922" alt="v0.2.0 pre-release"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-39c5cf" alt="Python 3.10+"></a>
  <a href="docs/README.md#installation"><img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-64748b" alt="Linux, macOS, Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-3fb950" alt="Apache 2.0"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.ko.md">한국어</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#quick-start"><b>Quick&nbsp;start</b></a> · <a href="docs/README.md"><b>User&nbsp;manual</b></a> · <a href="docs/cli.md"><b>CLI&nbsp;reference</b></a> · <a href="docs/README.md#integration-directory"><b>Integrations</b></a> · <a href="#ai-connections"><b>AI</b></a> · <a href="#people-in-the-loop"><b>Messaging</b></a> · <a href="#architecture"><b>Architecture</b></a> · <a href="CHANGELOG.md"><b>Changelog</b></a>
</p>

# Dynamic Immunity

Dynamic Immunity is an open-source AI security engine that blocks attacks in real time and learns new defenses from experience. It protects web services, AI agents, databases and enterprise applications.

AI reviews missed attacks and false alarms to propose new rules. Between incidents, the engine replays past events to check that the new rules still stop known attacks and let everyday work continue. With research enabled, AI can also change [how it learns new rules](#continuous-learning). Both approaches are tested on the same unseen cases.

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-en.mp4">
    <img src="docs/assets/demo.en.jpg" alt="Download the Dynamic Immunity overview video in English (MP4)">
  </a>
  <br>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-en.mp4"><b>▶ Download the project overview</b></a> · <sub>60 seconds · MP4 · 1080p · English AI narration and captions</sub>
</p>

## Quick start

Open the dashboard to see which requests were blocked, why, and what rule the AI proposed. The demo runs a temporary server with scripted model responses. You don't need an API key.

Run these commands in a Python 3.10+ virtual environment. If Dynamic Immunity is already installed, run just the second command.

```sh
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity demo dashboard
```

The command above installs the lean edition. For bundled Coraza, choose the `1web` wheel for your platform from the [0.2.0 release](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0). See [installation and validation](docs/waf.md).

Open the [local dashboard](http://127.0.0.1:9190) and enter the terminal’s one-time code within five minutes. Press Ctrl+C to stop and remove the temporary data.

[Linux, macOS and Windows installation](docs/README.md#installation) · [Optional packages](docs/README.md#optional-packages) · [Build Rust Edge](docs/edge.md) · [Connect a model](docs/ai-gateway.md)

## Deployment

The [web wheel](docs/waf.md) includes Coraza and OWASP CRS. New homes start with WAF observation. After validation and approval, restart to enforce. Existing installations keep their settings. Use `--waf off` to disable the WAF for one run.

Connect a proxy in front of a web service or a hook that runs before an agent calls a tool. For databases and enterprise systems, choose an integration that can check the operation before it runs. Audit logs let you investigate completed operations.

For example, to protect a web service on port 8000 on the same host, run the following command. A new installation enforces rules by default. To assess the impact first, start in [observation mode](docs/README.md#before-enabling-enforcement).

```sh
immunity --home "$HOME/.immunity-site" protect --ai --upstream http://127.0.0.1:8000
```

Choose a model, data sharing settings, permissions and budget on first use. Setup also asks where the source code is. With that folder the guard watches the packages for published vulnerabilities and drafts [fixes for your approval](docs/deployment.md#code-fixes). You can skip the question, or answer it in the command with `--source FOLDER`. The proxy sends GET requests at startup to check for conflicts with decoy paths. Route traffic to `127.0.0.1:8080` and restrict direct access to the origin. [Verify the connection](docs/README.md#connect-http) · [Upgrade an existing site](docs/README.md#upgrading-an-existing-site)

| Workload | Integration and setup |
|---|---|
| HTTP APIs | Python or Rust reverse proxy, nginx authorization, ASGI and WSGI<br>[Servers](docs/deployment.md#servers) · [WAF comparison](docs/waf.md) |
| AI agents | Claude Code hooks, stdio MCP proxy, tool definition review<br>[Agent setup](docs/deployment.md#ai-agents) · [Permissions](docs/ai-gateway.md#roles-and-actions) |
| Databases and caches | PostgreSQL, MySQL, SQLite, Redis, Valkey and Memcached<br>[Connections](docs/databases.md) · [Command inspection](docs/stream-commands.md) · [Writes](docs/write-protection.md) |
| Git and CI | Git, Gerrit, Jenkins, Kubernetes and Envoy<br>[Product hooks](docs/extensions.md) · [Admission](docs/catalogs.md) · [Service mesh](docs/mesh.md) |
| Remote access | Guacamole, managed sessions, QEMU and libvirt<br>[Desktop broker](docs/guacamole.md) · [Sessions](docs/sessions.md) · [VMs](docs/virtualization.md) |
| Monitoring | Signed inventories, host audit, OpenTelemetry and coverage checks<br>[Inventory](docs/inventory.md) · [Telemetry](docs/telemetry.md) · [Coverage](docs/connecting-products.md) |

[Register a product](docs/onboarding.md) · [Onboarding commands](docs/cli-onboard.md) · [Enterprise policy commands](docs/cli-control.md) · [Multi-server deployment](docs/fleet.md)

## Features and defaults

This is what a new installation does. `config.json` lists the settings, and changing one takes effect after a restart. An installation that exists keeps its settings when you update. `immunity init --recommended` turns on there what a new one starts with.

<!-- features -->
| Feature | What it does | New installation | Setting |
|---|---|---|---|
| **Protection** | | | |
| Built-in rules | Refuses known attacks on web services (23 rules) and AI agents (14) | On | `immunity status` |
| Stages | Watches, slows and blocks a client as danger adds up | On | `"stages"` |
| Decoy pages | Serves fake `/.env` and the like to find intruders | On | `server.decoys.enabled` |
| Bursts | Notices a client that sends more than a person does | On | `server.burst.requests` |
| Probing | Notices a client that asks for many things that do not exist | On | `server.probe.misses` |
| Leaks by agents | Asks before an agent that read outside text and touched sensitive data sends something out | On | `agent.confirm_after_untrusted` |
| MCP tools that were never listed | Refuses calls to them | On | `agent.mcp_require_pin` |
| [Records of others, administrators' content](docs/owners.md) | Reports answers that were not for the client. `enforce` withholds them | On: `observe` | `server.owners.mode` |
| **Learning** | | | |
| [Rules](docs/rules.md) | Tests, observes, promotes and retires learned rules | On | `learning.enabled` |
| [Early containment](docs/arena.md) | A rule from a recorded attack refuses strangers while it still observes regular clients | On | `learning.contain_while_observing` |
| [Investigation, patrol and review](docs/defender.md) | Models investigate attacks, look for unnoticed ones and review each other's rules | On, needs a model; two for reviews | `defender.enabled` |
| Requests before an incident | Shows the investigator what the client sent shortly before | On: 15 minutes | `server.recent_context_seconds` |
| Past verdicts | Reminds the investigator what people decided about similar incidents | On | `knowledge.recall` |
| [Experience](docs/defender.md#by-itself) | Turns attacks into a better guide for writing rules and investigating | On, needs a model | `experience.auto` |
| Sharing experience | Exchanges that guide with your other services | Off until you name the server that keeps it | `experience.hub` |
| [Defense experiments](docs/architecture.md#learning-algorithms) | Compares ways to find rules every six hours | On | `learning.strategy_search` |
| [Memory dreaming](docs/dreaming.md) | Looks for gaps that keep coming back and has the guide read again for them | On | `dreaming.enabled` |
| [Research](docs/defender.md#model-authored-research) | A model proposes changes to the learner, at most four calls a day | On, needs an API key | `defender.roles.research` |
| Practice problems by a model | Adds one to the daily [arena](docs/arena.md) | On, needs the research model | `learning.arena_red_models` |
| **Software** | | | |
| [Advisories](docs/deployment.md#security-updates) | Matches your software against OSV | On, needs an inventory | `feeds.osv_enabled` |
| Known exploitation | Marks matches that CISA lists as exploited | On, needs an inventory | `feeds.kev` |
| Decoy files | Raises an alert when somebody touches one | On, once you plant them | `sensors.canaries` |
| **Source code** | | | |
| Folder of the source code | Starts everything in this group | Off until you name it: `init --source FOLDER` | `patch.source` |
| [Review of the code](docs/defender.md#reviews-of-the-code) | Looks for weak spots, and again after a change, at most once a day | On, needs the folder and a model | `defender.timers.source` |
| [Fixes of the code](docs/deployment.md#code-fixes) | Drafts one after an attack got through. A person approves it | On: 2 drafts a day, needs the folder and `claude` or `codex` | `patch.daily` |
| Fixes for what a review found | Drafts them as well, up to four weak spots at a time | On, like the fixes above | `patch.from_review` |
| [New versions of packages](docs/deployment.md#new-versions) | Prepares the version that ends a published vulnerability. A person approves it | On, needs the folder in a git repository | `patch.versions` |
| Tests before the approval | Runs your tests on a draft before you are asked. Off, they run after you approve and before the merge | Off | `patch.test_before_approval` |
| **Off until you set them up** | | | |
| [Several servers of one service](docs/fleet.md) | Shares blocks and rules between them | Off, needs a secret | `fleet.token` |
| [Messages and approvals](docs/channels.md) | Slack, Discord, Telegram and webhooks | Off, needs a token | `outbox.channels` |
| [Conversation about an approval](docs/channels.md) | A model answers a reviewer's questions in the chat | Off, needs a channel | `outbox.review_ai` |
| Log watching | Reads the logs of other programs | Off, needs paths | `sensors.logs` |
| [Shared knowledge](docs/knowledge.md) | Exchanges reviewed findings with other installations | Off, needs a partner | `knowledge.publish` |
| No questions to a person | Refuses where the guard would ask | Off | `agent.headless` |
| [Enterprise control](docs/enterprise.md) | Signed policies across sites | Off, needs keys | `control.enabled` |
<!-- /features -->

Four things stay off because they can do harm without a decision of yours:

| Off | Why |
|---|---|
| Withholding answers (`server.owners.mode`: `enforce`) | It refused 1 to 2% of the ordinary requests of new people in our [tests](docs/autonomy.ko.md) (Korean). Look through `immunity spots` for a few days first |
| Tests before the approval (`patch.test_before_approval`) | Your tests would run code that a model wrote, maybe after reading an attacker's requests, before anybody has seen it. Turn it on when `patch.test_command` starts a container |
| No questions (`agent.headless`) | Everything that you could have confirmed would be refused |
| Refusing under overload (`server.overload`: `deny`) | A request that cannot be judged within 50 ms passes, and an alert is recorded. `deny` is safer and turns a slow guard into an outage |

Used by command:

| Task | Commands |
|---|---|
| Connect | `proxy`, `authz`, `protect`, `install-hooks`, `mcp-proxy`, `fleet`, `edge` |
| Look | `status`, `incidents`, `antibody`, `spots`, `owners`, `experience`, `dashboard`, `outcomes`, `memory`, `knowledge` |
| Strengthen | `survey` reads your code, `contract` declares what a page accepts, `virtual` patches for a while, `canary` plants decoy files, `waf` runs Coraza (observing first in the web edition), `keep` names requests that must work |
| Repair and update | `spots repair`, `patch`, `update`, `respond`, `watch`, `feed` |
| Train and measure | `drill`, `arena`, `evolve`, `dream`, `gaps`, `adapt`, `check-normal` |
| Share | `experience`, `vaccine`, `fleet` |

The [command reference](docs/cli.md) describes all of them.

## Operations

The CLI and dashboard read the same local store. Inspect client state, trace an incident to the rules that matched it, and compare the active policy with its replica.

<p align="center">
  <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard.png" width="100%" alt="Dynamic Immunity 0.1.0 dashboard with client and agent session states, the incident queue and Defender's actions"></a>
  <br><sub><b>Operator dashboard</b> · Local demo data · <a href="docs/assets/dashboard-full.png">Full dashboard and event timeline</a></sub>
</p>

[![Terminal output from immunity status, antibody list and the Arena League policy comparison](docs/assets/screen-cli.png)](docs/assets/screen-cli.png)

| Task | Features and guides |
|---|---|
| Investigate incidents and review rules | [Incident history](docs/README.md#operations) · [Defense knowledge graph](docs/knowledge.md) · [Rule scope and retirement](docs/rules.md#lifecycle) · [Protect workflows](docs/cli.md#keep) |
| Work with existing security tools | [Missed detections](docs/gaps.md) · [Source review and supplemental alerts](docs/adapt.md) · [Persistent activity](docs/persistence.md) |
| Train between incidents | [Attack variations](docs/rules.md#the-drill) · [Isolated exercises](docs/arena.md) · [Learn from past failures](docs/dreaming.md) |
| Respond to vulnerabilities | [Advisory monitoring](docs/watch.md) · [Virtual patches](docs/virtual-patching.md) · [Test updates](docs/response.md) · [Recovery](docs/recovery.md) |
| Manage policies across sites | [Independent checks and signatures](docs/enterprise.md) · [Pilot rollouts](docs/cli-control.md) · [Fleet sharing](docs/fleet.md) |

## AI connections

Defender supports CLI clients, local inference servers and remote APIs. Use the service account and home selected above. Skip `ai setup` if you already configured a profile.

```sh
immunity --home "$HOME/.immunity-site" ai catalog
immunity --home "$HOME/.immunity-site" ai setup
immunity --home "$HOME/.immunity-site" ai status
```

| Route | Mode and supported tools |
|---|---|
| **CLI** | `routed` · Codex, Claude Code, Gemini CLI, Antigravity (`agy`) |
| **Local** | `local` · Ollama, LM Studio, vLLM, llama.cpp, LocalAI, MLX |
| **API** | `routed` · OpenAI, Anthropic, Google, Azure, Vertex AI, Bedrock, LiteLLM or a custom endpoint |

Codex, Gemini and `agy` use the service account’s CLI login. Register a dedicated key for Claude Code automation. The default environment variable is `IMMUNITY_CLAUDE_CLI_API_KEY`. Use numeric loopback addresses for local servers and explicit credential references for remote APIs.

Choose role group 5 for events, advisory analysis and research. Grant notification (`notify`), proposal (`propose`) and containment (`contain`) permissions separately. Restart the worker after saving the limits. Replace `PROFILE` with a configured profile ID. A live test can incur charges.

```sh
immunity --home "$HOME/.immunity-site" ai test PROFILE
immunity --home "$HOME/.immunity-site" ai usage --days 7
```

The [Claude Code hook](docs/deployment.md#claude-code) checks an agent's tool calls. The Claude CLI profile lets Defender consult a model. You can enable either independently.

[CLI, local and API setup commands](docs/README.md#scripted-setup) · [AI Gateway](docs/ai-gateway.md) · [Profile options](docs/cli.md#ai-add) · [Provider catalog](src/dynamic_immunity/defender/catalog.py)

## People in the loop

Review the request and evidence in the dashboard, CLI or messenger. Decide channel-restricted requests in the designated channel.

1. Create a bot for [Slack](docs/channels.md#slack), [Discord](docs/channels.md#discord) or [Telegram](docs/channels.md#telegram). Give the worker access to the corresponding `IMMUNITY_SLACK_TOKEN`, `IMMUNITY_DISCORD_TOKEN` or `IMMUNITY_TELEGRAM_TOKEN` environment variable.
2. Merge the channels you use into `~/.immunity-site/config.json`. Replace the placeholders with platform IDs. Use `"approvers": []` for notifications only.
3. Restart the worker. A running `protect` with its worker enabled is sufficient. Check pending requests with `immunity --home "$HOME/.immunity-site" approvals list`.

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

The dashboard and terminal show isolated 0.1.0 fixtures. The Defender and Claude Code captures illustrate earlier live model sessions. Select an image for full resolution.

## Architecture

The local engine checks requests and tool calls before they run. AI Defender reviews incidents in the background, so live checks never wait for a model response.

[![Local decisions, Defender, CLI and API model connections, human review through chat or dashboard, and isolated experiments](docs/assets/architecture.svg)](docs/assets/architecture.svg)

[Full diagram](docs/assets/architecture.svg) · [Runtime](docs/assets/runtime.svg) · [AI Gateway](docs/assets/ai-gateway.svg) · [Enterprise rollout](docs/assets/enterprise.svg) · [Source map](docs/architecture.md)

### Rules and policy releases

- **Web and agent rules.** The local engine tracks risk per client or session. Defender can contain a client temporarily while a proposed rule goes through [replay and observation](docs/rules.md#lifecycle). A conflict with legitimate traffic can narrow the rule or cause its rejection.
- **Enterprise policies.** A site combines authenticated signals with an installed policy. [Independent validation, signed approval and a pilot](docs/enterprise.md) precede fleet rollout. A pass leaves the product's own permission checks in force.
- **Model access.** Local rules and the bundled learner work offline. The [AI Gateway](docs/ai-gateway.md) controls which models can receive incident data, propose rules or request containment. Model verification and research can incur charges.

### Continuous learning

[Drill](docs/rules.md#the-drill) replays variations of past incidents. [Arena League](docs/arena.md#adaptive-training-on-a-local-replica) compares a replica with the loaded policy and tests it on synthetic workflows. [Memory Dreaming](docs/dreaming.md) uses recurring failures and later outcomes to prioritize the next experiments.

With the optional [research role](docs/defender.md#model-authored-research), a model can propose changes to the learner (`learn`) and the procedure that chooses the next experiment (`revise`). The [evaluator](docs/architecture.md#learning-algorithms) checks new cases and retests earlier decisions. Each rule proposed by an accepted learner still goes through its own checks.

A service that was attacked also passes on [what it learned](docs/defender.md#by-itself). Its worker makes a case as soon as the attack was investigated. One guard improves a guide from the cases. Your other services write rules with it before anybody attacks them, and read it when they investigate an attack of their own.

## Evaluation

[HTTP performance](docs/performance.md) · [WAF and CRS](benchmarks/external/WAF.md) · [AgentDojo](benchmarks/external/DISCOVERY.md) · [Enterprise tests](docs/enterprise.md#evidence-and-limits) · [Offline review studies](docs/README.md#evaluation-and-research)

[Tests on external data (Korean)](docs/hyperagents.ko.md#실제-모델과-두-시간-구간의-비교) track new detections, previously detected attacks that get through, and false alarms. Whether successive changes to the learning method consistently improve protection in unfamiliar environments remains an open question. [Research references and product tests](docs/research-evidence.md)

## Security and privacy

- Protect `~/.immunity-site/`. Observation mode can retain request excerpts, normal traffic samples and tool arguments. Review [storage and model access](docs/safety.md) before enabling external providers.
- The proxy and middleware inspect at most the first 64 KiB of a body. The authorization endpoint sees metadata only. Check [inspection limits](docs/deployment.md#what-is-read-of-a-body) and [overload behavior](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge) before deployment.
- Report vulnerabilities through the [private disclosure process](SECURITY.md). See the [threat model](docs/threat-model.md) for coverage and exclusions.

## Contributing

See the [contribution guide](CONTRIBUTING.md) for local tests and rule review, the [code map](docs/internals.md) for implementation details and [GitHub Issues](https://github.com/dkssudgo112/dynamic-immunity/issues) for bug reports and feature requests.

## License

[Apache License 2.0](LICENSE) · [Third-party notices](NOTICE) · Optional [Linux driver](drivers/linux/README.md) under [GPL-2.0-only](drivers/linux/COPYING)
