<p align="center">
  <img src="docs/assets/hero.svg" alt="Dynamic Immunity. Attacks now move at AI speed. Your defense has to move too." width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-3fb950"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-39c5cf">
  <img alt="Windows, Linux, macOS" src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-8b98a5">
  <img alt="Python core uses the standard library" src="https://img.shields.io/badge/python%20core-stdlib-8b98a5">
  <img alt="Request path: Python or Rust" src="https://img.shields.io/badge/request%20path-Python%20%C2%B7%20Rust-8b98a5">
  <img alt="Version, as pyproject.toml gives it" src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fdkssudgo112%2Fdynamic-immunity%2Fmain%2Fpyproject.toml&amp;query=%24.project.version&amp;label=version&amp;color=d29922">
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release-d29922">
</p>

<p align="center"><b>English</b> · <a href="README.ko.md">한국어</a></p>

# Dynamic Immunity

**Dynamic Immunity is an open-source runtime defense engine for web services, AI agents, and enterprise systems.** It learns from incidents and tests new defenses even when there is no live attack.

Local guards check requests, tool calls, and connected business operations before they run. In the background, Defender compares incidents with normal work to improve the rules. With a research model connected, it can also **write and evaluate new versions of the learning algorithm itself**.

[Architecture](#how-it-works) · [Quick start](#quick-start) · [Self-improvement](#self-improvement) · [Integrations](#what-it-protects-and-how-you-attach-it) · [Updates](#advisories-updates-and-patches) · [Results](#results)

## How it works

<p align="center">
  <a href="docs/assets/architecture.svg"><img src="docs/assets/architecture.svg" alt="Web, MCP, database, VDI, Git, and CI checks supply evidence. Web and agent rules return through replay and observation. Enterprise policies require independent validation, signing, and a pilot. Isolated trials evaluate new learners. Updates require separate approval." width="100%"></a>
</p>
<p align="center"><sub><a href="docs/assets/architecture.svg">Full size</a> · <a href="docs/architecture.md">Architecture guide</a> · <a href="docs/architecture.md#interactive-diagrams">Code references and Archify sources</a></sub></p>

- **During an incident**, local guards apply the current policy immediately. At a [connected enterprise site](docs/enterprise.md), signals from identity, VDI, and host systems can trigger a temporary pause on one account’s database exports while other people keep working.
- **Between attacks**, the worker replays past incidents and looks for gaps in [Arena](docs/arena.md). New rules must pass checks against normal workflows. Recorded failures and false positives help guide the next experiment.
- **When a security advisory arrives**, the worker checks registered software and versions and [notifies the operator](#people-in-the-loop). An update can run only when a registered operation matches the approved request.

<details>
<summary>Follow a web request or an AI tool call through the local engine</summary>

The local engine keeps using its active rules while the background worker waits for a model response or tests a candidate.

<p align="center">
  <a href="docs/assets/runtime.svg"><img src="docs/assets/runtime.svg" alt="The local engine checks requests and tool calls. The defender proposes rules from cases and experiments. Replay and observation determine which rules return to the engine." width="100%"></a>
</p>
<p align="center"><sub>The Python guard decides at the top. The lower path tests candidate rules before they can affect future requests.</sub></p>

- **Local engine.** Checks each request or tool call before execution and tracks risk by client or session through `normal → watch → quarantine → blocked`. Servers can use the Python engine or the optional [Rust edge](docs/edge.md).
- **AI defender.** Reviews the history behind an incident, can temporarily quarantine a client and proposes rules. The built-in rules and local learner also work with no model connected.

[Defender jobs](docs/defender.md) · [Sharing policies across servers](docs/fleet.md)

</details>

## Quick start

> [!WARNING]
> **Pre-release.** The default mode is `enforce`. Start with the isolated demo or use `observe` on a test system you manage. Read [status and limits](#status-and-limits) before deployment.

Use Python 3.10 or later. Both exercises run locally without API keys or a production service. In Windows PowerShell, replace the activation line with `.\.venv\Scripts\Activate.ps1`.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git
cd dynamic-immunity
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .

immunity demo all
immunity arena --surface enterprise --seed 1
immunity arena --surface league --seed 1
```

**Watch two people use the same export feature.** In the notes demo, the app initially accepts both requests. The defender compares repeated bulk exports with ordinary use, proposes a rule and observes its matches. Once the rule is active, it also catches the same bulk operation from a new address.

| Action in the notes app | Before learning | After observation |
|---|---:|---:|
| Export only your own notes | Allowed · 200 | Allowed · 200 |
| Export every user's notes | Allowed · 200 | **Blocked · 403** |

`immunity demo all` uses a local app, the real guard, scripted model responses and a shortened observation period. It also demonstrates tool calls and update approval. The enterprise Arena command evaluates 288 synthetic incident and normal workflows without changing live policy.

<p align="center">
  <img src="docs/assets/screen-live-defender.png" alt="Screen capture of 'immunity demo server --live': a decoy hit, an attack the rules did not know, the AI defender (the claude CLI) writing a rule and blocking the client, the rule being promoted and then shared with a second site." width="92%">
</p>
<p align="center"><sub>A separate run of <code>immunity demo server --live</code> with the Claude CLI. Here the model reviewed the incident and wrote the rule. The default demo above makes no model calls.</sub></p>

### Connect AI

Local checks and the bundled learner work without a model. To connect a model, run `immunity init --mode observe --ai` in a new directory or `immunity ai setup` in an existing installation. Choose a model, set permissions and budgets by role, then test with a random string. The optional test makes a real request and may incur charges.

[Model setup and permissions](docs/ai-gateway.md) · [Live connection tests](benchmarks/results/ai-gateway-live.json) · [Local gateway tests](benchmarks/results/ai-gateway-lab.json)

## Self-improvement

The project calls a learned rule an **antibody**. It evaluates both the rules and the algorithms that produce them.

| What changes | How it improves | What has to pass |
|---|---|---|
| A defense rule | Find conditions that distinguish incidents from routine work. | Replay recorded incidents and test workflows that must keep working. |
| [Workflow representation `encode`](benchmarks/external/REASONING.md) | A research model requests evidence and writes code that maps the sequence and timing of actions to business phases. | Check the frozen forecast on later cases. Approval enables advisory predictions only. |
| [Historical incident review](benchmarks/external/REASONING.md#incident-association) | Connect signed signals from independent systems over 14 days. Learn from local review decisions. | Require a shared authenticated identity. The five-minute enforcement window stays intact. |
| [False positive correction](benchmarks/external/REASONING.md#correcting-false-positives) | Derive a change to the active web model from confirmed mistakes. | Replay prior cohorts, preserve every earlier detection and recover new normal work before approval. |
| [Request grammar and normal behavior](benchmarks/external/WEB.md) | A model writes an encoding and score. A local learner fits the grammar and history of one service. | Compare on separate data, then require independent site validation and explicit approval. |
| [Detection features `extract`](benchmarks/external/DISCOVERY.md) | A model writes functions that recognize textual relationships and link an untrusted result to a later action. | Freeze the candidates after two development rounds. Check gains and lost work on separate data before review. |
| A product adapter `adapt` | Learn how a product encodes each operation. An optional model can write a new decoder when the format changes. | Verify the account, time, operation and decision on independent cases. Require approval and a healthy pilot before rollout. |
| The learner `learn` | A model can write a new program that infers conditions from examples. | Compare it with the incumbent on identical tasks in a bounded interpreter. Check the winner on a separate evaluation set. |
| The research procedure `revise` | Use past results to select a parent program and direct the next experiment. | Judge a procedure by the performance of the learner it produces in a later generation. |
| [Parallel research and resource allocation](benchmarks/external/OBSERVATIONS.md) | A model frames a problem, writes measurement tools, designs sampling methods and proposes how to spend a bounded experiment budget. | Compare research strategies across plans. Independently replay the selected sensor and require human approval for advisory scores. |
| [Research hypotheses](docs/hypotheses.md) | A model proposes a mechanism and a measurable improvement based on earlier failures. | Freeze the prediction with the programs and retest at seven checkpoints through day 365. Track operator withdrawals separately. |

With Defender running, the default schedule tests defenses every six hours. [Arena](docs/arena.md) supplies isolated scenarios between incidents. To let a model write new code on that schedule, [assign the `research` role](docs/defender.md#model-authored-research). These calls can incur charges.

The [daily arena](docs/arena.md#adaptive-training-on-a-local-replica) copies the loaded decision rules and checks its decisions against operator examples and recent records. The red team varies workflows that exposed gaps. Training carries verified improvements and open problems into the next session. Multiple model authors are optional.

<p align="center">
  <a href="docs/assets/evolution.svg"><img src="docs/assets/evolution.svg" alt="The research model proposes code. Two evaluations and a regression test decide which learner will propose future rules. Each rule goes through replay and observation." width="100%"></a>
</p>
<p align="center"><sub>Past results guide the next experiment. The selected learner proposes rules for separate review.</sub></p>

**What would disqualify a faster learner?** If it misses a case the current learner caught on the replay set, it fails even if its overall score improves. The [evaluation code](src/dynamic_immunity/immune/hyper.py) also checks previously preserved workflows and synthetic enterprise scenarios. Synthetic results alone cannot activate a production rule.

**[Memory dreaming](docs/dreaming.md)** compares recurring failures with later evidence across days. The worker can bring a previously successful method back for a fresh comparison, even after its detailed experiment log expires. A recommendation can change what the worker tests next. Every release still requires its own checks.

### The immune cycle

A rule that catches a recorded incident can still interfere with legitimate work. The engine can narrow its scope or reject it. Operators can share eligible rules as vaccine packs. The receiving site replays them against its own evidence before adoption. [Rule lifecycle](docs/rules.md#lifecycle)

| What to inspect | Command |
|---|---|
| Candidate rules without publishing them | `immunity evolve --preview` |
| Learner code and selection history | `immunity evolve --lineage` |
| Predictions, failures, missed checks and field outcomes | `immunity hypotheses` · `immunity hypotheses --show ID` |
| Site web models, approvals and research | `immunity web-profile` · `immunity web-profile --show ID` |
| [Authenticated account history and workflow changes](benchmarks/external/ADAPTATION.md) | `immunity web-users` · `immunity web-users --show REF` |
| [Workflow forecasts and historical incident review](benchmarks/external/REASONING.md) | `immunity workflow` · `immunity workflow --metrics TENANT` · `immunity control timelines` |
| [Research sources, experiments and GUIDE results](benchmarks/external/OBSERVATIONS.md) | `immunity research-library` · `immunity observer` · `immunity observer --brief` |
| New feature programs, measurements and local approvals | `immunity signals` · `immunity signals --show ID` · `immunity signals --review ID` |
| Potential conflicts with [registered normal requests](docs/deployment.md#requests-that-must-keep-working) | `immunity check-normal` |
| Thirty days of outcomes split by source | `immunity outcomes --days 30 --daily` |
| [Collection checkpoints and research history](docs/memory.md) | `immunity memory` · `immunity memory --kind experiment` |
| Recurring problems, retained methods and monthly trends | `immunity dream` · `immunity dream --months` |

`check-normal` needs both an ordinary request registered with `immunity keep add` and a learned HTTP deny rule that is active or under observation. On a fresh installation, use the demo to see how validation works.

## Screens

Run `immunity demo dashboard` to explore incidents and pending approvals in a temporary environment. Select a screenshot to view it at full size.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard-full.png" alt="Dashboard: immune strength, clients by stage, a pending approval, an incident with the AI defender's verdict and timeline, learned rules, recent activity."></a>
      <p align="center"><sub><b>Dashboard.</b> One incident per client, with the defender's verdict, what it did, and the requests that led there. <code>immunity dashboard</code></sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screen-claude-code-hook.png"><img src="docs/assets/screen-claude-code-hook.png" alt="A real Claude Code session with the hook installed: an ordinary command runs, a download piped into a shell is blocked, an attempt to delete the guard's directory is blocked and the session is quarantined."></a>
      <p align="center"><sub><b>Claude Code, guarded.</b> A real session with the hook installed (prompts shortened). Ordinary work runs; the dangerous calls never start.</sub></p>
      <a href="docs/assets/screen-cli.png"><img src="docs/assets/screen-cli.png" alt="Command line: immunity status, incidents, antibody list and approvals."></a>
      <p align="center"><sub><b>Command line.</b> <code>immunity status</code>, <code>incidents</code>, <code>antibody list</code>, <code>approvals</code></sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <a href="docs/assets/screen-incident.png"><img src="docs/assets/screen-incident.png" alt="immunity incidents <id>: verdict, summary, the defender's two actions, and the event timeline."></a>
      <p align="center"><sub><b>One incident, start to finish.</b> <code>immunity incidents &lt;id&gt;</code>: the model's summary, what it did, and the requests in order.</sub></p>
    </td>
  </tr>
</table>

## What it protects, and how you attach it

**Start with the operation you want to protect.** Logs let Defender investigate a past event. To stop an operation, connect a check before it runs. Ending an active session or isolating a host requires a separate integration with the product that controls it.

- **One product.** Run `immunity onboard` to select or generate an adapter from reviewed examples. Pair API requests with audit records to generate a client, collector, and pre-operation hooks. The defaults are local generation and observation. Check available hooks with `immunity onboard plugins`.
- **No built-in connector.** Run `immunity onboard skill . --agent codex` inside the application workspace. Choose `--agent claude` for Claude Code or `--agent agy` for Antigravity. The [immunity-connect skill](docs/connecting-products.md) guides the agent through writing a private integration and checking that fresh events arrive.
- **Multiple assets.** Supply an [inventory or audit directory](docs/inventory.md). Compare `observing` for fresh records with `recent_gate_checks` for healthy sites reporting recent operation checks. Inspect `checked_by_target` for the operations those checks covered. Use an [independent reference list](docs/connecting-products.md) to find missing systems and operations.

<details>
<summary>Choose an integration path and inspect local test results</summary>

| Starting point | How to connect | Evidence |
|---|---|---|
| Shared telemetry | Select [OpenTelemetry Collector pipelines](docs/telemetry.md) in `immunity onboard`. Enroll new services and track missing signals. | [nginx, Redis, Git](benchmarks/results/telemetry-lab.json) |
| Asset directory | Use `immunity onboard fleet-draft` with [NetBox, Ansible, ServiceNow, or a CMDB](docs/managed-assets.md) to prepare observation by role. | [SQLite](benchmarks/results/fleet-gate.json) |
| New devices | Check [signed membership and workload certificates](docs/managed-gates.md) before applying a site policy. Use `--prepare` to check examples before the HTTP listener opens. | [Git and SQLite](benchmarks/results/managed-gate.json) · [Jenkins and Gerrit](benchmarks/results/managed-vendor.json) |
| Management APIs | [Enroll assets from a shared feed](docs/catalogs.md). Kubernetes admission can check Pod creation and updates in an approved namespace. | [Kubernetes](benchmarks/results/kubernetes-lab.json) |
| Outbound-only sites | [Receive authenticated events](docs/ingress.md) over mutual TLS or check new TCP connections with HAProxy. | [Two Redis servers](benchmarks/results/haproxy-model.json) |
| Existing logins | [Review and act on one approved session](docs/sessions.md). Azure Virtual Desktop has API fixture coverage only. | [Keycloak and a local app](benchmarks/results/session-lab.json) |

```bash
immunity --home .immunity/observer onboard connect .immunity/systems.json --interval 10
# In another terminal
immunity --home .immunity/observer onboard connections --history
```

For model-assisted adapter generation, assign `adapter` in the [AI gateway](docs/ai-gateway.md) and select `--provider defender` in the onboarding wizard. Give a separate reviewer the `adapter_review` role and select it with `--reviewer PROFILE`. Use `immunity onboard providers` to inspect available authors.

[Generate a client](docs/onboarding.md#generate-a-product-client) · [Approval and rollout](docs/onboarding.md#approve-and-roll-out) · [Operator skill](.agents/skills/immunity-onboard/SKILL.md) · [Custom protocols and Linux monitoring](docs/extensions.md) · [Coverage and limits in Korean](docs/coverage.ko.md)

</details>

| System | Integration | What it can do |
|---|---|---|
| Web services and APIs | [Reverse proxy, nginx, WSGI or ASGI](docs/deployment.md#servers) | Check requests before forwarding. The nginx `auth_request` path cannot inspect the body. |
| Claude Code and MCP | [Tool hooks and MCP proxy](docs/deployment.md#ai-agents) | Use session context to ask or deny. Hold changed tool definitions for review. |
| Databases | [PostgreSQL and MySQL](docs/databases.md) · [Direct clients](docs/database-views.md) · [SQLite](docs/enterprise.md) | Use onboarding option 8 for discovery and 9 for account-specific views. Native and JDBC clients can read and update approved columns. Integrated SQLAlchemy apps [recheck pending writes](benchmarks/results/database-lab.json) at commit. |
| Git, Gerrit and Jenkins | [Receive hooks and pre-operation checks](docs/enterprise.md#trust-and-integration-contract) | [Local product tests](docs/inventory-labs.md) rejected branch deletion in Git and Gerrit and an unapproved Jenkins deployment. Merges and permission changes require their own checks. |
| Remote desktops | [Apache Guacamole](docs/guacamole.md) | Option 11 enrolls PostgreSQL and MySQL directory entries. A dedicated broker checks access before connecting and again at tunnel handoff. [Live VNC trial](benchmarks/results/desktop-lab.json) |
| Services behind a gateway | [Envoy and managed directories](docs/mesh.md) | Option 12 checks HTTP requests and TCP connections by role. A [Kubernetes and Redis trial](benchmarks/results/mesh-lab.json) adds and removes routes on a running gateway. |
| Server-first and long-lived connections | [Continuous TCP checks and automatic client enrollment](docs/stream-access.md) | Option 13 publishes account-private sockets and withdraws existing sessions. [Two database clients](benchmarks/results/stream-agents.json) · [96 Redis connections](benchmarks/results/stream-redis.json) |
| Redis, Valkey, Memcached, PostgreSQL and MySQL | [Request and response checks](docs/stream-commands.md) · [Write protection](docs/write-protection.md) | Inspect dedicated accounts inside Redis and Valkey, review Lua effects, preflight cache mutations and check provisional SQL writes. [Native trials](benchmarks/results/stream-commands.json) |
| Windows client programs | [Logon-scoped named pipes](docs/windows-stream.md) | Option 13 supports native pipe clients. [Windows MySQL trial](benchmarks/results/windows-stream.json) checks selective revocation and directory recovery. |
| Missing or expired evidence | [Reference inventory and per-operation checks](docs/connecting-products.md) | Option 14 prepares an independent reference. Compare multiple observers and separate passive observation from verified operations. |
| VDI, IAM, PAM, hosts and networks | [Collectors and site nodes](docs/enterprise.md) | Link identity records and alerts from products such as Falco, Tetragon and Suricata using account, session and device evidence. |
| Windows, Linux and macOS | [Native audit readers and directory matching](docs/host-audit.md) | Enroll endpoints with individual certificates and a shared profile. Distinguish quiet inputs, missing agents, failed readers and coverage gaps. |
| Virtualization and cloud | [QEMU and libvirt](docs/virtualization.md) · [Other management APIs](docs/enterprise.md) | Choose option 10 for automatic VM enrollment on a Linux host. An [offline trial](benchmarks/results/virtualization-lab.json) checks suspend, snapshot, screenshot and definition removal per user and VM. |
| Backup and recovery | [Restic and Velero enrollment](docs/recovery.md) | Report missing or older snapshots and failed jobs. Verify Restic samples periodically. An approved, independently signed restore writes selected files to a fresh private directory. [Local restore trial](benchmarks/results/recovery-lab.json) |

### On a server

For a test app you control on `127.0.0.1:8000`, run these commands from a fresh test directory, then visit `http://127.0.0.1:8080`.

```bash
immunity init --mode observe --no-ai
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --engine python --no-defender --dashboard 9190
```

Review decisions on the [local dashboard](http://127.0.0.1:9190). The example disables the background worker with `--no-defender`. At startup the proxy sends GET requests to the upstream to check whether its decoy paths overlap real routes.

`observe` records engine decisions without enforcing them. The proxy's protocol checks and independently operated enterprise nodes have their own behavior. [Deployment guide](docs/deployment.md#servers)

### Optional local WAF

The proxy works independently. With an existing WAF, use `immunity waf compare review.jsonl --recorded` to evaluate both decisions on the same records. To observe a local Coraza + CRS worker from an initialized home, use the commands below. Only this optional build requires Go 1.25.6 or later and a rules download.

```sh
immunity waf install
immunity waf status
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --waf-shadow
```

Both Rust Edge and Python can queue local observations. Read the [data handling and queue limits](docs/waf.md) before enabling this, as headers and bodies can contain credentials. DI retains the enforcement decision.

### On an AI agent

<p align="center">
  <img src="docs/assets/demo-agent.svg" alt="Output of 'immunity demo agent': ordinary work runs, a web page with hidden instructions is flagged, an upload of a secret file is denied, a changed tool definition is held." width="92%">
</p>
<p align="center"><sub><code>immunity demo agent</code> replays tool calls through the real Claude Code hook and MCP guard.</sub></p>

When a session has read untrusted content and accessed sensitive data, an outbound call can require confirmation. The Claude Code hook preserves existing permission prompts. The MCP proxy can hold a tool whose approved definition has changed until someone reviews it. [Install the hook or proxy](docs/deployment.md#ai-agents)

### Across enterprise systems

Suppose the same account produces a VDI risk signal, an unusual network connection and a host alert within five minutes. Given past incidents and routine maintenance cases labelled by a reviewer, the learner can propose that combination as a new condition. Once the policy is validated, approved and installed, a repeat can **temporarily veto that account's exports** while other users proceed to the database's normal permission checks.

<p align="center">
  <a href="docs/assets/enterprise.svg"><img src="docs/assets/enterprise.svg" alt="Collectors send separate feeds to the central worker and the site. After review and a pilot, the local engine uses the signed policy to check product operations." width="100%"></a>
</p>
<p align="center"><sub>From the collector at the top, follow the left branch to see how a policy is approved and the right branch to see how a site enforces it.</sub></p>

Collectors authenticate evidence separately for the central worker and each site. If the central service is offline, a site can still apply its last verified policy to new evidence from its own feed. Configured local health checks can roll back a release if service degrades.

Enterprise `immunity control` is off by default. [Integration contract](docs/enterprise.md#trust-and-integration-contract) · [Deployment and recovery guide in Korean](docs/enterprise.ko.md)

## Advisories, updates and patches

The worker checks registered dependencies and software bills of materials (SBOMs) against OSV. It can flag malicious packages even if no fixed version exists. Optional sources include nginx advisories and the CISA Known Exploited Vulnerabilities catalog. An inventory match alone cannot establish that a system was compromised.

<p align="center">
  <img src="docs/assets/demo-cve.svg" alt="Output of 'immunity demo cve': an advisory arrives, the defender writes a temporary rule, the upgrade waits for a person's approval and then runs." width="92%">
</p>
<p align="center"><sub>The <code>immunity demo cve</code> exercise tests a temporary rule and waits for approval to update. It uses scripted model responses.</sub></p>

An update can run only if the operation was registered by the operator and still matches what a person approved. Operators can configure verification and recovery commands. Code patches are drafted and tested in a separate working copy and require approval to merge.

[Update configuration](docs/deployment.md#security-updates) · [Supply-chain response](docs/deployment.md#supply-chain-response) · [Code fixes](docs/deployment.md#code-fixes)

## People in the loop

<p align="center">
  <img src="docs/assets/dashboard.png" alt="Screen capture of the local dashboard: immune strength, clients by stage, a pending approval, an incident with the AI defender's verdict and the event timeline." width="92%">
</p>
<p align="center"><sub>The local dashboard shows an update awaiting approval at the top right.</sub></p>

Designated reviewers can ask questions, compare evidence, or request another experiment before deciding in Slack, Discord, Telegram or the dashboard. For example, reply `research What happens without device evidence?` to an observation model request. The worker reruns the comparison on development data. The candidate and deadline stay fixed.

Telegram and the dashboard provide buttons by default. Slack and Discord support replies and reactions, with optional signed button callbacks. Webhooks only notify. Enterprise policy releases also require an independent signature. [Set up notifications, follow-ups and approvals](docs/channels.md)

## Results

[Delayed feedback experiments](benchmarks/external/FEEDBACK.md) compare six model generations with eight controls. Try `immunity review-cycle` to track the same reviewed sample over 7, 30 and 90 days. The strongest authored classifier missed more positive cases on both external tasks. Profiles remain advisory.

Compare incident review orders offline with `immunity incident-review`. In [400 withheld GUIDE queues](benchmarks/external/PRIORITY.md), the overlap with expert top-ten lists rose from 2,302 to 2,637 out of 4,000. Confirmed threats among those selections fell from 1,002 to 989. The original list stays visible, and no alert or policy changes.

In the [fixed-workload study](benchmarks/external/QUEUE.md), the original combination selected 103 marked windows in 1,760 reviews. The sixth generation selected 140, gaining 84 and losing 47. Detection fell from 9 to 7 hits in the separate lab. Use `immunity flow-review --queue` for offline comparison. This does not change network enforcement.

In a [four-corpus transfer study](benchmarks/external/CONTEXT.md), six further model turns added one true and 792 false alerts over the previous combination. The method remains an offline comparison. Use `immunity flow-review --journal` to measure first hits across rotated files and collect delayed judgements without changing policy.

The [network study](benchmarks/external/NETWORK.md) compares six generations on later CTU-13 captures. The forest with AI additions flagged 30 of 824 marked source windows, up from 1 for the original forest and 9 with a relaxed threshold. Gains stalled after generation two. There were 161 further flags with no reliable label. `immunity flow-review` compares these methods offline on pseudonymous local flow records and optional independent labels. It cannot block traffic.

In a [five-stream daily review](benchmarks/external/workday/README.md), the model-written ranking reached 42 of 52 and 45 of 99 simulated incidents. The selected control reached 33 and 17. Gains stalled after one generation and the trial displaced prior hits. `immunity workday-review` compares them offline with optional private history and a weekly review budget.

The [login relationship study](benchmarks/external/relations/README.md) found no sustained gain across five usable model generations. The existing account score recovered 20 of 129 marked account-windows, the new contact score 13 and the selected AI proposal none. Use `immunity access-review --compare-relations` to compare the exploratory scores on timed summaries offline.

Compare how to spend 30 daily reviews with [adaptive eight-hour budgets](benchmarks/external/capacity/README.md). The development-selected allocation recovered 17 of 129 marked account-shifts against 20 for fixed quotas. `immunity access-review --compare-budget` keeps the original ordering visible and accepts separate exercise marks.

[Paired WAF measurements](benchmarks/external/WAF.md) cover 815,660 HTTP requests. A [58-day enterprise access study](benchmarks/external/AUTH.md) found that six model turns did not beat a simple statistical control. The local `immunity access-review` command uses that control for offline prioritization. The dashboard separately records human case judgements and checks proposed denial rules against confirmed normal activity.

[Ten live model turns across two tasks](benchmarks/external/PROSPECTIVE.md) produced gains on some HTTP panels. Alert triage did not improve consistently across organizations. The optional `extension` profile adds the new scoring term alone. The `guarded` profile calibrates both terms. Both require local validation and approval. Run `immunity observer --field-report` to compare earlier human judgements with recorded predictions without changing policy.

### Site-specific web learning

[Cross-service evaluation](benchmarks/external/ADAPTATION.md) found 63 additional clean hits when applying a transferred dictionary directly to ECML. Calibration on clean site traffic added 167 detections with no new clean hits. A higher-recall model added 3,315 detections but failed local approval with one additional clean hit. A model fitted to prior labels on SR-BH added 7,505 detections and 29 clean hits. It also failed the gate.

Defender can retrain from an operator-controlled release directory and replay previous verification sets while the incumbent stays live. A [120-day simulation](benchmarks/results/adaptation/behavior.json) exercises account drift, regression rejection, approval and rollback.

In the [web study](benchmarks/external/WEB.md), GPT-5.4 wrote input encodings and scoring expressions. We compared each approach to the same policy on the same records. The methods are alternatives.

| Approach and evaluation | Previous → with the additional check | Clean requests blocked |
|---|---:|---:|
| Closed route schemas · 25,065 CSIC anomalies | 4,132 → 15,644 | Unchanged at 0 / 36,000 |
| Value grammar · 55,491 open-appsec positive labels | 39,711 → 46,584 | Unchanged at 340 / 64,701 |

After observing 321 additional clean hits on SR-BH, we removed path patterns. The remaining value patterns added no clean hits on 520,362 additional controls. History added 310 detections and 190 clean hits on SR-BH, above the allowed cost. **The defaults are unchanged.** [Local verification and approval](benchmarks/external/WEB.md#local-verification-before-approval) are required.

### Earlier studies and defaults

[The first study](benchmarks/external/TRANSFER.md) selected 24 HTTP checks and four MCP signals. In the [next study](benchmarks/external/DISCOVERY.md), a model **wrote the detectors themselves**. Four of 25 compiled programs reached independent evaluation. One passed. It asks for confirmation when instructions in untrusted output and a later publishing action share a reference. The HTTP defaults stayed unchanged.

| Evaluation | Before → after the respective study | Impact on legitimate work |
|---|---|---|
| ECML/PKDD · 15,110 attacks | Blocked 3,571 → 4,983 | Blocked 9 → 15 of 10,502 normal requests |
| open-appsec · 73,924 malicious requests | Blocked 11,788 → 52,883 | Blocked 343 → 365 of 65,167 separate clean samples |
| AgentDojo · 5,032 injected traces across eight models outside development | Successful injections 865 → 687 | Clean task completions stayed at 452/776. Under injection they fell from 2,022 to 1,926. |

The AgentDojo row measures the new feature on top of the existing `linked` policy. It replays `important_instructions` on a shared task set until the first refusal. Three of four additional injection types showed no further gain. [Per-model scores and limitations](benchmarks/external/DISCOVERY.md)

On the 4,029 CRS rule-match cases the built-in guard blocked 918 and Coraza with CRS blocked 2,792. Keep a dedicated WAF in place. [Methods, original runs and limitations](benchmarks/external/README.md)

The [enterprise Arena](benchmarks/results/enterprise.json) ran **5,760 synthetic workflows** across 20 seeds and six scenario families.

| Outcome | Result |
|---|---:|
| Incidents detected | 2,160 / 2,880 · 75.00% |
| Incidents with at least one subsequent action stopped | 2,007 / 2,880 · 69.69% |
| Ordinary workflows interrupted | 0 / 2,880 |

Missing signals or mismatched identities accounted for 720 missed cases. In 153 more, detection came too late to intervene. Training and evaluation shared the same scenario families. These results cannot predict incident coverage or false positives in a real deployment.

Separate local tests exercised nginx, Git receive hooks, SQLite, OPA, agent hooks and MCP. On macOS arm64, 10,000 warm in-process site checks took **27.71 µs at the median** and **31.04 µs at p95**. This excludes sensor delivery, HTTP and vendor action time. [Measurement details and limits](docs/enterprise.md#evidence-and-limits)

In a separate [synthetic product upgrade](benchmarks/results/onboarding-upgrade.json), an OpenAI model rewrote the adapter for a new batch export code. The new adapter and policy classified **84 of 84** cases correctly, up from **56 of 84**. Run `python scripts/onboard_lab.py --schema-change` to exercise the same workflow with local generation and temporary keys. [Method and limits](docs/onboarding.md)

In a [Codex and Claude Code run](benchmarks/results/onboarding-cli.json), the generated client delivered one authorized export and stopped three requests before dispatch to a local product API. A [separate learner comparison](benchmarks/results/agent-cli-lineage.json) preserved the same classifications across 30 synthetic evaluation sets with 38.3% fewer interpreter steps. HTTP latency needs a separate measurement.

The current learner rechecks prior decisions before accepting a replacement. On 32 synthetic sets, [the new version](benchmarks/results/retention-after.json) kept the same decisions with 61.4% fewer interpreter steps than [the previous release](benchmarks/results/retention-before.json). A separate sparse-data trial with 12 normal examples showed both fewer false positives and fewer detections.

<details>
<summary>Reproduce the signed rollout, rollback and benchmark</summary>

Run from the repository root with OpenSSH supporting Ed25519 signatures. The lab creates temporary stores and keys for five roles and observes the pilot for 31 real seconds before verifying deployment and rollback.

```bash
python scripts/enterprise_lab.py
python benchmarks/enterprise.py --seeds 20 --calls 10000
```

[Integration tests](tests/test_control.py) · [HTTP performance](docs/performance.md) · [Learning under poisoning](docs/evaluation.md) · [Loopback service measurements](benchmarks/results/loopback-service.json)

</details>

## Status and limits

- **Visibility depends on integration.** Audit logs cannot undo an operation. The built-in host monitor reads logs and watches canary files. Kernel enforcement needs a separate product.
- **HTTP inspection is bounded.** The proxy and middleware inspect up to the first 64 KiB of a body. Compressed data and large uploads can limit coverage. Under load the Python engine can pass requests that exceed its wait budget by default. [Performance and limits](docs/performance.md)
- **Keep `.immunity/` private.** The local store can contain request excerpts and tool calls. Connected models can receive incident context. OSV lookups send package names and versions. [Storage and external data flows](docs/safety.md#what-is-stored)
- **Verify your own deployment.** Test product adapters, channel permissions and normal workflows with the versions and identities you intend to use.

## Documentation

| Topic | Guides |
|---|---|
| Deployment and operations | [Architecture](docs/architecture.md) · [Deployment](docs/deployment.md) · [Enterprise](docs/enterprise.md) · [Rust engine](docs/edge.md) · [Fleet](docs/fleet.md) |
| AI and research | [AI setup and gateway](docs/ai-gateway.md) · [Defender](docs/defender.md) · [Research harnesses](docs/evolution-research.ko.md) · [Search strategies](docs/strategy-search.ko.md) · [Hyperagents](docs/hyperagents.ko.md) (research notes in Korean) |
| Verification and safety | [Arena](docs/arena.md) · [Benchmarks](benchmarks/README.md) · [Threat model](docs/threat-model.md) · [Safety](docs/safety.md) |
| Project | [Code map](docs/internals.md) · [Prior art](docs/prior-art.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) |

Report vulnerabilities through the [private disclosure process](SECURITY.md). The application uses the [Apache License 2.0](LICENSE). The optional [Linux driver](drivers/linux/README.md) uses [GPL-2.0-only](drivers/linux/COPYING).
