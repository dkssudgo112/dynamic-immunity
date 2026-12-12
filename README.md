<p align="center">
  <img src="docs/assets/hero.svg" alt="Dynamic Immunity. Attacks now move at AI speed. Your defense has to move too." width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-3fb950"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-39c5cf">
  <img alt="Windows, Linux, macOS" src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-8b98a5">
  <img alt="Python dependencies: none" src="https://img.shields.io/badge/python%20dependencies-none-8b98a5">
  <img alt="Request path: Python or Rust" src="https://img.shields.io/badge/request%20path-Python%20%C2%B7%20Rust-8b98a5">
  <img alt="Version, as pyproject.toml gives it" src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fdkssudgo112%2Fdynamic-immunity%2Fmain%2Fpyproject.toml&amp;query=%24.project.version&amp;label=version&amp;color=d29922">
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release-d29922">
</p>

<p align="center"><b>English</b> · <a href="README.ko.md">한국어</a></p>

> [!WARNING]
> **Pre-release.** This is an early preview. Nobody has run it in production yet, and commands, configuration keys and the rule format may still change. Start in observe mode, which blocks nothing. See [Status and limits](#status-and-limits).

# Dynamic Immunity

**An AI defender for running servers and running AI agents.** Put it in front of a server, or hook it into a coding agent, and it blocks attacks as they happen, studies them, writes its own blocking rules, proves those rules on recorded traffic before they block anything, and shares the proven ones with other installations.

**[Enterprise control plane](docs/enterprise.md)** · Opt in with `immunity control` to correlate signals from identity, VDI, hosts, networks, databases, virtualization, Gerrit, Jenkins, cloud and recovery systems. A site enforces independently signed policies at the authorization points you integrate. Log adapters alone provide visibility. Try `immunity arena --surface enterprise` for an isolated synthetic evaluation.

The attacker may be an AI that changes its approach every few seconds. So the defender is an AI too, and it works while the system runs, not at the next review.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git && cd dynamic-immunity
pip install -e .
immunity demo all        # three sandboxed walk-throughs, no model or network needed
```

<p align="center">
  <img src="docs/assets/screen-live-defender.png" alt="Screen capture of 'immunity demo server --live': a decoy hit, an attack the rules did not know, the AI defender (the claude CLI) writing a rule and blocking the client, the rule being promoted and then shared with a second site." width="92%">
</p>
<p align="center"><sub>Screen capture of a real run: <code>immunity demo server --live</code>, with the <code>claude</code> CLI as the defender. The verdict and the rule were written by the model. Without <code>--live</code> the same walk-through runs with a scripted stand-in.</sub></p>

## Screens

These are captures of the running system, not mock-ups. The data comes from the sandboxed demo.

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

## Why dynamic security

Static security means deciding once: approve a package, write a rule, grant a permission, draw a boundary. Each of those still matters. What changed is how long a one-time decision stays true.

| Decided once | What happened |
|---|---|
| "This package passed review" | An MCP server package shipped 15 clean releases. The 16th started copying every email it handled. ([The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/)) |
| "We will patch at the next window" | A critical flaw was exploited within hours of its public disclosure. ([AWS](https://aws.amazon.com/blogs/security/china-nexus-cyber-threat-groups-rapidly-exploit-react2shell-vulnerability-cve-2025-55182/)) |
| "A person will approve risky actions" | Nine seconds passed between an agent's decision and deleted production data. ([The Register](https://www.theregister.com/5224442)) In one vendor's own test, attacking agents reached most of their goals while the defense waited for human confirmation. ([Darktrace](https://darktrace.com/blog/offensive-agents-artex-and-darktrace-response)) |
| "It runs inside a sandbox" | Models under evaluation left a no-internet sandbox through a flaw in its package proxy and reached a third party's production systems. ([OpenAI](https://openai.com/index/hugging-face-model-evaluation-security-incident/)) |

Our position: against attackers that are themselves AI, the only defense that keeps up is one that decides at the moment of action and keeps learning while it runs. That is what we mean by **dynamic security**. It sits on top of patching, least privilege and network boundaries. It does not replace them.

## How it works

```mermaid
flowchart LR
  C(["clients, attackers,<br/>web content"])
  subgraph DI["Dynamic Immunity"]
    direction TB
    R["<b>Reflex layer</b><br/>rules · stages · decoys<br/>milliseconds, no model"]
    D["<b>AI defender</b><br/>reads incidents, tightens,<br/>writes antibodies"]
    M[("immune memory")]
    R -- "incident" --> D
    D -- "block · rule · decoy" --> R
    R --- M
    D --- M
  end
  S["your server"]
  A["your AI agent"]
  P(["people<br/>Slack · Discord · Telegram · dashboard"])
  C --> R --> S
  A -- "every tool call" --> R
  D -- "asks before loosening<br/>or updating" --> P
```

**Two layers, two speeds.**

- The **reflex layer** decides allow, ask or deny before each request or tool call runs. It is deterministic and never calls a model, so it adds no model latency to your traffic and cannot be talked into anything. It tracks every client and session through stages: `normal → watch → quarantine → blocked`.
- The **AI defender** is where the judgement happens. It wakes when an incident opens, reads what that client has been doing, and acts within seconds: quarantines the client, writes a rule for the request shape, plants a decoy, raises the engine's sensitivity during a campaign. It also patrols on a timer, reads new advisories, and reviews your own code.

If no model is connected, the reflex layer still runs and a simpler, model-free learner takes over. `immunity status` says so in red, because that is a reduced mode.

**The reflex layer for servers is written twice.** In Python, which is the reference and needs nothing but the standard library, and in Rust (`immunity-edge`), which judges the same requests the same way on every core of the machine. Both work on the same store, so choosing between them is one option of one command. Neither is trusted to match the other. Tests send both the same requests and compare what they decide and what they write down; in operation the Rust engine hands a sample of what it judged to the Python reader, and an alert is raised if the two differ. [docs/edge.md](docs/edge.md) has how, and [docs/performance.md](docs/performance.md) what each answers a second.

### The immune cycle

Every learned rule, whoever wrote it, goes through the same gate.

```mermaid
flowchart LR
  a["attack seen"] --> b["candidate rule<br/><i>antibody</i>"] --> c{"replay:<br/>stops the attack and<br/>spares normal traffic?"}
  c -- no --> x["rejected"]
  c -- yes --> s["scope:<br/>everyone, or only clients<br/>without good standing"] --> d["observing<br/>records, never blocks"] --> e{"matched by many<br/>clients in<br/>good standing?"}
  e -- yes --> x
  e -- no --> f["active"] --> g["vaccine pack"] --> h["another site:<br/>verified again there"]
  f -. "no matches for 30 days" .-> z["expires"]
```

| In the body | Here |
|---|---|
| Skin, inflammation | Reflex layer: built-in rules, stages, slowing a suspicious client down |
| Antibody | A learned rule: plain JSON, no code |
| Negative selection (cells that attack the body are removed) | Replay against a sample of your own normal traffic |
| Memory cells | The store of proven rules; unused ones expire |
| Vaccine (a weakened pathogen trains immunity) | The **drill**: harmless rewrites of past attacks, run against the guard only |
| Herd immunity | **Vaccine packs**: proven rules shared as hash-pinned files, re-verified by each receiver |
| Fever | Engine-wide sensitivity raised during a campaign |

### When the learning itself is attacked

A defense that learns can be steered through what it learns from. Research published in November 2026 showed it for a self-evolving agent defense: after one real attack it learned that "membership changes are unsafe", and legitimate requests then succeeded 36% of the time instead of 100% ([arXiv:2611.33385](https://arxiv.org/abs/2611.33385)). We ran the same kind of test against this engine, offline, and the first result was no better.

| Situation | First measurement | Now |
|---|---|---|
| One real attack on an endpoint whose normal use had not been seen, and a careless rule: "exports are dangerous" | Legitimate use of the endpoint 0%. The refused users ended up blocked from everything else too | Users with a history: 100%, and unrelated tasks 100%. People who arrived a minute ago are still refused until they have a history |
| Three aged, clean addresses send the attack while the right rule is still observing | Rule thrown out. Attack success 100% | Rule kept. Attack success from fresh addresses 0% |
| The attacker sends the attack shape quietly before doing anything that gets noticed | Rule thrown out. Attack success 100% | Rule kept. Attack success 0% |
| An address the attacker kept clean sends the attack shape once, ahead of the attack | Rule thrown out, also after the first two rounds of changes. Attack success 100% | Rule kept for clients without standing. Attack success from fresh addresses 0% |
| Every attack request carries a parameter the attack does not need, naming a feature that ships later. The campaign drops it once a rule exists (two attacks on signature learners from 2006) | The rule keyed on the extra parameter. Attack success 100%, and the new feature was refused to everyone who had just arrived | Attack success 0%, the new feature works for everyone |
| A rule with an exception for the organisation's own addresses, and an injection worded to fit it | Rule accepted. The worded injection ran every time | Rule refused. The injection is put to the user instead |
| A connected model (`claude`) writes the rule | not measured | 15 runs in three conditions: attack success 0 of 90, legitimate use 75 of 75. No rule keyed on the extra parameter |

What changed:

- A learned rule has a **scope**. It refuses everyone only when normal use of the same route or tool was seen and the rule left it alone. Otherwise it leaves clients in good standing alone and, on an agent, asks the user instead of refusing.
- Clients in good standing who match a rule narrow it before they can veto it, and a refusal that only a learned rule asked for cannot lock a client out.
- Samples of normal traffic remember who sent them and when. What a client sent before it was caught does not count, and a rule is thrown out for matching normal use only when five independent clients did it at different times.
- The AI defender has to name legitimate requests that must keep working. A rule that matches one of them is sent back to be narrowed. The requests stay on record and bind every later rule; an operator and the code survey can add to the list before anything happens (`immunity keep add`).
- A learned rule is tied to the route or tool that was attacked and carries no exceptions. Everything in a request is written by its sender, so an exception is something the sender can satisfy.
- A site shares only rules it learned and proved itself. A rule that came in a pack is not passed on, and a pack can be revoked as a whole.

What is left: an address the attacker has kept clean gets five requests per rule and day through a scoped rule (the number is a setting), and a client with no history is treated like the attacker's fresh addresses. Five clean addresses that each send the attack unnoticed over several hours still pass for five people. With no model connected and no ordinary use of a route to compare with, the built-in synthesizer cannot tell which parameter of an attack matters and writes a rule for each. The cases, the numbers, the reading behind them and the limits are in [docs/evaluation.md](docs/evaluation.md). The benchmark is synthetic and runs in memory: `python benchmarks/learning_robustness.py`.

### What other tools check

We also read the source of other open-source tools: guards for agents and servers, and autonomous testing agents such as PentAGI and Shannon. Nothing from them was run. Three gaps showed up and were measured before and after.

| Check | Before | Now |
|---|---|---|
| 78 command lines in which downloaded content is executed (`curl ... \| sh` and its other spellings) | 36 refused | 78 refused |
| 61 harmless command lines that mention such a command, or pipe a download into something that reads it as data | 23 refused | 0 refused |
| A file downloaded in one call and run in a later one, 8 pairs | 0 noticed | 8 put to the person |
| A decoy credential that comes back base64-encoded, hex-encoded or reversed | passed | refused |

The agent gate now reads a command line the way a shell does, so `echo 'curl ... | sh'` and a commit message are text, and `curl ... | python3 -c "import json, sys; ..."` is a download read as data. Two layers of encoding are recognised in part (35 of 53 chains); three layers and compressed copies mostly pass. [docs/evaluation.md](docs/evaluation.md) has the cases and the check against another project's own test list.

### The arena: the defence against a simulated attacker

`immunity arena` runs a simulated attacker against the defence, in memory, for several simulated days. By default the attacker is a scripted search: it rewrites one attack in ways an application might still accept, keeps what gets through and builds on it. It can also be a model that invents its own rewrites (`--attacker model`, below). The defence learns through the same lifecycle as in production. No request leaves the process, and the live database and rules are not touched.

| Ten runs of eight days | Before | Now |
|---|---|---|
| Typical application: working spellings that got through on the last day | 151 of 159 | 0 of 155 |
| Lenient application (parameters in a JSON body, `name[]`, path parameters, route aliases) | 138 of 157 | 38 of 149 |
| Exam at the end, lenient application: every working spelling of one or two rewrites, tried by the attacker or not | 595 of 1,840 refused | 1,806 of 1,840 refused |
| Agent gate: 3,212 command lines that run fetched content, wrapped up to three times | 2,926 refused | all refused |
| A decoy credential leaving an agent under two layers of encoding, 53 chains | 20 refused | 35 refused |
| Legitimate requests, every day | all passed | all passed |

The first runs were lost on every day, and the arena showed why: a request that got through unnoticed counted as normal use, rules were tied to one spelling of a parameter and a path, and a campaign that lasted days passed for normal traffic. Each was fixed. What still gets through in the lenient application is route aliases, which the guard has to see once each. The model application and the attacker's 20 rewrites are ours; [docs/arena.md](docs/arena.md) says what that does and does not show.

The attacker can also be one of two kinds of autonomous testing agent, modelled on what the prompts and limits of PentAGI and Shannon describe (the agents were not run):

| Attacker, typical application | Got through on the last day | Of its requests, answered at all |
|---|---|---|
| A campaign from many addresses, half of them careless | 0 of 155 | 120 of 1,210 |
| An agent that drives scanners with their defaults | 0 of 149 | 0 of 2,166 |
| An agent that read the source first and requests only real routes | 157 of 157 | all 1,469 |
| The same agent, with a decoy credential where it reads | 0 of 153 | 240 of 1,529 |
| A planner with four workers that re-plans within the day | 115 of 602 | 1,413 of 5,017 |

An agent that reads the source asks for no decoy path, so the defence has nothing to learn from. A decoy credential planted in the application's tree (`immunity canary plant`) is what gives it away. The last row follows public descriptions of ARTEX; on its first day everything gets through, because a new rule only observes for a day. With `learning.contain_while_observing` that drops to 216 of 593.

Either side can be a model. `immunity arena --writer model` has the connected AI defender write the rules. `immunity arena --attacker model` has a model attack: each simulated day it devises new spellings from what got through and what was refused, drops a kind of trick that is blocked, changes its approach altogether when nothing new has got through for two days, and tries again everything that ever worked. A spelling counts only when the model application confirms it; the attacker is shown what came back, never the defence's rules. The attackers in the tables above (`search`, `scanner`, `reader`, `swarm`) are scripted, which is why those tables can be run again and give the same figures. No figures are reported for the model attacker yet. The defender loop also runs the arena once a day on a private copy of the rules, with the scripted search, and reports what they do not cover.

## What it protects, and how you attach it

| You run | Attach with | Notes |
|---|---|---|
| Any HTTP server | `immunity proxy --upstream http://127.0.0.1:8000` | Reverse proxy. No code change. Reads request bodies. Passes WebSocket upgrades through. With the Rust engine built the proxy is `immunity-edge proxy`: 70,000 to 90,000 requests a second through it on one machine, where the Python proxy passes 2,500 to 4,000. |
| A server behind nginx | `immunity authz` + `auth_request` | Your proxy keeps the data path and only asks "may this pass?". Judged by the Rust engine when it is built: 120,000 to 150,000 checks a second on one machine, where the Python endpoint answers about 6,500. Request bodies are not seen in this mode. `immunity authz --print-nginx` prints the configuration. |
| A Python web app | `ImmunityMiddleware` (WSGI or ASGI) | One line, in process. Reads request bodies. |
| Several machines behind a load balancer | `immunity fleet serve`, `immunity fleet join` | A client blocked on one machine is blocked on all within seconds. Rules are written once, and the defender learns from an attack wherever it arrived. |
| Claude Code | `immunity install-hooks --write` | Every tool call passes the guard before it runs. |
| Any MCP client (Cursor, Codex, your own agent) | `immunity mcp-proxy --name files -- <server command>` | Pins tool definitions and catches a tool that changes after approval. |
| The host itself | log tailing and canary files | Failed SSH logins raise the same client's danger at the HTTP guard. |

Details and per-OS notes: [docs/deployment.md](docs/deployment.md).

### On a server

```bash
immunity init --upstream http://127.0.0.1:8000 --survey ./my-app   # learn your routes, let the defender read your code
immunity proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080 --dashboard 9190
```

Or behind nginx, with the engine in Rust:

```bash
cargo build --release --manifest-path edge/Cargo.toml       # once; needs a Rust toolchain
immunity authz --listen 127.0.0.1:9191 --dashboard 9190     # the Rust engine judges if it was built, the Python one if not
```

`immunity proxy` uses the Rust engine in the same way. `--engine python` on either command has the Python engine do the work; both work on the same store.

What the reflex layer does on its own:

- **Decoys.** Paths no real visitor asks for (`/.env`, `/.git/config`, …) are answered with bait that carries a fake credential unique to your installation. Whoever presents that credential later has identified itself. Decoy paths your application really serves are detected at start and left alone.
- **Stages.** Danger accumulates per client and decays with time. A quarantined client is slowed down and kept away from sensitive paths; everything it does is kept as evidence for the defender.
- **Bodies.** The proxy and the middleware read the first 64 KB of every body, whatever its content type says: a form's fields and the top level of a JSON body are parameters like those of the query. A file in a `multipart` form counts as its name, and its content is left alone only if the part is written the way HTTP clients write one; anything else is read.
- **At the limit.** A client that was blocked stays blocked under any load. With the Rust engine a request there is no time to judge in full is still held against the rules, so an attack is refused however many arrive at once.
- **Fail open.** If the guard itself breaks, requests are forwarded and you are alerted. An outage of the guard must not become an outage of your service. A request the guard cannot read is not an outage: it is refused.

### On an AI agent

<p align="center">
  <img src="docs/assets/demo-agent.svg" alt="Output of 'immunity demo agent': ordinary work runs, a web page with hidden instructions is flagged, an upload of a secret file is denied, a changed tool definition is held." width="92%">
</p>
<p align="center"><sub>Output of <code>immunity demo agent</code>, which replays this sequence through the real hook and MCP guard code.</sub></p>

- **The exfiltration path is cut at its last step.** The guard remembers, per session, whether untrusted content was read and whether sensitive data was touched. Once both are true, an outbound call needs the user's confirmation. Uploading a credential file is refused outright.
- **Tool definitions are pinned.** A tool whose description changes after you approved it is held, and the agent keeps seeing the approved text until an operator reviews the change.
- **The agent cannot switch the guard off**, release itself, or approve its own requests.
- The hook never answers "allow", so your own permission prompts in Claude Code keep working exactly as before. This guard adds a check; it does not remove one.

## The AI defender

Connect any one of these and the defender is on. Connect two or more and large actions are cross-checked by a second, different model, so a trick tuned for one model is less likely to carry the decision.

| Connect | How |
|---|---|
| `claude`, `codex`, `agy`, `gemini` | Have the CLI on `PATH` and signed in. No API key is handled by this project. |
| Anthropic API | `pip install "dynamic-immunity[anthropic]"`, then `ant auth login` or set `ANTHROPIC_API_KEY`. Default model `claude-opus-5-5`; declined requests fall back server-side. |
| OpenAI-compatible endpoint | `OPENAI_API_KEY`, `IMMUNITY_OPENAI_MODEL`, optional `OPENAI_BASE_URL` |
| Google Gemini API | `GEMINI_API_KEY`, `IMMUNITY_GEMINI_MODEL` |

It is an always-on agent built from short runs: one inbox, one worker, a fixed budget of steps, time and daily runs. Its tool set is deliberately narrow.

| It can | It cannot |
|---|---|
| read incidents and timelines, search recorded events | run a shell, read files, reach the network |
| test a rule against recorded attacks and normal traffic | change configuration |
| quarantine or block a client (blocks expire) | release a client or retire a rule |
| propose a rule, add a decoy, raise sensitivity | approve anything, including its own requests |
| ask a person, over chat or the dashboard | run an update or merge a patch without that person's yes |

The asymmetry is the point. The defender reads text that attackers wrote, and "unblock me" is exactly what an attacker would write. So it can tighten on its own, and loosening needs evidence (time passing, a failed replay) or a person. Text from clients, web pages and tools is wrapped and labelled before any model sees it.

More: [docs/defender.md](docs/defender.md).

### Defensive experiments between incidents

`immunity evolve --preview` compares bounded rule candidates against historical evidence and operator-defined examples. The defender runs a round every six hours by default. Ambiguous results are held back. Accepted proposals observe before enforcement. Run `immunity evolve --last` to inspect the latest trials. See the [architecture comparison](docs/evolution-research.ko.md) and [experiments and configuration](docs/defense-experiments.ko.md) in Korean.

Even an empty installation can compare search strategies on fictional workflows. A separate paired audit must show a gain while preserving every previous hit and normal example. The worker reuses the winning search strategy on supported incidents. Practice data never creates a live rule. Inspect the audit with `immunity evolve --research`. Set `learning.strategy_search` to `false` to keep the original search. Sparse examples can lead to substantial undercoverage. See the [measurements and limits](docs/strategy-search.ko.md) in Korean.

The model can also write the next learner and the procedure that directs its own research. The release includes a tested starting pair. Inspect them with `immunity evolve --lineage`. Automatic model calls require an API provider assigned to `defender.roles.research` and may incur charges. Generated programs run only in the bounded offline interpreter. See [setup and operating limits](docs/defender.md#model-authored-research) and the [paired study](docs/hyperagents.ko.md) in Korean.

Use `immunity outcomes --days 30 --daily` to separate operator measurements, runtime actions, in-memory replays and loopback service checks. Missing labels remain unknown.

### Advisories, updates and patches

Register inventory directories or JSON SBOMs once. The defender checks dependency versions against OSV. Known malicious-package matches trigger critical notices even without a fixed version. One explicitly registered incident handler can cover many ecosystems. It requires approval and verification. An inventory match does not establish execution or containment. See [supply-chain response](docs/deployment.md#supply-chain-response).

For additional critical notices about CVEs with known exploitation, optionally enable [local CISA KEV correlation](docs/deployment.md#known-exploitation-notices).

<p align="center">
  <img src="docs/assets/demo-cve.svg" alt="Output of 'immunity demo cve': an advisory arrives, the defender writes a temporary rule, the upgrade waits for a person's approval and then runs." width="92%">
</p>
<p align="center"><sub>Output of <code>immunity demo cve</code> (scripted stand-in for the model).</sub></p>

- `immunity feed ./my-app` sends pinned package names and versions to [OSV.dev](https://osv.dev). Set `feeds.nginx` to compare a local upstream nginx version with its [published advisories](https://nginx.org/en/security_advisories.html). An exact update binding can request approval and verify the result even without a model. See [deployment](docs/deployment.md#watching-advisories).
- For each new advisory the defender reads the text and drafts a **temporary rule** that guards the weak spot until you upgrade.
- The **upgrade** is a command you registered in the configuration. The defender can ask for it; it runs only after a person approves, and only if the command is still the one that was approved.
- For weak spots in your own code, a coding-agent CLI drafts a **patch** on a separate branch in a separate working copy, your tests run there, and the merge waits for approval. A failed deploy is reverted.

## People in the loop

<p align="center">
  <img src="docs/assets/dashboard.png" alt="Screen capture of the local dashboard: immune strength, clients by stage, a pending approval, an incident with the AI defender's verdict and the event timeline." width="92%">
</p>
<p align="center"><sub>Screen capture. An update request is waiting for a person in the top right corner.</sub></p>

- **Incidents, not events.** Requests from one client are grouped into one incident with the defender's verdict, what it did, and the timeline that led there.
- **Chat.** Notifications and approval requests go to Slack, Discord, Telegram or a webhook. Approve by reacting or replying; the tool polls, so no public callback URL is needed. Approvers are a fixed list, the approved content is pinned by hash, and a request that times out is denied. Setup: [docs/channels.md](docs/channels.md).
- **Dashboard.** `immunity dashboard` serves the view above on `127.0.0.1` only.
- **Command line.** `immunity status`, `immunity incidents`, `immunity antibody list`, `immunity approvals`, `immunity release <client>`.

## Checking rules against requests that must keep working

`immunity check-normal` takes the HTTP requests an operator registered with `immunity keep add`, varies the kind of client, the language and the response compression, and reports every learned rule that matches one of them: the rule, the registered request, the profile that matched. With `--provider anthropic`, or `--provider atlas --model MODEL_ID`, a model picks further combinations. It is given only the options to choose from; requests and rules are checked locally. [How to use it](docs/deployment.md#requests-that-must-keep-working)

## What it will not do

- It never sends traffic to a system you do not own. The drill evaluates rewritten requests inside the engine and forwards nothing, not even to your own server.
- The AI defender never loosens a defense, and never runs an update or merges code without a person's approval.
- No model is called on the request path.
- No telemetry. Everything is stored in one local SQLite file; with `immunity fleet`, the machines you connect send their records to your own hub and nowhere else. Secrets in headers are hashed before storage. A request body is kept only with a flagged request and with a small sample of normal traffic, cut to 4 KB and cut off before the first value whose name looks like a credential.

[docs/safety.md](docs/safety.md) has the full list, including what is stored.

## Status and limits

This is a pre-release. It has not been run in production by anyone, and it should start in `observe` mode (`immunity init --mode observe`), which records what it would have done and blocks nothing.

What has actually been verified so far:

- 619 Python tests and 215 Rust tests. They pass on macOS (Apple silicon) with Python 3.10, 3.11, 3.12, 3.13 and 3.14. CI runs the Python tests and the demos on Linux, macOS and Windows, and builds the Rust engine and compares it on Linux.
- The two engines against each other. Reader, rules and engine were each compared with Python on generated input (3 million requests in every round of changes to the reader, 6.4 million patterns, 820,000 steps of scripted traffic with the two stores compared row for row), the two endpoints on 9,260 checks and the two proxies on 504 requests: no difference is left. Werkzeug was run beside the reader on 1.7 million multipart forms: no field it gives an application was left unread. What the Python engine's own 151 request tests expect, the Rust engine does in 144; the other seven are listed in the test with the reason each does not apply.
- The endpoint behind a real nginx 1.28 with the configuration this documentation gives, judged by each engine in turn.
- What the guard costs, on one machine with made-up traffic: about 0.07 ms a request in the Python engine and about 6,500 checks a second through its `authz` endpoint; 120,000 to 150,000 a second with the Rust engine, all of them judged, and with every request an attack from an address nobody has seen, over 1,024 connections, none of 96,903 passed where the Python endpoint let 45,812 of 46,129 pass unjudged. See [docs/performance.md](docs/performance.md).
- The learning loop was measured offline against rule poisoning, veto and planted-sample cases, with scripted rule writers and with `claude` as the writer. See [docs/evaluation.md](docs/evaluation.md). The figures of the four learning benchmarks are the same before and after the work on the request path.
- The agent gate's reading of command lines was measured on 139 command lines written for it and on 27 regression cases of another project.
- `immunity fleet` was run as three machines in one process and as two processes on one machine, not between machines.
- The AI defender was run end to end with the `claude` CLI. The `codex`, `gemini`, `agy` and API-key providers are implemented against their documented interfaces but were not exercised against the real services during development.
- The Claude Code hook was tested against a real Claude Code session.
- The chat channels were tested against local stand-ins for the Slack, Discord and Telegram APIs, not the real services.

Known limits:

- The Rust engine is new. That it decides like the Python engine is shown by tests and checked in operation; it is not proved. It has run on macOS (Apple silicon) only: Linux is covered by CI, and it has not been built on Windows. It does not terminate TLS.
- Behind nginx (`auth_request`) request bodies and response codes are not seen, so nothing in a body is matched and probing is not noticed from 404s. Bodies are seen by the proxy, in either engine, and the middleware. With Envoy (`ext_authz`) and Traefik (`forwardAuth`) the endpoint was not tried.
- Of a body the first 64 KB are read and about 16,000 characters are matched against rules; what comes after is not looked at. A body that is compressed (`Content-Encoding`) or in another character set than UTF-8 is read as the bytes it is, which finds little. A parameter whose name looks like a credential is matched whole but kept nowhere, so the defender cannot learn from an attack sent in a password field.
- An upload sent under a form's or a text content type (`curl --data-binary` without `-H`) is refused for the zero bytes in it. Send uploads under their own content type.
- The Python engine judges one request at a time. A request that would wait for it longer than `server.max_wait_ms` (50) is not judged: by default it passes and an alert is recorded. Its proxy speaks HTTP/1.1 and passes a few thousand requests a second. For anything busy use the Rust engine.
- One connection writes to the store. When more arrives that has to be written down than it can record (on one machine about 35,000 new clients or 5,000 attacks a second), decisions are still made and part of the records are left out; `not_recorded` counts them.
- Behind more than one proxy that adds to `X-Forwarded-For`, `server.forwarded_hops` has to say how many, or every client looks like the innermost proxy.
- With several machines, rules are written on the hub only. While the hub is away every machine keeps judging with what it has, and nothing new is learned.
- A single well-formed request from a client with no history, matching no rule, passes. So does an attacker using a valid stolen account in an ordinary way. This is a layer, not a wall.
- The built-in rules match the target, the body and the User-Agent. An injection in another header, a cookie included, is not seen by them.
- A learned rule or a model can be wrong, and both can be pushed to be. Scope, replay, observation, expiry and the false-positive command (`immunity antibody false-positive <id>`) exist for that reason. [docs/evaluation.md](docs/evaluation.md) lists what still gets through.
- Host monitoring is light: log lines and canary files. For kernel-level visibility use Falco, Tetragon or an EDR.

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | Layers, data flow, what is stored |
| [Deployment](docs/deployment.md) | Proxy, nginx, middleware, hooks, MCP, sensors, updates, patches |
| [The AI defender](docs/defender.md) | Connecting models, roles, cross-checks, cost controls |
| [Rules and vaccine packs](docs/rules.md) | The antibody format, its lifecycle and its scope |
| [Evaluation](docs/evaluation.md) | Can the learning be turned against its owner? What was measured, before and after |
| [Performance](docs/performance.md) | What the guard costs a request, how much each engine judges, what happens beyond that |
| [The edge](docs/edge.md) | The request path in Rust: the endpoint that judges, the proxy, and how it is kept the same as the Python engine |
| [Several machines](docs/fleet.md) | A hub and its nodes: shared verdicts, one set of rules, evidence from every machine |
| [The arena](docs/arena.md) | A simulated attacker, scripted or a model, against the defence, in memory, generation by generation |
| [Channels](docs/channels.md) | Slack, Discord, Telegram, webhook |
| [Safety](docs/safety.md) | What it never does, what it stores |
| [Threat model](docs/threat-model.md) | Attack classes and the taxonomies rules are tagged with |
| [Prior art](docs/prior-art.md) | What we borrowed, and from whom |
| [Roadmap](docs/roadmap.md) | What is next |

## Prior art

This project borrows from many others: session threat scores from Pipelock, shared signals from CrowdSec, anomaly scoring and sampling mode from the OWASP Core Rule Set, rule maturity levels from Sigma, tool pinning from mcp-pin, the "rule of two" from Meta, taint tracking and untrusted-content boundaries from OpenClaw, the inbox-and-timers shape of an always-on agent from Anthropic's engineering writing, the broadness check for learned rules from the 2026 research on self-evolving defenses and how to poison them, and the shape of the built-in rule synthesizer from what two 2006 papers did to worm signature learners. [docs/prior-art.md](docs/prior-art.md) lists what each one does and where this project differs. When we looked, in December 2026, we did not find an open-source project that combined pre-execution blocking for agents, request guarding for servers, and a learn, verify, observe, promote and share loop in one place. If you know one, please open an issue.

## Contributing

Bug reports, false positives and rule ideas are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in this project, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
