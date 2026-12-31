# Architecture

Dynamic Immunity checks an action locally and improves its rules in a background worker. A web request or agent call never waits for an LLM. A separate, optional control plane extends that decision to operations in other systems.

[Runtime](#reflex-layer) · [Defender](#ai-defender) · [Human review](#human-review) · [Rule lifecycle](#immune-cycle) · [Learning algorithms](#learning-algorithms) · [Enterprise](#enterprise-control-plane) · [Storage](#what-is-stored) · [Interactive diagrams](#interactive-diagrams)

## The pieces

<p align="center">
  <a href="assets/architecture.svg"><img src="assets/architecture.svg" alt="Local decisions, optional CLI, local and API model routes, human review via chat and dashboard, rule checks, signed policies and isolated experiments." width="100%"></a>
</p>
<p align="center"><sub><a href="assets/architecture.svg">Full size</a> · <a href="assets/architecture.ko.svg">한국어</a></sub></p>

The overview combines several independently configured systems. Read from the top down to see where operations are checked and how evidence reaches the worker. Follow the two upward paths to see which changes can affect future operations. A log feed alone cannot stop an action. A site needs its own authenticated evidence and an installed policy to restrict an enterprise operation.

| Component | What it does and where to find it |
|---|---|
| Local enforcement | Evaluate the request or tool call with the current policy. Keep the application's own permission checks in force.<br>[Python](../src/dynamic_immunity/engine.py) · [Rust edge](edge.md) |
| Evidence | Record selected events and outcomes. The Python companion imports records from the Rust path and publishes policy snapshots.<br>[Store](../src/dynamic_immunity/store.py) · [Edge companion](../src/dynamic_immunity/edge.py) |
| Background work | Correlate incidents, investigate them and test defenses. Queue decisions that need a person.<br>[Defender](defender.md) · [Channels](channels.md) |
| Learning | Compare proposed rules and learners against prior decisions and normal workflows. Keep live, replay, and simulation results separate.<br>[Experiments](../src/dynamic_immunity/immune/evolution.py) · [Learner evaluation](../src/dynamic_immunity/immune/hyper.py) · [Outcomes](../src/dynamic_immunity/outcomes.py) |
| Software updates | Match advisories against inventory, notify the operator, and run a registered operation after approval.<br>[Monitor](../src/dynamic_immunity/feeds/monitor.py) · [Update executor](../src/dynamic_immunity/ops/update.py) |
| Enterprise integration | Authenticate evidence independently at each site. Apply signed policies at registered operations.<br>[Control plane](enterprise.md) |
| Product registration | Select or write an adapter, learn normal operations and validate the decoder and policy together.<br>[Onboarding](onboarding.md) · [Code](../src/dynamic_immunity/onboarding/) |

A single Python process can run the engine and the background worker. The optional [Rust edge](edge.md) can judge HTTP requests from a policy snapshot. A Python companion exchanges policy and event data with it. A [Fleet hub](fleet.md) shares rules across servers. Enterprise nodes have separate trust boundaries and data directories.

## Reflex layer

<p align="center">
  <a href="assets/runtime.svg"><img src="assets/runtime.svg" alt="The local engine checks requests and tool calls. The defender proposes rules from cases and experiments. Replay and observation determine which rules return to the engine." width="100%"></a>
</p>
<p align="center"><sub>The Python guard decides at the top. The lower path tests candidate rules before they can affect future requests.</sub></p>

The Python adapters call `engine.evaluate(event)` before passing an operation to its destination.

1. Load the client or session state and apply time decay. Check existing restrictions.
2. Apply built-in checks, including decoys, burst detection and tool definition checks. Match operator rules and learned policies.
3. Calculate risk and a verdict. Track observing rules separately from active rules.
4. Record evidence for selected events. The adapter applies the verdict according to its mode.

After the action, `engine.feedback(event_id, status=...)` helps the engine sample ordinary requests and notice patterns such as repeated 404 responses. Applications can supply a trusted business outcome when an HTTP status is insufficient.

### Stages

| Stage | Default threshold and behavior |
|---|---|
| `normal` | Initial state. Ordinary checks apply. |
| `watch` | At 25, the server records the client’s activity. Outbound agent calls require confirmation. |
| `quarantine` | At 60 or on escalation, the server slows requests and refuses sensitive paths and further suspicious requests. Agent sessions become read-only. |
| `blocked` | At 100 or on escalation, server requests are refused until expiry. An operator must release a halted agent session. |

Danger halves every 30 minutes. A stage, once reached, holds for at least 15 minutes, so a client that lands exactly on a threshold does not slip back below it a second later. Blocks double in length with each repeat offence, up to a day.

A browser fingerprint collects danger too, but it affects nobody until someone escalates that fingerprint on purpose, because many unrelated people share one browser build.

### The agent exfiltration check

For each agent session the engine remembers three things: has untrusted content been read, has sensitive data been touched, and is this call able to send data out. The first two alone are ordinary work. When both are true, a call of the third kind needs the user's confirmation (or is refused when nobody can be asked). This follows the "rule of two" idea: an agent should not hold all three at once without a person in between.

## AI defender

[Defender](defender.md) processes one job at a time. Incidents, timers, advisories and approval decisions enter a durable inbox. Recurring jobs include rule review, patrols, sensors, feed checks, drills, Arena exercises and defensive experiments. When enabled, the enterprise collector runs on its own timer.

A model-backed investigation uses a fixed set of tools. The default limits are ten steps, ten minutes and eight tightening actions per run. No number limits the runs of a day. Instead [the same work is done once](defender.md#the-same-work-is-done-once), by one worker. Without a usable model the worker can still synthesize candidates from locally recorded evidence.

With [managed AI profiles](ai-gateway.md), each model attempt also counts toward the daily limits that the operator has set, if any. One investigation may make multiple calls. Role and data permissions govern which profiles receive a task. The worker checks action permissions separately before notifying, proposing a rule, or restricting a client.

### Model connections

The [gateway](../src/dynamic_immunity/defender/gateway.py) runs inside the worker. A role selects an ordered set of profiles. Each profile specifies the destination, credential reference, permitted data, actions and limits. The [catalog](../src/dynamic_immunity/defender/catalog.py) supports three ways to reach a model.

| Route | Execution boundary | Setup |
|---|---|---|
| CLI | The worker starts Codex, Claude Code, Gemini CLI or Antigravity (`agy`) as a child process. The CLI may contact a remote service. | Use `routed`. Claude automation requires a dedicated credential. The other tools use their own login. |
| Local server | The worker sends inference requests to a numeric loopback address. The server controls any further forwarding. | Use `local` for Ollama, LM Studio, vLLM or another supported loopback server. |
| API or gateway | The worker uses a selected provider endpoint, cloud deployment or compatible API. | Use `routed` for remote endpoints. Bind credentials to each profile. |

Running an agent behind a tool hook and using its CLI as a model provider are independent configurations. See [model setup](README.md#model-connections) and [agent protection](deployment.md#ai-agents).

## Human review

This path applies to operations that require approval, including registered updates, patch merges and enterprise release requests. Normal traffic continues under the current policy. The [outbox](../src/dynamic_immunity/outbox/core.py) saves the request, the payload digest and the permitted chat user IDs before delivery.

```mermaid
flowchart TD
    D["Defender opens a review"] --> Q["Outbox stores the request ID, evidence and deadline"]
    Q --> C["Slack · Discord · Telegram"]
    Q --> L["Dashboard · CLI"]
    Q -.-> W["Webhook · notify only"]
    C --> R["Authorized reviewer"]
    L --> R
    R -->|Question| F["Inspect evidence or repeat analysis"]
    F -->|Same request and deadline| R
    R -->|Approve| V{"Approved operation still matches?"}
    V -->|Yes| P["Apply action-specific checks and signatures"]
    R -->|Deny| S["Stop"]
    V -->|No| S
    Q -->|Expired| S
    P -->|Passed| E["Perform the approved step and record its result"]
    P -->|Failed| S
    classDef decision fill:#e5f7f3,stroke:#137568,color:#103b32
    classDef stop fill:#fff0ed,stroke:#bd3f36,color:#732522
    class R,V,E decision
    class S stop
    linkStyle default stroke:#6084ad,stroke-width:1.6px
```

Questions leave the original request and its deadline intact. Optional model commentary uses a managed API profile on the `review` route and cannot cast a vote. The worker checks the exact request again before the approved action. A chat decision alone cannot sign an enterprise policy.

[Channel configuration](channels.md#configuration) · [Approval rules](channels.md#how-approvals-work) · [Signed button callbacks](channels.md#optional-native-slack-and-discord-buttons) · [한국어 승인 절차](README.ko.md#담당자-검토와-승인)

## Immune cycle

These stages apply to web and agent rules. [Enterprise releases](#enterprise-control-plane) have a separate approval and signing process.

| Step | What happens | Who can do it |
|---|---|---|
| propose | lint the rule (schema, no unsafe regular expressions), refuse duplicates | defender, synthesis, vaccine import, advisory, survey |
| verify | refuse exceptions and client addresses in a learned rule; replay against the recorded attack events and the sample of normal traffic (must stop the first and leave alone what clients in good standing did); check against the requests on record that must keep working, to which the AI defender adds with every rule | automatic |
| scope | decide whom the rule may refuse: everyone, or only clients without good standing | automatic |
| observe | match live traffic without blocking; count matches from hostile clients, from clients in good standing (disputes), and from unknown ones | automatic |
| promote | after the observation period; two disputes narrow the scope | automatic, subject to an independent review when configured. An unavailable reviewer holds promotion. A rule written from the source is reviewed by what it says, before anything has matched it. After an objection the rule is rewritten and reviewed again the same evening, up to three times: the rewrite was replayed against what was sent while the first version observed. For a rule from a pack, the first match brings the review |
| correct | a rule in force that at least two people with a clean history keep running into goes back to a model with their requests. The narrower version takes over once the reviewer agrees; until then the old one stays | automatic, needs two providers |
| reject | five clients in good standing matched while it observed, or an operator reports a false positive | automatic or operator |
| expire | no match for 30 days | automatic |
| share | export, as a vaccine pack, the rules that were learned here, stopped something here and were not disputed; an imported rule is not passed on | operator |

"Good standing" on a server means at least five requests over at least ten minutes, a normal stage and nothing held against the client in the last week; for an agent it means a session that has read nothing from outside. A first-time visitor's match proves nothing either way: it may be the next address of the same campaign. Why a learned rule has a scope, and what disputes do, is in [rules.md](rules.md#scope-whom-a-learned-rule-may-refuse); what was measured is in [evaluation.md](evaluation.md).

## Learning algorithms

[Memory dreaming](dreaming.md) runs off the request path. It consolidates recent evidence, tests promising past methods on separate synthetic panels and can nominate one candidate within the next search budget. The daily record, collection checkpoint and monthly counters commit together in the installation's SQLite store.

A rule determines what to refuse. A learner determines how to discover rules. The research procedure determines which change to the learner to try next.

1. [Defensive experiments](../src/dynamic_immunity/immune/evolution.py) compare candidate rules with recorded evidence and operator-defined workflows. The default worker schedules a round every six hours. The [Arena](arena.md) and synthetic exercises can run when there is no live traffic.
2. With [model-authored research](defender.md#model-authored-research) enabled, a research model can propose code for `learn` and `revise`. A [bounded interpreter](../src/dynamic_immunity/immune/program.py) evaluates the programs on data. They cannot access the network, filesystem, shell or signing keys.
3. [Paired evaluation](../src/dynamic_immunity/immune/hyper.py) compares the incumbent and challengers on the same tasks, then checks a separate panel. A new research procedure has to produce a better learner in a later generation. An accepted learner may propose rules. Each rule still has to pass its own checks.

<p align="center">
  <a href="assets/evolution.svg"><img src="assets/evolution.svg" alt="The current research procedure chooses a parent program. A model proposes code, and independent tests and regression checks determine whether it replaces the learner." width="100%"></a>
</p>

**What counts as an improvement?** A candidate must win on both evaluation sets and preserve the incumbent’s decisions on the [regression tests](../src/dynamic_immunity/immune/hyper.py). These cover earlier evaluation panels, previously solved server workflows, and simulated enterprise operations. A higher total score cannot offset a lost case.

[Outcome tracking](../src/dynamic_immunity/outcomes.py) keeps runtime and operator reports separate from simulations and local tests. Selected failure counts from the last 90 days can guide the next research round. The research model sees aggregate feedback, previous code, and synthetic diagnostics. It does not receive the hidden evaluation cases.

Use `immunity evolve --lineage` to read the current code and its evaluation history. The [experiments and caveats](hyperagents.ko.md) include sparse cases where the learner misses most withheld examples.

Registered systems can also learn an [operation decoder](onboarding.md) named `adapt`. This program takes a bounded numeric vector and returns a single operation number. The local guard checks that result against an authenticated identity and operation. Defender schedules the design work. Separate processes validate, review, publish and monitor the release.

### Between services

The rules above belong to one application. What carries over to another is the way to write them. The worker keeps it as a [guide](defender.md#experience-from-other-services), a text that a model rewrites after an attack on any service of the operator, from the harmful requests that the present guide would have missed. A new guide replaces the old one only after it did better over the cases on record. Whoever investigates an attack reads it as well, and memory dreaming has it rewritten for a gap that keeps coming back.

```mermaid
flowchart TD
    subgraph S["Every service, by itself"]
        R["Requests and answers"] --> E["Engine: rules, owners, administrators"]
        E --> I["Worker: investigate, write rules, review"]
        I --> E
    end
    I -->|"case, right after an attack and<br/>again with what proved right"| T["Teaching guard"]
    T -->|"rewrite, try on every case"| T
    D["Memory dreaming:<br/>a gap that keeps coming back"] -->|"one of three words"| T
    T -->|"guide, if it is better"| W["Worker of every service:<br/>rules before the first attack,<br/>and every investigation"]
    W -->|"observe, second model"| E
```

[Experience](../src/dynamic_immunity/experience.py) holds the cases, the guide and its trial. [Lessons](../src/dynamic_immunity/lessons.py) moves them between guards without anybody's hand when `experience.auto` is on. [Owners](../src/dynamic_immunity/owners.py) learns from the answers of the application whose records a page hands out and who is an administrator, which no rule about requests can know. The Rust proxy does the same on the same tables ([`owners.rs`](../edge/src/owners.rs)), and what it finds comes back to the worker through a file, so either one can stand in front of the application.

## Enterprise control plane

For a site connected through `immunity control`, evidence has two destinations. The central worker needs reviewed cases to learn. The site needs fresh, independently authenticated signals to decide when to apply an installed policy.

<p align="center">
  <a href="assets/enterprise.svg"><img src="assets/enterprise.svg" alt="Collectors send separate feeds to the central worker and the site. After review and a pilot, the local engine uses the signed policy to check product operations." width="100%"></a>
</p>
<p align="center"><sub>From the collector at the top, follow the left branch to see how a policy is approved and the right branch to see how a site enforces it.</sub></p>

- **Evidence.** Provision a separate HMAC secret for every source and destination. [Collectors](../src/dynamic_immunity/control/adapters.py) keep unrelated fields local. [Correlation](../src/dynamic_immunity/control/stream.py) requires separate trust zones and domains within five minutes. A shared device alone cannot link two known users.
- **Proposal.** Only adjudicated cases enter [policy learning](../src/dynamic_immunity/control/policy.py). The policy language names positive conditions, scoped operations and a time limit. The learning worker has no authority to sign a release.
- **Release.** The [release protocol](../src/dynamic_immunity/control/release.py) binds an independently evaluated policy to an approval request, a separate approval signature and a signed pilot. A fleet release also needs signed pilot observations. The operator supplies the transport.
- **Enforcement.** A [site node](../src/dynamic_immunity/control/node.py) can keep applying its last verified policy if the central service is offline and the local evidence feed remains available. A pass continues native authorization. A denial applies only at a connected control point. [Site monitoring](../src/dynamic_immunity/control/service.py) can restore the prior healthy release on regression.
- **Recovery.** Deletion and retention vetoes at connected backup gates are fixed. Recovery needs a separate, single-use authorization. Storage immutability, independent credentials and restore testing remain the responsibility of the storage system and its operators.

See the [integration contract](enterprise.md) and [Korean operations guide](enterprise.ko.md) for site configuration, supported field maps and the distinction between a logged signal and a product action.

## Interactive diagrams

The [English](assets/architecture.svg) and [Korean](assets/architecture.ko.svg) overviews are editable SVGs. The detailed views below are exported with [Archify 3.3.5](https://github.com/tt-a1i/archify/tree/e49d268e89f10970039b2e14975a2da39720fa73). The editable inputs include explanations and links to the implementation at the source revision used for these diagrams. Each viewer can be opened locally to explore the connections and follow a component to its source. Archify is only needed to rebuild the diagrams.

| View | English | 한국어 |
|---|---|---|
| Web and agent defense | [Diagram](assets/runtime.svg) · [Archify source](diagrams/runtime.json) | [그림](assets/runtime.ko.svg) · [원본](diagrams/runtime.ko.json) |
| Learner selection and regression checks | [Diagram](assets/evolution.svg) · [Archify source](diagrams/evolution.json) | [그림](assets/evolution.ko.svg) · [원본](diagrams/evolution.ko.json) |
| Enterprise policy and execution | [Diagram](assets/enterprise.svg) · [Archify source](diagrams/enterprise.json) | [그림](assets/enterprise.ko.svg) · [원본](diagrams/enterprise.ko.json) |
| System registration and adapter learning | [Diagram](assets/onboarding.svg) · [Archify source](diagrams/onboarding.json) | [그림](assets/onboarding.ko.svg) · [원본](diagrams/onboarding.ko.json) |
| AI profile and action permissions | [Diagram](assets/ai-gateway.svg) · [Archify source](diagrams/ai-gateway.json) | [그림](assets/ai-gateway.ko.svg) · [원본](diagrams/ai-gateway.ko.json) |

From the repository root, set `ARCHIFY_DIR` to the absolute path of the Archify package directory containing `bin/archify.mjs`. Use Node.js 18+ and Chrome or Chromium. The source commit must be available in the local Git history. The following example creates a private viewer in a fresh build directory. Set `name` to the input filename without `.json`, for example `evolution.ko` or `ai-gateway`.

```bash
root="$PWD"
name=runtime
mkdir -p build
out="$(mktemp -d "$root/build/archify.XXXXXX")"
(
  cd "$out" || exit 1
  export ARCHIFY_UPDATE_CHECK_DISABLED=1
  node "$ARCHIFY_DIR/bin/archify.mjs" finalize architecture \
    "$root/docs/diagrams/$name.json" "$name.html" --repo-root "$root" --quality showcase --json &&
  node "$ARCHIFY_DIR/bin/export-svg.mjs" "$name.html" "$name.svg" auto
)
echo "$out/$name.html"
```

Open the HTML in a browser. Keep the SVG and its input in sync when the architecture changes. Update the pinned source revision and line ranges after inspecting the new code, then verify both language versions at README width before replacing the SVGs. The checked-in exports retain the embedded license notices. Trailing whitespace has been removed.

## What is stored

Each home has its own `config.json`, SQLite database (`immunity.db`), alerts and operator-managed files. The default directory name is `.immunity/`. Keep the central and site homes separate. Secure and rotate any external evidence spools independently.

| Table | Contents and retention |
|---|---|
| principals | Per-client or session risk, stage holds, block expiry and labels · grows with distinct clients |
| events | Normalized views of flagged events and agent tool calls · 50,000 rows |
| incidents | Events grouped per principal, with the defender's verdict and actions |
| antibodies | Learned rules, their state and match counts |
| corpus | Sample of normal requests ("self") · 5,000 rows |
| pins | Approved MCP tool definitions |
| inbox, timers | The defender's queue · trimmed |
| approvals, outbox messages | Requests to people and their outcomes · 14 days |
| control_events | Authenticated, pseudonymous signals · 10 minutes |
| control_cases, control_audit | Correlated cases and site action records · 90 days |
| control_leases | Local restrictions · until their deadlines |
| defense_outcomes | Labelled measurements separated by source · 366 days with periodic pruning |
| memory_sources | [Per-home log positions and advisory scan progress](memory.md) · One checkpoint per source |
| memory_journal | Rule transitions, incident reviews, experiment fingerprints and evaluation results · 366 days and 10,000 rows per kind at pruning |

The [AI usage ledger](ai-gateway.md#costs-and-deployment), `immunity.db.ai`, records call status and usage by role and profile over a 90-day window. It excludes prompts, replies, and credential values.

The HTTP store can contain request excerpts and the agent store can contain tool arguments. Selected credentials are hashed or redacted, but arbitrary secrets may still appear. Protect these directories and review [what the model sees](safety.md#what-the-model-sees) before connecting a provider.
