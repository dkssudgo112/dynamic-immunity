# CLI reference

**English** · [한국어](cli.ko.md) · [Dynamic Immunity](../README.md) · [Operator manual](README.md) · [onboard](cli-onboard.md) · [control](cli-control.md)

The current source tree has 68 top-level commands. This page covers the core commands, AI profiles and WAF tools. The [onboarding](cli-onboard.md) and [control](cli-control.md) references cover 80 product commands and 49 site operations.

```text
immunity [--home HOME] COMMAND [ARGUMENTS] [OPTIONS]
immunity proxy --help
```

Use `immunity --version` to check the installed version. Place `--home HOME` before the command. The CLI normally checks `IMMUNITY_HOME`, the nearest `.immunity` directory and then `~/.immunity`. `init` creates the home in the current directory unless you supply `--home`. The agent hook uses its environment and project context.

Brackets mark optional arguments. Braces list alternatives. An ellipsis accepts additional values. Append `-h` or `--help` to inspect a command. Defaults shown here are parser defaults. A command may impose additional requirements for a selected mode.

| Task | Jump to command |
|---|---|
| [Start and inspect](#start-and-inspect) | [`protect`](#protect) · [`init`](#init) · [`demo`](#demo) · [`status`](#status) · [`dashboard`](#dashboard) · [`incidents`](#incidents) · [`memory`](#memory) · [`knowledge`](#knowledge) · [`outcomes`](#outcomes) |
| [Web services](#web-services) | [`proxy`](#proxy) · [`authz`](#authz) · [`edge`](#edge) · [`prepare`](#prepare) · [`waf`](#waf) · [`waf install`](#waf-install) · [`waf compare`](#waf-compare) · [`waf status`](#waf-status) · [`waf validate`](#waf-validate) · [`waf mode`](#waf-mode) · [`waf review`](#waf-review) |
| [Agent protection](#agent-protection) | [`install-hooks`](#install-hooks) · [`hook`](#hook) · [`mcp-proxy`](#mcp-proxy) · [`mcp`](#mcp) |
| [AI profiles](#ai-profiles) | [`ai`](#ai) · [`ai catalog`](#ai-catalog) · [`ai setup`](#ai-setup) · [`ai add`](#ai-add) · [`ai auth`](#ai-auth) · [`ai edit`](#ai-edit) · [`ai route`](#ai-route) · [`ai policy`](#ai-policy) · [`ai test`](#ai-test) · [`ai models`](#ai-models) · [`ai status`](#ai-status) · [`ai usage`](#ai-usage) · [`ai off`](#ai-off) · [`ai remove`](#ai-remove) |
| [Incident response](#incident-response) | [`defender`](#defender) · [`escalate`](#escalate) · [`release`](#release) · [`antibody`](#antibody) · [`keep`](#keep) · [`check-normal`](#check-normal) · [`learn`](#learn) · [`cycle`](#cycle) · [`vaccine`](#vaccine) · [`fleet`](#fleet) |
| [Reviews and updates](#reviews-and-updates) | [`approvals`](#approvals) · [`review-buttons`](#review-buttons) · [`feed`](#feed) · [`adapt`](#adapt) · [`watch`](#watch) · [`virtual`](#virtual) · [`respond`](#respond) · [`update`](#update) · [`survey`](#survey) · [`patch`](#patch) · [`spots`](#spots) · [`experience`](#experience) · [`owners`](#owners) · [`contract`](#contract) · [`canary`](#canary) |
| [Learning and evaluation](#learning-and-evaluation) | [`drill`](#drill) · [`arena`](#arena) · [`dream`](#dream) · [`evolve`](#evolve) · [`hypotheses`](#hypotheses) · [`research-library`](#research-library) · [`benchmarks`](#benchmarks) · [`observer`](#observer) · [`workflow`](#workflow) · [`signals`](#signals) · [`web-profile`](#web-profile) · [`web-users`](#web-users) |
| [Offline review](#offline-review) | [`gaps`](#gaps) · [`flow-review`](#flow-review) · [`incident-review`](#incident-review) · [`review-cycle`](#review-cycle) · [`access-review`](#access-review) · [`workday-review`](#workday-review) |
| [Enterprise commands](#enterprise-commands) | [`onboard`](#onboard) · [`control`](#control) |

## Start and inspect

[Guide](README.md) · [Back to commands](#cli-reference)

### `protect`

For HTTP upstreams only, select `--waf off|observe|enforce`. See [approval and rollback](waf.md).

Replace `SITE` with a dedicated private directory. Choose one of the first four commands in an operator terminal. Use the last in a second terminal.

```sh
immunity --home SITE protect --ai --upstream http://127.0.0.1:8000
immunity --home SITE protect --authz nginx
immunity --home SITE protect --mcp reports -- python reports_server.py
immunity --home SITE protect --worker
immunity --home SITE status --json
```

Add `--source FOLDER` to name [the source code of the application](deployment.md#code-fixes). It is written to the site's configuration, so once is enough.

| Attachment | Behavior | Check |
|---|---|---|
| `--upstream` | Checks decoy collisions with GETs and inspects HTTP on loopback port 8080. | Terminate TLS in front, route traffic through the guard and restrict direct origin access. |
| `--authz` | Uses the selected `nginx`, `traefik` or `envoy` header contract on loopback port 9191. | [Configure the front proxy](#authz). The request body is unavailable. |
| `--mcp` | Starts a trusted stdio server, inspects tool calls and writes diagnostics to stderr. | Replace the server command in the client. Configure profiles with [ai setup](#ai-setup) in a terminal first. |
| `--worker` | Runs the worker for configured hooks, [business operations](virtual-patching.md) and [advisory checks](watch.md). | Initialize the site and attach actual gates before relying on the worker. |

- Home selection uses `--home`, `IMMUNITY_HOME`, then the user's `~/.immunity`. Checkout discovery is disabled. New dedicated homes use `enforce` and an empty provider list. An existing observation mode or a failed startup contract stops startup without changing the setting. A missing contract is reported and startup continues.
- Both listeners use the Python engine on loopback. Override the port with `--port`. The MCP child receives only process path, locale, temporary directory and operating system launch variables. Provision application credentials separately. Isolate same-account filesystem access at the OS level.
- `--ai` opens the [setup wizard](ai-gateway.md) on first use. Choose group 5 for events, advisories and research or 2 for research only. Review permissions and budgets. Subsequent launches reuse approved routes even without this flag. Legacy auto-discovery homes require an explicit choice with `ai setup` or `ai off`.
- Local rules keep working when the model is unavailable. Model calls run outside the request path. One worker holds the site's queue lease. Disabled workers stay disabled. Existing `virtual` and `watch` plans, independent verification and approvals still apply.
- `engine.protect_last_decision` records the last enforced evaluation per channel every two seconds. Startup replay, health checks and shed requests do not count. Timestamps survive restarts. Compare before and after a fresh request. `defender.worker.lease` reports the queue lease. Check model usage and route coverage separately.

### `init`

Create or update a private installation directory.

`immunity init [OPTIONS]`

Choose at most one of `--ai`, `--no-ai`.

| Option | Behavior and values |
|---|---|
| `--ai` | Run interactive AI setup |
| `--no-ai` | Disable inference and keep local learning |
| `--upstream UPSTREAM` | Probe the upstream for existing decoy paths during initialization |
| `--mode MODE` | Enforce decisions or only record them. Fresh default is `enforce` · `enforce`, `observe` |
| `--source FOLDER` | [Where the source code is](deployment.md#code-fixes). Its packages are checked, and a permitted model reviews it now and after changes |
| `--survey PATH` | Request a model review of this source directory |
| `--recommended` | Turn on in an existing installation [what a new one starts with](deployment.md#what-to-turn-on). What you have set yourself stays |

### `demo`

Run a temporary local demo. Only `--live` uses a connected model.

`immunity demo [OPTIONS] [{server,agent,cve,dashboard,all}]`

Default `NAME = server`.

| Option | Behavior and values |
|---|---|
| `--slow` | Pause between demo steps |
| `--live` | Use a connected model for supported demos. Charges may apply |

### `status`

Inspect the engine, worker and model connection state.

`immunity status [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--json` | Emit machine-readable JSON |

### `dashboard`

Start the loopback dashboard in an operator terminal. Enter the single-use code within five minutes. The tab session lasts one hour. All APIs and metrics require authentication. Non-interactive processes never log a code. Use the designated channel for requests with named approvers.

`immunity dashboard [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--port PORT` | Listener or endpoint port · Default `9190` |

### `incidents`

List recent incidents. Provide an ID to see its events, verdict and actions.

`immunity incidents [OPTIONS] [ID]`

| Option | Behavior and values |
|---|---|
| `--limit LIMIT` | Maximum records to show · Default `20` |

### `memory`

Read collection checkpoints and the local experiment journal.

`immunity memory [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--kind KIND` | Select a journal category · `sensor`, `incident`, `rule`, `feed`, `experiment`, `research`, `drill`, `arena`, `dream`, `hypothesis`, `benchmark`, `signal` |
| `--subject SUBJECT` | Source or fingerprint from a previous result |
| `--limit LIMIT` | Maximum records to show · Default `30` |
| `--before BEFORE` | Continue from the previous page cursor |

### `knowledge`

[Defense knowledge graph](knowledge.md) follows evidence and coverage. Specify the operator home.

```sh
immunity --home "$HOME/.immunity-site" knowledge status
immunity --home "$HOME/.immunity-site" knowledge list incident --limit 20
immunity --home "$HOME/.immunity-site" knowledge trace --incident INCIDENT_ID
immunity --home "$HOME/.immunity-site" knowledge trace --id NODE_ID --depth 3 --limit 64
immunity --home "$HOME/.immunity-site" knowledge reconcile
```

Trace depth ranges from 1 to 6. Optional `serve` and `pull` exchange supplemental candidates. `mirror` publishes one site to a dedicated PostgreSQL database.

### `outcomes`

Compare measured outcomes by source, including missing observations.

`immunity outcomes [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--days DAYS` | Number of days in the report · Default `30` |
| `--source SOURCE` | Select the evidence source · `operator`, `runtime`, `replay`, `loopback` |
| `--daily` | Include daily UTC totals |
| `--continuity` | Report missing observations and bounds for unknown results |
| `--labels LABELS` | Import a verified local JSON array of operator labels |
| `--assets` | Include package details from the latest scan |

## Web services

[Guide](deployment.md) · [Back to commands](#cli-reference)

### `proxy`

Inspect HTTP requests before forwarding. Set a loopback listener for local use. Startup probes the upstream for decoy path collisions.

`immunity proxy --upstream UPSTREAM [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--waf MODE` | Set the mode for this run. Enforcement requires validation and approval |
| `--waf-shadow` | Copy requests to the local observer without enforcing its verdicts |
| `--prepare SECONDS` | Require successful startup checks before listening. Value in seconds |
| `--upstream UPSTREAM` | Upstream URL. Startup checks for existing decoy routes · **Required** |
| `--listen LISTEN` | Local bind address · Default `0.0.0.0:8080` |
| `--cert CERT` | TLS certificate path |
| `--key KEY` | TLS private key file path |
| `--engine ENGINE` | Select the HTTP engine. Automatic selection uses Edge when supported and available · `auto` (default), `edge`, `python` |
| `--no-defender` | Do not start a background worker in this process |
| `--dashboard PORT` | Start the local dashboard on this port |

### `authz`

Serve authorization decisions to an existing proxy. The endpoint receives metadata only.

`immunity authz [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--prepare SECONDS` | Wait this many seconds for header-only startup checks |
| `--proxy PROXY` | Pin the proxy type for this listener. Defaults to `server.authz_proxy` or `nginx`. Set `traefik` or `envoy` explicitly. |
| `--listen LISTEN` | Local bind address · Default `127.0.0.1:9191` |
| `--edge` | Maintain policy and event files for a separate front-end Edge |
| `--engine ENGINE` | Select the HTTP engine. Automatic selection uses Edge when supported and available · `auto` (default), `edge`, `python` |
| `--print-nginx` | Print the nginx configuration snippet and exit |
| `--no-defender` | Do not start a background worker in this process |
| `--dashboard PORT` | Start the local dashboard on this port |

### `edge`

Export the active HTTP policy for a separately managed Rust Edge.

`immunity edge [OPTIONS] {policy}`

| Option | Behavior and values |
|---|---|
| `--out OUT` | Output file |
| `--write` | Write the policy to the local Edge directory |

### `prepare`

Check approved allow and deny examples before opening a listener. Requires enforcement mode and configured contracts.

`immunity prepare [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--wait SECONDS` | Maximum seconds to wait for activation · Default `0` |
| `--check-only` | Check current decisions without submitting or promoting rules |
| `--surface SURFACE` | Select the workload to evaluate · Default `server` · `server`, `agent` |

### `waf`

Compare decisions using a local observer or a recorded WAF export.

`immunity waf COMMAND --help`

### `waf install`

Install the bundled worker or build it from pinned inputs with Go.

`immunity waf install [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--crs-directory CRS_DIRECTORY` | Use an existing checkout of the pinned CRS release |

### `waf compare`

Replay a local JSONL file without forwarding the requests.

`immunity waf compare [OPTIONS] INPUT`

| Option | Behavior and values |
|---|---|
| `--recorded` | Read recorded WAF verdicts without launching Coraza |

### `waf status`

Inspect installation state, queue counts and observation failures.

`immunity waf status`

### `waf validate`

Use independent labels to request approval for the exact origin and build. Restart after approval.

`immunity waf validate INPUT --upstream URL [--on-error di|deny] [--timeout-ms 100]`

### `waf mode`

Withdraw pending requests and the active grant for the next startup.

`immunity waf mode off|observe`

### `waf review`

Label a recent disagreement from independent evidence. Unknown cases stay out of research.

`immunity waf review EVENT_ID normal|restricted|unknown`

## Agent protection

[Guide](deployment.md) · [Back to commands](#cli-reference)

### `install-hooks`

Print the Claude Code settings. Writing merges them into the selected scope and preserves a backup.

`immunity install-hooks [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--write` | Merge the hooks into the settings file |
| `--scope SCOPE` | Install in the project or the current user account · Default `project` · `project`, `user` |

### `hook`

Installation pins the interpreter and absolute guard home. Update existing installations from a trusted directory with `immunity --home GUARD_HOME install-hooks --write`. Add `--scope user` for a user installation. A manual invocation without a pin uses `IMMUNITY_HOME` or the user home. A shadow directory or broken policy prompts the operator before execution. Identified agent sessions cannot run operator changes.

`immunity hook`

### `mcp-proxy`

Wrap a stdio MCP server. Put `--` before the executable and its arguments.

`immunity mcp-proxy --name NAME [OPTIONS] -- COMMAND ...`

| Option | Behavior and values |
|---|---|
| `--name NAME` | Name identifying this server or pack · **Required** |
| `--session SESSION` | Session identifier shared by related tool calls |

### `mcp`

Inspect tool definitions with `pins`. Use `approve SERVER TOOL` only after inspecting the pending definition.

`immunity mcp {pins,approve} [SERVER] [TOOL]`

## AI profiles

[Guide](ai-gateway.md) · [Back to commands](#cli-reference)

### `ai`

Manage inference providers and their permissions for this installation.

`immunity ai COMMAND --help`

### `ai catalog`

Detect installed CLIs and available authentication methods offline.

`immunity ai catalog`

### `ai setup`

Configure a model interactively. The optional verification step makes a real request.

`immunity ai setup`

### `ai add`

Add a named profile. Review data permissions, allowed actions and costs before verification.

`immunity ai add --provider PROVIDER [OPTIONS] NAME`

Choose at most one of `--auth`, `--key-env`, `--key-file`, `--key-stdin`, `--prompt-key`, `--no-auth`.

| Option | Behavior and values |
|---|---|
| `--probe` | Verify with a synthetic model call. Charges may apply |
| `--storage STORAGE` | Storage for a credential supplied by prompt or stdin · Default `file` on POSIX, `keyring` on Windows |
| `--auth REF` | Ordered credential reference · Repeatable |
| `--key-env NAME` | Name of the credential environment variable. Never pass the secret here |
| `--key-file PATH` | Private credential file path |
| `--key-stdin` | Read a key from standard input and save it privately |
| `--prompt-key` | Read a key from a hidden prompt |
| `--no-auth` | Allow unauthenticated local inference on numeric loopback only |
| `--provider PROVIDER` | Select one preset · **Required** · `codex`, `claude`, `agy`, `gemini`, `openai`, `openai-responses`, `anthropic`, `google`, `azure`, `vertex`, `bedrock`, `ollama`, `lmstudio`, `vllm`, `llamacpp`, `localai`, `mlx`, `litellm`, `custom`, `custom-responses`, `custom-messages`, `custom-gemini`, `openrouter`, `groq`, `deepseek`, `mistral`, `xai`, `together`, `fireworks`, `cerebras`, `cohere`, `huggingface`, `deepinfra`, `nvidia`, `moonshot`, `moonshot-cn`, `qwen`, `qwen-cn`, `zai`, `venice`, `novita`, `baseten`, `featherless`, `chutes`, `requesty`, `stepfun`, `atlas` |
| `--url URL` | Base URL for a custom endpoint |
| `--region REGION` | AWS region for Bedrock |
| `--mode MODE` | Model routing mode · `off`, `local`, `routed` |
| `--model MODEL` | Model identifier |
| `--roles ROLES` | Comma-separated role assignments |
| `--allow ALLOW` | Permitted data classes, separated by commas |
| `--actions ACTIONS` | Permitted actions from `notify`, `propose` and `contain` |
| `--flat-usd FLAT_USD` | USD cost per invocation |
| `--input-per-million INPUT_PER_MILLION` | USD cost per million input tokens |
| `--output-per-million OUTPUT_PER_MILLION` | USD cost per million output tokens |
| `--daily-calls DAILY_CALLS` | Maximum calls per UTC day |
| `--max-input-bytes MAX_INPUT_BYTES` | Maximum input bytes per call |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | Maximum output tokens per call |
| `--daily-tokens DAILY_TOKENS` | Daily token budget |
| `--daily-usd DAILY_USD` | Estimated daily USD budget |

### `ai auth`

Replace or append a credential reference.

`immunity ai auth [OPTIONS] NAME`

Choose at most one of `--auth`, `--key-env`, `--key-file`, `--key-stdin`, `--prompt-key`, `--no-auth`.

| Option | Behavior and values |
|---|---|
| `--probe` | Verify with a synthetic model call. Charges may apply |
| `--storage STORAGE` | Storage for a credential supplied by prompt or stdin · Default `file` on POSIX, `keyring` on Windows |
| `--auth REF` | Ordered credential reference · Repeatable |
| `--key-env NAME` | Name of the credential environment variable. Never pass the secret here |
| `--key-file PATH` | Private credential file path |
| `--key-stdin` | Read a key from standard input and save it privately |
| `--prompt-key` | Read a key from a hidden prompt |
| `--no-auth` | Allow unauthenticated local inference on numeric loopback only |
| `--append` | Keep existing references and append a credential |

### `ai edit`

Change an existing profile's model, roles, permissions, limits or pricing.

`immunity ai edit [OPTIONS] NAME`

| Option | Behavior and values |
|---|---|
| `--clear CLEAR` | Remove a limit of this profile · Repeatable · `daily_calls`, `max_input_bytes`, `max_output_tokens`, `daily_tokens`, `daily_usd` |
| `--probe` | Verify with a synthetic model call. Charges may apply |
| `--model MODEL` | Model identifier |
| `--roles ROLES` | Comma-separated role assignments |
| `--allow ALLOW` | Permitted data classes, separated by commas |
| `--actions ACTIONS` | Permitted actions from `notify`, `propose` and `contain` |
| `--flat-usd FLAT_USD` | USD cost per invocation |
| `--input-per-million INPUT_PER_MILLION` | USD cost per million input tokens |
| `--output-per-million OUTPUT_PER_MILLION` | USD cost per million output tokens |
| `--daily-calls DAILY_CALLS` | Maximum calls per UTC day |
| `--max-input-bytes MAX_INPUT_BYTES` | Maximum input bytes per call |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | Maximum output tokens per call |
| `--daily-tokens DAILY_TOKENS` | Daily token budget |
| `--daily-usd DAILY_USD` | Estimated daily USD budget |

### `ai route`

Replace the role's ordered profile list. An empty list disables that role.

`immunity ai route {triage,investigate,review,advisory,research,adapter,adapter_review,normal_check,arena,demo,survey,patch} [PROFILES ...]`

### `ai policy`

Set the installation's destination policy and shared limits.

`immunity ai policy [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--mode MODE` | Gateway routing policy for all profiles · `off`, `local`, `routed` |
| `--clear CLEAR` | Clear a custom limit · Repeatable · `daily_calls`, `max_input_bytes`, `max_output_tokens`, `daily_tokens`, `daily_usd` |
| `--daily-calls DAILY_CALLS` | Maximum calls per UTC day |
| `--max-input-bytes MAX_INPUT_BYTES` | Maximum input bytes per call |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | Maximum output tokens per call |
| `--daily-tokens DAILY_TOKENS` | Daily token budget |
| `--daily-usd DAILY_USD` | Estimated daily USD budget |

### `ai test`

Send a billable verification request to a profile or to `all`. The alias is `ai probe`.

`immunity ai test NAME`

### `ai models`

Request a supported endpoint's model list.

`immunity ai models NAME`

### `ai status`

Inspect profiles, active routes and prior verification without calling a model.

`immunity ai status`

### `ai usage`

Show recorded call volume, budgets and blocked attempts.

`immunity ai usage [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--days DAYS` | Number of days in the report · Default `1` |

### `ai off`

Disable managed inference and keep stored profiles. Restart existing workers.

`immunity ai off`

### `ai remove`

Detach a profile. Stored credentials require separate removal.

`immunity ai remove NAME`

## Incident response

[Guide](rules.md) · [Back to commands](#cli-reference)

### `defender`

Run continuously, process a single batch or inspect worker status. The proxy and authz commands start a worker by default.

`immunity defender [OPTIONS] {run,once,status}`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Seconds between worker polling cycles · Default `5` |
| `--items ITEMS` | Maximum jobs processed per pass · Default `5` |

### `escalate`

Restrict a client or session manually.

`immunity escalate [OPTIONS] PRINCIPAL`

| Option | Behavior and values |
|---|---|
| `--stage STAGE` | Apply this risk stage · Default `blocked` · `watch`, `quarantine`, `blocked` |
| `--minutes MINUTES` | Duration of the restriction in minutes · Default `60` |
| `--reason REASON` | Reason recorded for the action · Default `operator decision` |

### `release`

Clear restrictions and state for a specific client or session. Operator action only.

`immunity release PRINCIPAL`

### `antibody`

Inspect learned rules. Retiring a rule or reporting a false positive changes the active policy.

`immunity antibody {list,show,retire,false-positive} [ID]`

### `keep`

List, add or remove workflows that must remain available. Adding a conflicting example can withdraw a learned rule.

`immunity keep [OPTIONS] [{list,add,remove}] [EXAMPLE ...]`

Default `ACTION = list`.

| Option | Behavior and values |
|---|---|
| `--surface SURFACE` | Select the workload to evaluate · Default `server` · `server`, `agent` |

### `check-normal`

Check active and observing HTTP deny rules against saved normal examples. Exit 1 can mean a conflict was found.

`immunity check-normal [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--provider PROVIDER` | Optional provider for additional normal profiles |
| `--model MODEL` | Model identifier |

### `learn`

Propose rules from recent hostile events using local synthesis.

`immunity learn`

### `cycle`

Advance the rule lifecycle, including promotion, rejection and expiry.

`immunity cycle`

### `vaccine`

Share reviewed rules in packs. The recipient checks imported rules locally.

`immunity vaccine [OPTIONS] {export,import,revoke} FILE`

| Option | Behavior and values |
|---|---|
| `--name NAME` | Name identifying this server or pack |
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input |

### `fleet`

Start a hub, join a hub by URL or show synchronization status.

`immunity fleet [OPTIONS] {serve,join,status} [URL]`

| Option | Behavior and values |
|---|---|
| `--listen LISTEN` | Hub bind address. Defaults to `0.0.0.0:9292` |
| `--certfile CERTFILE` | TLS certificate file for the hub |
| `--keyfile KEYFILE` | Separate private key file for the hub |
| `--cafile CAFILE` | CA certificate for verifying the hub |

## Reviews and updates

[Guide](channels.md) · [Back to commands](#cli-reference)

### `approvals`

List or inspect requests, ask questions and record an operator decision. Use `show ID` to review the exact request.

`immunity approvals [OPTIONS] [{list,show,approve,deny,info,ask,analyze,research}] [ID]`

Default `ACTION = list`.

| Option | Behavior and values |
|---|---|
| `--question QUESTION` | Follow-up question about a pending review |
| `--by BY` | Operator name for the decision record · Default `operator` |

### `review-buttons`

Run the loopback receiver for signed Slack or Discord button callbacks. The worker processes queued clicks.

`immunity review-buttons [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--port PORT` | Loopback port. Use a different port if authz also runs here · Default `9191` |

### `feed`

Check the configured software inventory and advisory feeds. This can contact external services.

`immunity feed [OPTIONS] [PATH]`

| Option | Behavior and values |
|---|---|
| `--no-rules` | Report findings without drafting temporary rules |

### `adapt`

Manage supplemental alerts with optional code review and mandatory approval. See the [input format and two rounds](adapt.md). The `pin` command prints private paths.

```text
immunity adapt demo DIRECTORY --mode {source,runtime} [--long-term]
immunity adapt pin --root PROJECT --map FACT=FILE [--map FACT=FILE ...] (--claude RESULTS | --survey)
immunity adapt learn SERVICE
immunity adapt scan SERVICE
immunity adapt status SERVICE
immunity adapt withdraw SERVICE
```

### `watch`

Poll bulletin IDs and [corroborate registered deployments](watch.md). Virtual protection and deployment have separate approvals. Run `attest` only on the independent verifier.

```sh
immunity watch demo DIRECTORY --mode {source,runtime} --target TARGET [--grouped]
immunity watch run
immunity watch status
immunity watch attest KEY_ENV [--panel SLOT TRAIN CHECK] < reviewed.json
```

### `virtual`

Legacy CVE drafts only observe. [Virtual patching](virtual-patching.md) binds temporary vetoes to an affected service, independent checks and a human grant.

```text
immunity virtual demo DIRECTORY --mode {source,runtime} --target TARGET [--fail-health] [--grouped]
immunity virtual prepare NAME [--news FILE]
immunity virtual status NAME
immunity virtual monitor NAME
immunity virtual withdraw NAME [--false-positive]
immunity virtual attest KEY_ENV
immunity virtual check TARGET
```

### `respond`

Review a bulletin or a routine [response plan](response.md). The prepare command runs the registered staging checks and may request approval. Use `--news -` for standard input.

```text
immunity respond demo DIRECTORY [--fail-health]
immunity respond scan [NAME] [--news FILE]
immunity respond prepare [NAME] [--news FILE]
immunity respond status NAME [--case ID] [--html FILE]
```

### `update`

List registered updates or request approval for a named operation.

`immunity update [OPTIONS] {list,request} [NAME]`

| Option | Behavior and values |
|---|---|
| `--reason REASON` | Reason recorded for the action |

### `survey`

Let the configured model inspect an authorized source tree and its configuration.

`immunity survey [OPTIONS] PATH`

| Option | Behavior and values |
|---|---|
| `--json` | Emit machine-readable JSON |

### `patch`

Inspect patch history or request a model-authored change in a separate worktree. Merge requires approval.

`immunity patch [OPTIONS] {list,draft}`

| Option | Behavior and values |
|---|---|
| `--repo REPO` | Repository for the isolated patch worktree · Default `.` |
| `--weakness WEAKNESS` | Index of the finding in the latest survey · Default `0` |
| `--all` | Fix every finding from the latest survey in one change |

Failed tests and a second model's objection go back to the author, up to three rounds. The approval request shows the last test result and review. The second model reads source code, so a managed [AI gateway](ai-gateway.md) asks only profiles on the `survey` route.

### `spots`

List the weaknesses that a survey found or that clients showed, have them repaired, or take one off the list.

`immunity spots [OPTIONS] [{list,show,repair,dismiss,reopen}] [ID]`

| Option | Behavior and values |
|---|---|
| `--json` | Emit machine-readable JSON |

`list` shows each weakness with its ID, its page, its state and what was tried. `show` adds the requests that showed it. `repair` has a coding agent draft a fix of the code. If none comes about, or a person has declined it, `repair` proposes a [contract](#contract) for that page only. Both need a person's approval. Without an ID it takes up to eight weak spots, those that let requests through first. `dismiss` is for a page that is meant to do this, and `reopen` puts it back. [Weak spots](defender.md#weak-spots) explains the states and how to have repairs start after an attack.

### `experience`

Carry what other services went through over to this one, before its first attack. No source is needed.

`immunity experience [OPTIONS] [{show,status,case,learn,save,use,foresee,serve}] [FILE ...]`

| Option | Behavior and values |
|---|---|
| `--name NAME` | What to call this service in its case |
| `--listen HOST:PORT` | For `serve`: where other services reach this guard · Default `127.0.0.1:9293` |
| `--certfile FILE` · `--keyfile FILE` | For `serve`: use HTTPS |

`show` prints the guide. `case FILE` writes what this guard kept about its service. `learn FILE...` rewrites the guide from such cases and keeps the better version. `save FILE` and `use FILE` move the guide between services. `foresee` writes rules for this service from its ordinary requests, which observe at first. With [`experience.auto`](defender.md#by-itself) the worker does all of this by itself: `serve` answers the other services on the guard that teaches, and `status` shows what was sent, learned and written. A case holds recorded requests, so keep it within your organization. [How it works](defender.md#experience-from-other-services)

### `owners`

List the pages whose answers hold records of one owner, as learned from the answers.

`immunity owners [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--json` | Emit machine-readable JSON |

The proxy learns this when `server.owners.mode` is `observe` or `enforce`. [Whose records an answer holds](owners.md)

### `contract`

Declare what each page accepts and refuse everything else on it. A model reads the source and drafts the methods, parameters, value shapes and forbidden combinations. The draft must accept every ordinary request recorded with [`keep`](#keep), and a second model looks for gaps. Enforcement starts with a person's approval.

`immunity contract [OPTIONS] {draft,show,withdraw} [PATH]`

| Option | Behavior and values |
|---|---|
| `--file FILE` | Submit a contract you wrote as JSON instead of a model's draft |

`show` prints every expression, active and waiting, and the pages that refused requests lately. `withdraw` returns to the earlier judgement at once. A built-in rule that refuses a recorded ordinary request stops applying to requests inside that page's contract. A request for another user's record looks like an ordinary one, so ownership still has to be checked in the application or with [object access](object-access.md).

- A request that only breaks the contract is refused and recorded, and nothing more. It opens no incident, does not count towards blocking its sender, and no rule is learned from it, because a link with one parameter too many looks the same as an attack here. Ordinary requests under `refused` in `show` mean that the contract is too narrow.
- A body has to be shorter than 64 KiB, or than `server.max_inspect_bytes` if that is lower. The guard cannot check the rest of a longer one and refuses it.
- Write a page with a number or a UUID in its path as one real path, such as `/orders/7`. The contract covers every other number as well, and the number itself is not checked. A page with any other value in its path cannot have a contract.
- `immunity authz` receives no bodies, so it checks only the method and the query.
- Rust Edge leaves these decisions to the Python engine. If `immunity proxy` or `immunity authz` already runs on Rust Edge, restart it after the approval.

### `canary`

Plant decoy files in a directory you manage or check their state.

`immunity canary {plant,check} [DIRECTORY]`

Default `DIRECTORY = .`.

## Learning and evaluation

[Guide](architecture.md) · [Back to commands](#cli-reference)

### `drill`

Replay past incidents and variations in the engine without sending requests upstream.

`immunity drill [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--json` | Emit machine-readable JSON |

### `arena`

Run isolated synthetic exercises. League training saves state only when requested. Model-backed runs may incur costs.

`immunity arena [OPTIONS]`

Choose at most one of `--remember`, `--replica-only`, `--league-last`.

| Option | Behavior and values |
|---|---|
| `--surface SURFACE` | Select the workload to evaluate · Default `server` · `server`, `agent`, `exfil`, `enterprise`, `league` |
| `--remember` | Resume and save synthetic league training |
| `--replica-only` | Compare the local replica without training or model calls |
| `--league-last` | Read the last saved league report |
| `--red-models RED_MODELS` | Distinct research profiles for synthetic league exercises. Calls can incur charges · `1`, `2`, `3` |
| `--attacker ATTACKER` | Synthetic exercise generator · Default `search` · `search`, `scanner`, `reader`, `swarm`, `model` |
| `--attacker-provider ATTACKER_PROVIDER` | Provider for model-assisted simulation · Default `atlas` |
| `--attacker-model ATTACKER_MODEL` | Model ID for the isolated simulation |
| `--writer WRITER` | Local synthesis or model-assisted rule generation · Default `synth` · `synth`, `model` |
| `--defender-binary DEFENDER_BINARY` | Compatible CLI executable for the simulated Defender |
| `--defender-model DEFENDER_MODEL` | Model used to propose rules in simulation |
| `--early` | Evaluate early containment during observation in the simulator |
| `--source-decoy` | Enable the synthetic source decoy for the reader exercise |
| `--generations GENERATIONS` | Number of simulated days or league rounds · Default `8` |
| `--profile PROFILE` | Select the input formats accepted by the simulated app · Default `typical` · `strict`, `typical`, `lenient` |
| `--notice NOTICE` | Fraction of the simulated campaign visible to the guard · Default `0.5` |
| `--seed SEED` | Random seed for repeatable exercises · Default `1` |
| `--json` | Emit machine-readable JSON |

### `dream`

Inspect recurring failures and recommendations for future experiments.

`immunity dream [OPTIONS]`

Choose at most one of `--preview`, `--run`, `--topic`, `--months`.

| Option | Behavior and values |
|---|---|
| `--preview` | Evaluate past UTC days without writing results |
| `--run` | Save the daily memory summary |
| `--topic TOPIC` | Inspect the evidence for one topic · `precision`, `coverage`, `transfer`, `collection`, `recovery` |
| `--months` | Show up to five years of monthly counts |

### `evolve`

Compare candidate rules against local evidence and approved examples. Use preview for evaluation only.

`immunity evolve [OPTIONS]`

Choose at most one of `--preview`, `--last`, `--research`, `--invent`, `--lineage`.

| Option | Behavior and values |
|---|---|
| `--preview` | Evaluate without submitting candidates |
| `--last` | Show the latest experiment and its trials |
| `--research` | Inspect the most recent offline search comparison |
| `--invent` | Ask the assigned research model for a new generation and evaluate it |
| `--lineage` | Inspect the learner source and selection history |

### `hypotheses`

Inspect registered predictions and due follow-up evaluations.

`immunity hypotheses [OPTIONS]`

Choose at most one of `--show`, `--before`, `--run`.

| Option | Behavior and values |
|---|---|
| `--show ID` | Inspect one record by identifier |
| `--before BEFORE` | Continue from the previous page cursor |
| `--run` | Run due local comparisons without a model |

### `research-library`

Manage opt-in retrieval of curated public references. Refresh can contact external sites.

`immunity research-library [OPTIONS]`

Choose at most one of `--enable`, `--disable`, `--refresh`, `--lookup`.

| Option | Behavior and values |
|---|---|
| `--enable` | Allow curated public topic lookups |
| `--disable` | Stop retrieval and use of cached external evidence |
| `--refresh REFRESH` | Refresh references due for this topic · `triage`, `context`, `workflow`, `sequence` |
| `--lookup LOOKUP` | Inspect cached evidence · `triage`, `context`, `workflow`, `sequence` |

### `benchmarks`

Register aggregate development evidence and compare predictions to later measurements.

`immunity benchmarks [OPTIONS]`

Choose at most one of `--ingest`, `--propose`, `--show`, `--results`, `--observe`.

| Option | Behavior and values |
|---|---|
| `--ingest JSON` | Register aggregate development evidence |
| `--propose` | Spend one authorized research call on a proposal |
| `--show ID` | Inspect one record by identifier |
| `--results ID` | Compare paired results with the registered prediction |
| `--observe ID JSON` | Record independent measurements |

### `observer`

Study review scores from independently labelled central signals. Approved scores are advisory.

`immunity observer [OPTIONS]`

Choose at most one of `--enable`, `--automatic`, `--disable`, `--cases`, `--field-report`, `--pending`, `--label`, `--start`, `--freeze`, `--request-review`, `--research`, `--brief`, `--submit`, `--assess`, `--approve`, `--discard`, `--withdraw`.

| Option | Behavior and values |
|---|---|
| `--enable` | Enable manual collection |
| `--automatic` | Enable scheduled collection, studies and budgeted model calls |
| `--disable` | Pause collection, scoring and research |
| `--cases` | Inspect recent signed signal summaries |
| `--field-report` | Compare stored predictions with earlier human verdicts |
| `--pending` | Show signals awaiting individual review |
| `--label ID VERDICT` | Record `normal` or `incident` for one signal |
| `--start` | Reserve disjoint cohorts before evaluation |
| `--freeze` | Freeze the manually selected candidate |
| `--request-review` | Request human approval through the outbox |
| `--research` | Run one authorized research turn |
| `--brief` | Export an aggregate research brief |
| `--submit JSON` | Evaluate an offline proposal |
| `--assess` | Evaluate the frozen selection on independent cases |
| `--approve PROOF` | Enable advisory scores after review |
| `--discard ID` | Archive the current study |
| `--withdraw PROOF` | Deactivate the approved component |

### `workflow`

Study event sequences and review business workflow forecasts.

`immunity workflow [OPTIONS]`

Choose at most one of `--study`, `--collect`, `--metrics`, `--forget`, `--follow`, `--unfollow`, `--research`, `--assess`, `--show`, `--approve`, `--withdraw`.

| Option | Behavior and values |
|---|---|
| `--study FIT DEV TEST` | Register separate training, development and test data |
| `--knowledge JSONL` | Use a local JSONL file of named relationships |
| `--tenant TENANT` | Tenant identifier |
| `--share-symbols` | Share named terms and relevant facts with the research provider |
| `--collect TENANT` | Queue completed workflows for a tenant |
| `--metrics TENANT` | Show daily forecast errors and unknown operations |
| `--forget ID` | Remove a stored history or inactive study |
| `--follow TENANT` | Start recurring studies for a tenant |
| `--unfollow TENANT` | Stop collecting future studies for a tenant |
| `--research ID` | Run research for this study |
| `--assess ID` | Evaluate the frozen selection on independent cases |
| `--show ID` | Inspect one record by identifier |
| `--approve ID PROOF` | Activate advisory forecasts only |
| `--withdraw ID` | Deactivate the approved component |

### `signals`

Propose detector programs, record independent results and review activation.

`immunity signals [OPTIONS]`

Choose at most one of `--ingest`, `--propose`, `--show`, `--grade`, `--observe`, `--review`, `--approve`, `--withdraw`.

| Option | Behavior and values |
|---|---|
| `--ingest JSON` | Register aggregate development evidence |
| `--propose` | Spend one authorized research call on a proposal |
| `--show ID` | Inspect one record by identifier |
| `--grade ID JSON` | Record development scores |
| `--observe ID JSON` | Record independent measurements |
| `--review ID` | Inspect eligible programs and paired evidence |
| `--approve ID KEY PROOF` | Approve the specified candidate with the requested proof |
| `--withdraw KEY` | Deactivate the approved component |

### `web-profile`

Fit, validate, activate or roll back a site-specific HTTP model.

`immunity web-profile [OPTIONS]`

Choose at most one of `--prepare`, `--retrain`, `--rollback`, `--watch`, `--stage`, `--correct`, `--stop-watch`, `--refresh`, `--discard`, `--show`, `--approve`, `--withdraw`.

| Option | Behavior and values |
|---|---|
| `--prepare PREPARE` | Fit a candidate for the selected HTTP profile · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension` |
| `--retrain RETRAIN` | Compare a retrained profile without replacing the active one · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension` |
| `--rollback PROOF` | Restore the preceding approved profile |
| `--watch DIRECTORY` | Watch a private training directory on the Defender cycle |
| `--stage STAGE` | Copy a training release into the watched directory · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension`, `correction` |
| `--correct JSONL` | Evaluate corrections from confirmed false positives |
| `--stop-watch` | Stop automatic evaluation |
| `--refresh` | Evaluate a new local release immediately |
| `--discard PROOF` | Discard the pending proposal |
| `--regression JSONL` | Add an earlier validation cohort in its original order · Repeatable |
| `--show ID` | Inspect one record by identifier |
| `--approve PROOF` | Approve the specified candidate with the requested proof |
| `--withdraw PROOF` | Deactivate the approved component |
| `--study ID PROGRAM` | Use the named research program and study ID |
| `--train JSONL` | Trusted training examples |
| `--calibrate JSONL` | Separate clean data for calibration |
| `--validate JSONL` | Labelled independent requests for evaluation |

### `web-users`

Inspect masked account history and review changes in authenticated usage.

`immunity web-users [OPTIONS]`

Choose at most one of `--show`, `--accept`, `--forget`.

| Option | Behavior and values |
|---|---|
| `--show REF` | Inspect one record by identifier |
| `--accept REF PROOF` | Accept a reviewed account change using its proof |
| `--forget REF` | Remove a stored history or inactive study |

## Offline review

[Guide](README.md) · [Back to commands](#cli-reference)

### `gaps`

Reconcile existing detector decisions with independent reviews and test an advisory correlation. See [input formats and approval boundaries](gaps.md). Available in the source tree. Only `--ai` requests a model completion.

```text
immunity gaps demo DIRECTORY
immunity gaps export DIRECTORY --start TIME --end TIME --tool NAME [--tool NAME ...]
immunity gaps audit DIRECTORY [--show-references]
immunity gaps propose TRAINING (--local | --ai) --out CANDIDATE
immunity gaps verify TRAINING VALIDATION --candidate CANDIDATE [--show-references] [--html REPORT]
immunity gaps shadow TRAINING VALIDATION INCOMING --candidate CANDIDATE --out QUEUE
```

### `flow-review`

Compare network review priorities on completed windows.

`immunity flow-review [OPTIONS] [INPUT]`

Choose at most one of `--show-references`, `--review-sample`.

| Option | Behavior and values |
|---|---|
| `--labels LABELS` | Separate labels for retrospective evaluation |
| `--timeline` | Include first hits and time-based comparisons |
| `--queue` | Compare two reviews per completed hour |
| `--queue-from HOUR` | Start queue evaluation at this Unix hour. Earlier records provide history |
| `--journal JOURNAL` | Private directory for one review history |
| `--show-references` | Include local aliases and supporting references |
| `--review-sample N` | Select up to 200 unlabelled cases for blind review · Default `0` |

### `incident-review`

Compare review queues for grouped incident records.

`immunity incident-review [OPTIONS] [INPUT]`

| Option | Behavior and values |
|---|---|
| `--reference REFERENCE` | Separate historical alerts used for frequency estimates |
| `--journal JOURNAL` | Private directory for one review history |
| `--labels LABELS` | Separate labels for retrospective evaluation |
| `--feedback FEEDBACK` | Dated operator verdicts for delayed review |
| `--show-references` | Include local aliases and supporting references |

### `review-cycle`

Replay daily reviews with delayed operator feedback.

`immunity review-cycle --profile PROFILE [OPTIONS] [INPUT]`

| Option | Behavior and values |
|---|---|
| `--profile PROFILE` | Review profile · **Required** · `nad-control`, `nad-authored`, `guide-control`, `guide-authored` |
| `--journal JOURNAL` | Private directory for one review history |
| `--feedback FEEDBACK` | Dated operator verdicts for delayed review |
| `--show-references` | Include local aliases and supporting references |

### `access-review`

Prioritize pseudonymous sign-in summaries offline.

`immunity access-review [OPTIONS] INPUT`

Choose at most one of `--compare-budget`, `--compare-relations`.

| Option | Behavior and values |
|---|---|
| `--compare-budget` | Compare moving a daily allowance of 30 reviews across three periods |
| `--compare-relations` | Compare timed contact summaries with the original account score |
| `--contacts-per-account CONTACTS_PER_ACCOUNT` | Ranked contacts shown per account in relationship mode · `1`, `3` |
| `--markers MARKERS` | Separate exercise markers for budget comparison |
| `--show-references` | Include local aliases and supporting references |

### `workday-review`

Rank accounts using five streams of daily activity.

`immunity workday-review [OPTIONS] INPUT`

| Option | Behavior and values |
|---|---|
| `--compare-load` | Carry unused daily reviews through Sunday in a separate simulation |
| `--journal JOURNAL` | Private directory for one review history |
| `--show-references` | Include local aliases and supporting references |

## Enterprise commands

[Guide](enterprise.md) · [Back to commands](#cli-reference)

### `onboard`

Register systems, configure connectors and inspect operation coverage.

`immunity onboard [COMMAND] --help`

[All 80 subcommands](cli-onboard.md)

### `control`

Manage signed evidence, independent approval, site policy and recovery.

`immunity control [--config FILE] OPERATION --help`

[All 49 subcommands](cli-control.md)

| Option | Behavior and values |
|---|---|
| `--config FILE` | Use a trusted local JSON file in place of the control block |

---

[Operator manual](README.md) · [Deployment](deployment.md) · [Security](../SECURITY.md)
