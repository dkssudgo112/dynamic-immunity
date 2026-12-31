# AI setup and gateway

[한국어 운영 가이드](ai-gateway.ko.md) · [Catalog](../src/dynamic_immunity/defender/catalog.py) · [Policy](../src/dynamic_immunity/defender/gateway.py) · [Tests](../tests/test_ai_gateway.py)

## Install and verify

Run `immunity init --ai` for a new installation or `immunity ai setup` in an existing home. Use the account that runs the worker. Specify `immunity --home HOME ai …` for a particular installation. The gateway runs in process and requires no new listening port.

1. Select `local` for numeric loopback, `routed` for explicitly chosen destinations including remote HTTPS and logged-in CLIs, or `off` to stop inference. A loopback service can itself forward traffic. Check its settings separately.
2. Choose a preset, name the profile, and select a credential source. `immunity ai catalog` detects installed commands and known environment variables without starting a CLI or making a network request.
3. Enter a model ID. For supported endpoints, `?` explicitly requests the model list. Choose a model by number or ID. A gateway may allow inference without allowing listing.
4. Choose roles, data permissions, tool permissions and limits. Review the entire plan. A new managed plan replaces legacy automatic selection.
5. Verify a random challenge before saving. A failed test leaves the previous configuration in place. Skipping this step leaves the profile unchecked but eligible. A successful check establishes that a text request worked at that time. Each retry can incur charges.

```bash
immunity ai status
immunity ai test all
immunity ai usage --days 7
```

For automated setup, choose **one** of the examples below. Use an installed or account-enabled model ID.

```bash
immunity ai add desk --provider ollama --model MODEL_ID --mode local \
  --roles triage,investigate,advisory --actions notify,propose --probe

immunity ai add private --provider custom --url https://ai.example.org/v1 \
  --model MODEL_ID --key-env CORP_AI_KEY --mode routed \
  --roles investigate,review,adapter --actions notify,propose --probe

immunity ai add scientist --provider openai-responses --model gpt-5.4-mini \
  --key-env OPENAI_API_KEY --roles research --mode routed --probe
```

## Providers and authentication

The 47 presets include CLI, cloud, loopback and custom routes. They declare request formats and defaults. Confirm actual accounts with `ai test PROFILE`. The [live challenge record](../benchmarks/results/ai-gateway-live.json) covers four routes. The [separate process test](../benchmarks/results/ai-gateway-lab.json) covers key rotation and budget enforcement on loopback.

| Protocol | Selection and endpoint |
|---|---|
| CLI | `codex`, `agy` and `gemini` use the CLI's own sign-in. `claude` needs a dedicated API key. The defaults never import session tokens from another tool. |
| [Chat Completions](https://platform.openai.com/docs/api-reference/chat/create) | `openai`, compatible providers such as Groq, OpenRouter, DeepSeek, Mistral, hosted gateways, and `custom`. The gateway appends `/chat/completions`. |
| [OpenAI Responses](https://platform.openai.com/docs/api-reference/responses/create) | `openai-responses` and `custom-responses` append `/responses` with `store: false`. |
| [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) | `anthropic` and `custom-messages` append `/messages` to a prefix including `/v1`. Managed HTTP uses the standard library. |
| [Gemini](https://ai.google.dev/api/generate-content) and [Vertex](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/model-reference/inference) | `google`, `custom-gemini` and `vertex` append `/models/ID:generateContent`. Supply a Vertex publisher base URL and a bearer token reference. Refresh tokens outside the gateway. |
| [Azure OpenAI](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/api-version-lifecycle) | `azure` uses a resource-specific `/openai/v1` base, deployment name and API key. |
| [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html) | Install `.[bedrock]`, choose `--auth aws:PROFILE --region REGION` and a supported model ID. AWS SDK credential discovery is specific to that profile. |
| [Ollama](https://docs.ollama.com/api/chat) and local gateways | `ollama` uses `/api/chat`. `lmstudio`, `vllm`, `llamacpp`, `localai`, `mlx` and `litellm` use chat completions. Override a loopback preset's base or select a custom protocol for private HTTPS. |

Keep secret values out of command arguments. Use `--key-env NAME`, `--key-file /private/path`, `--auth dotenv:NAME:/private/path` or `--auth keyring:ID`. Only a single literal variable is read from a dotenv file. POSIX files must be regular, private, owned by the current user and have a single link. `--no-auth` requires numeric loopback. Use dedicated credentials for each destination.

`--prompt-key` accepts hidden input and `--key-stdin` reads a raw key. The default on POSIX writes a private plaintext file under `ai-keys/` with mode 0600. Select `--storage keyring` for the OS keyring, the default on Windows. Install `.[keyring]` and enable a supported native backend. Existing keyring entries use the service name `dynamic-immunity`. `ai auth NAME --key-env NEXT --append` adds a fallback. Repeat `--auth` to set an explicit order. Replacing or detaching a profile leaves previously stored credentials intact. Retire them at their source.

## Roles and actions

<p align="center">
  <a href="assets/ai-gateway.svg"><img src="assets/ai-gateway.svg" alt="The AI gateway checks an investigation’s route, permitted data, credentials, and budget before calling a model. The worker checks permissions again before acting on a tool request." width="100%"></a>
</p>
<p align="center"><sub>For example, a profile can read selected incident data and propose a rule without permission to quarantine a client.</sub></p>

Managed routes are strict allowlists. API data follows the role. Program inputs and outputs still undergo the application's own verification and approval checks.

| Role | Data permission | Material |
|---|---|---|
| `triage`, `investigate`, `review` | `events` | Selected event samples, principals, decisions, evidence, investigation tool results, where and why the survey found the weakness a rule guards, and for `immunity experience` ordinary requests and the cases of other services |
| `advisory` | `advisories` | Advisory, package versions, selected stack and routes |
| `research` | `research` | Previous code, synthetic diagnostic and aggregate outcomes |
| `adapter`, `adapter_review` | `examples` | Numeric examples and field correspondences |
| `normal_check` | `synthetic` | Catalog of normal client profiles |
| `arena`, `demo` | `simulation` | Explicit sandbox and demo inputs |
| `survey` | `source` | Selected source and configuration text, drafted code fixes under review, and requests that showed a weak spot † |
| `patch` | `workspace` | A separate writable Git worktree for Codex or Claude Code, and requests that showed a weak spot † |

† Only if every profile on that route may also see `events`. Otherwise the model gets the page and the kind of weakness.

`survey` plus `workspace` enables a CLI to read the project directly. The file packer's path exclusions do not apply to that access. Source files and incident samples may contain sensitive information. Use a limited service account and an approved workspace. Model action grants are `notify` for operator messages and approval requests, `propose` for defensive candidates, and `contain` for tightening client or engine state. A role can still perform its own job, such as reviewing a candidate. The wizard grants `survey`, and `patch` to `codex` and `claude`, only together with [the folder of the source code](deployment.md#code-fixes). For an API it then raises the common limits to 16,384 output tokens and 200,000 input bytes, which a review needs. The plan shows both before it is saved. System alerts and independent human signatures retain their own controls.

```bash
immunity ai edit private --allow events,examples,research
immunity ai route research scientist private
immunity ai route review
immunity ai edit scientist --model MODEL_ID --probe
immunity ai auth scientist --key-env OPENAI_API_KEY --probe
immunity ai off
immunity ai policy --mode routed
```

These routing commands assume both profiles have already been added. An empty route disables that role. Keep a review route and a distinct reviewer when independent approval is required. Configured review without an available second model holds promotion. `onboard wizard --provider defender` selects the adapter route. `--reviewer NAME` additionally selects a separate approved `adapter_review` profile. Explicit profile flags cannot override the configured model or use an unlisted profile. Research runs on the worker's normal evolution schedule when enabled. `evolve --invent` requests a generation immediately. `check-normal --provider defender` uses the normal-check route.

## Costs and deployment

```bash
immunity ai policy --daily-usd 20 --max-input-bytes 64000 --max-output-tokens 2048
immunity ai edit scientist --input-per-million 1 --output-per-million 4 --daily-usd 2
immunity ai usage --days 30
```

Prices above are examples. Supply operator prices in USD per million tokens or `--flat-usd` per invocation. By default one request may have 128,000 input bytes and 4,096 output tokens, and nothing limits a day. Setup asks for a daily ceiling in USD. `--daily-calls` and `--daily-tokens` set others, by UTC day. Per-profile and shared limits apply together. Each attempted request reserves budget before dispatch. Reported token counts replace the estimate on success. Unavailable usage and failed requests retain a conservative reservation. An unpriced call prevents applying a USD cap in that scope for the same day. Price calls before the first test. CLIs require a flat price under a cost cap and are denied under `--daily-tokens` because their internal token counts cannot be enforced. `ai policy --clear daily_tokens` removes a global override. Apply billing limits at the provider too. In-process estimates do not enforce downstream billing or the cost of tools an external agent uses independently.

The `immunity.db.ai` ledger tracks usage by role and profile over a 90-day window without prompts, responses or key values. The dashboard and `immunity_ai_daily_*` metrics expose aggregates. An operator can also limit runs of the Defender, research and adapter authors ([what it costs](deployment.md#what-it-costs)).

Changes replace `defender.gateway` and its provider list in the chosen home's `config.json` atomically. Restart workers after changes. Stale workers reject new calls. An already dispatched request can finish. Existing installations without gateway settings retain legacy discovery when `providers` is missing or contains `auto`. An explicit empty list disables legacy selection. Fresh `immunity init` starts without providers when setup is skipped. `ai off` affects the installation's model calls. Separate homes, the user’s own coding agent, advisory feeds and notification delivery have independent permissions.

## Design references

The design was informed by a local OpenClaw checkout at `7f94d6aa5`. See the separation of [discovery and consent](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/commands/onboard-inference.ts), [credential priority](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/agents/auth-profiles/order.ts), [secret references](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/secrets/resolve.ts) and [model probes](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/commands/models/list.probe.ts). The Python gateway uses its own policy, ledger and transports. It does not read OpenClaw accounts.
