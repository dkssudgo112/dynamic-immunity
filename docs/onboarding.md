# Register a system and learn its adapter

`immunity onboard` offers a single adapter, [new or existing Collector](telemetry.md), [management directory](managed-assets.md), [backup repository](recovery.md) or inventory pass. Use option 1 or `immunity onboard wizard` for the adapter flow below.

Choose option 7 for [native host audit](host-audit.md), 8 for [PostgreSQL and MySQL catalogs](databases.md), 9 for [direct database client views](database-views.md), 10 for [local QEMU virtual machines](virtualization.md), 11 for [Apache Guacamole desktops](guacamole.md) or 12 for [managed HTTP and TCP services](mesh.md).

For server-first protocols, live session withdrawal and existing Unix clients choose option 13, [continuous TCP access](stream-access.md). For local Windows pipe clients, see [Windows enrollment](windows-stream.md).

For an unfamiliar product, install [the connection skill](connecting-products.md) in its workspace. Option 14 prepares an independent inventory to compare expected assets and operation checks.

For a CMDB export, multiple product feeds or an audit directory, start with [inventory reconciliation](inventory.md).

Use [AI setup](ai-gateway.md) in the same home to grant `adapter` and optionally `adapter_review`. Select `--provider defender` and optionally `--reviewer PROFILE`. Legacy provider and model overrides below apply to installations without managed profiles.

[한국어 운영 가이드](onboarding.ko.md) · [Operator skill](../.agents/skills/immunity-onboard/SKILL.md) · [Implementation](../src/dynamic_immunity/onboarding/) · [Tests](../tests/test_onboarding.py)

Dynamic Immunity can learn to read an unfamiliar product's JSON events. It identifies the account, time and operation, learns ordinary workflows and proposes restrictions backed by reviewed incidents. The product owner supplies the trustworthy events, authentication and a hook that can stop the operation. The adapter has no product credentials or authority to install that hook.

<p align="center">
  <a href="assets/onboarding.svg"><img src="assets/onboarding.svg" alt="Samples flow from the product to the adapter, learner, Arena, administrator and pilot. The verified release reaches a local guard that checks each operation." width="100%"></a>
</p>

Start at the center. Follow the samples upward and clockwise to see the release process. Live requests go left to the local guard. [Archify source](diagrams/onboarding.json)

## Reproduce a complete rollout

From the repository root with Python 3.10+ and OpenSSH supporting Ed25519 signatures, run the following commands.

```bash
python -m pip install -e .
python scripts/onboard_lab.py --schema-change
```

Allow about two minutes. This [isolated lab](../scripts/onboard_lab.py) uses temporary homes and keys, synthetic approvals, real OpenSSH signatures and a signed loopback HTTP check. It tests behavior before and after a new batch export code appears, then forces a service failure and verifies the previous decisions. The default run uses local generation without an API key. Adding `--provider openai --model gpt-5.4-mini` authorizes paid model calls in the design process with `OPENAI_API_KEY`.

| Recorded model run | Original on second panel | Revised on second panel |
|---|---:|---:|
| [New restricted workflow, same decoder](../benchmarks/results/onboarding.json) | 56 / 68 | 68 / 68 |
| [New operation encoding and workflow](../benchmarks/results/onboarding-upgrade.json) | 56 / 84 | 84 / 84 |

The second run originally missed 12 restrictions and failed to decode 16 records. After regeneration it classified 56 ordinary and 28 restricted workflows correctly. Decoder errors receive no credit. The panels use distinct principals and case IDs from the same synthetic generator. These are regression cases with limited coverage. They cannot establish production accuracy. The test suite replays both archived model programs offline.

## Start with observation

Keep all configurations, logs, keys and exchange files outside a public checkout. In a private directory, create `designer.json` with a relative path to a JSON array of reviewed records.

```json
{"spec":{"tenant":"example","system":"ledger"},"training":"training.json"}
```

Each row has `id`, `actor`, `time` (UTC seconds), `target`, `label` (`normal` or `incident`) and the native `event` object. The application or reviewer supplies the correct identity and operation independently of the event. See the [example records](../src/dynamic_immunity/demo/onboarding.py). Reserve the newest principal per operation and outcome for evaluation and retain at least two other principals in each group. Supply normal cases for every operation, including near matches for each restriction. Normal-only panels can establish a baseline. A new combination by itself cannot justify a restriction.

```bash
immunity onboard discover records.json --openapi openapi.json
immunity --home DESIGN_HOME onboard register designer.json
immunity --home DESIGN_HOME onboard status designer.json
immunity --home DESIGN_HOME onboard list
```

`discover` accepts an array of native events. A local [OpenAPI 3 document](https://spec.openapis.org/oas/v3.1.1.html#operation-object) is optional. No server or reference is fetched. `register` infers observation targets when omitted and runs an initial Arena trial. The registered design job runs with `immunity --home DESIGN_HOME defender run`. A standalone `onboard watch designer.json` can also drive it. Run one design worker per home. Use `onboard remove ID` to unschedule Defender work only.

The engine first checks [built-in readers](../src/dynamic_immunity/control/adapters.py) against the training rows. Otherwise it generates a new `adapt(fields)` function. The model receives anonymous integer examples and operation numbers. Field names, literals, actors, incident labels and API documents stay local. Nothing limits the calls of a day unless `calls_per_day` does. An author that fails on the same examples is asked again after five minutes, and after twice as long each further time, up to a day. Whoever runs it by hand does not wait. The [value interpreter](../src/dynamic_immunity/immune/program.py) has a 2,048-step budget per decoder call and no file, network or shell interface.

Limit the system to one [operation domain](../src/dynamic_immunity/control/model.py), up to 16 operations, 512 examples per panel, 12 categorical fields and eight values per field. If needed, set `spec.actor`, `spec.time` and `spec.fields` to explicit paths such as `/trace/0/member`. The path syntax is a subset of [JSON Pointer](https://datatracker.ietf.org/doc/html/rfc6901). Keep only safe categories. Low-cardinality hashes and paths may reveal information.

## Generate a product client

Run `immunity onboard` in a terminal for guided setup. The [Korean walkthrough](connectors.ko.md) covers each role and includes a [paired example](../src/dynamic_immunity/demo/onboarding.py). Here is the local, non-interactive example.

```bash
immunity --home .immunity/lab onboard wizard .immunity/example --non-interactive --example --register
immunity --home .immunity/lab onboard providers
python scripts/onboard_lab.py --integration --schema-change
```

The wizard writes a private configuration, an observation candidate when requested and a generated Python SDK for paired OpenAPI examples. It refuses to overwrite an existing directory. A failed first trial leaves the files available for repair without scheduling retries. Correct the settings and run `onboard register` again.

The provider inventory checks installation, required options and API configuration. `unchecked` means inference has yet to be tested. `immunity onboard providers --probe codex` makes one potentially billable call on synthetic data. CLI authors are `codex`, `claude`, `agy` and `gemini`. They run in empty directories with restricted CLI options. Use a dedicated account because CLI login state and parts of the user's home can still be accessible. Automated Claude Code calls require `IMMUNITY_CLAUDE_CLI_API_KEY` in the designer environment. API authors are `openai`, `anthropic` and `google`. Use `--model` or `--reviewer-model` where required.

```bash
immunity --home DESIGN_HOME onboard wizard PRIVATE_DIR --non-interactive \
  --tenant example --system ledger --training reviewed.json --openapi api.json \
  --provider codex --fallback agy --reviewer claude --calls-per-day 6 --register
```

Only explicitly selected authors can spend the design budget. Failed attempts and fallback count too. The second provider independently decodes the same training examples without seeing the first solution. Both decoders must agree on the reviewed examples. Live disagreement triggers drift handling. To use the existing Defender configuration, set `--provider defender` and specify `defender.roles.adapter`. Scheduled learner generation has a separate [research role](defender.md#model-authored-research).

Attach `request` to each row with `operation` (OpenAPI operation ID) and `body` (a JSON object). The wizard infers operation mappings from these pairs. Specify `--source` if more than one GET could provide audit data. A separate `project(fields)` program maps request fields to the policy's event columns. The validator independently derives the same indices. Ambiguous columns need explicit path mappings in `spec.integration.fields`. The [local compiler](../src/dynamic_immunity/onboarding/kit.py) creates actual Python methods for each operation. The generated module contains fixed client code and a binding manifest. Model programs run only through the restricted interpreter.

For deployment, include the reviewed OpenAPI document, `integration`, `targets`, `mode` and any `reviewer` in the signed registration spec. Use `onboard prepare` or `onboard wizard PRIVATE_DIR --intent intent.json --training training.json --provider codex --non-interactive`. The application imports `Product` from the generated `sdk.product` module. Give it an operator-pinned origin, key names and a native authorization callback.

```python
from sdk.product import Product

ledger = Product("https://ledger.example.org", service_env="LEDGER_SERVICE",
                 gate_env="DI_SITE_CLIENT", port=9192, authorize=application_authorizes)
result = ledger.call_exportReport(authenticated_actor, request_body)
```

The application implements `application_authorizes(actor, operation, body)`. A call requires both an explicit native grant and a signed local pass for the same frozen payload under the active gate contract. A separate `before_exportReport` hook supports an existing trusted client. Observation, a missing release or an unavailable guard prevents dispatch through this SDK. Keep the original application path during shadow evaluation.

For a separate reader, `immunity onboard pull spec.json PRIVATE_INBOX --origin https://ledger.example.org --key-env LEDGER_READER` saves a private snapshot pending human labels. Add `--interval 60` to poll. Duplicate snapshots are ignored. Rotate the inbox after 128 files. Use distinct random keys of at least 32 bytes for the reader, service and local guard. Audit GET must return a JSON array or an object with one array property. The client ignores spec server URLs, refuses redirects and permits HTTP only on IPv4 loopback. See [dynamic parameters, pagination, OAuth refresh and non-HTTP plugins](extensions.md).

The [recorded CLI run](../benchmarks/results/onboarding-cli.json) used Codex for both functions and Claude Code for the second decoder. Each generation delivered one ordinary export and withheld three forbidden or malformed operations from the loopback API. [Regression tests](../tests/test_product_kit.py) replay the programs without credentials.

## Approve and roll out

1. Supply `intent.json` with `spec`, `trust` and `node` as in the [configuration example](onboarding.ko.md#4-독립-검증과-관리자-승인). Vetoes require `mode: gate` and explicit `targets`. Pin five distinct, comment-free Ed25519 public keys. `immunity onboard prepare intent.json roles` writes six inactive templates. Use separate users, homes and private keys. Transfer only the appropriate signed files and candidate through a protected exchange directory. Set up file permissions and transport yourself.
2. Run each role with `immunity --home ROLE_HOME onboard watch roles/ROLE.json` or use `step` for one cycle. The designer creates candidates. The validator independently replays training, held-out and private review cases before signing. Use disjoint principals and case IDs for training, validation, pilot and site cases. Validator, pilot and site share a random `DI_PANEL_KEY` of at least 32 bytes for overlap checks.
3. In the approval home, inspect `onboard review roles/approver.json`. After a decision in an [authorized channel](channels.md) or `approvals approve TICKET --by REVIEWER`, explicitly run `onboard sign roles/approver.json TICKET /private/approval.key`. An unanswered, expired ticket requires manual `onboard renew roles/approver.json`. Validation expires for new deployment after 24 hours. Repeat the independent check with `onboard renew roles/validator.json` in the validator home.
4. The publisher signs a pilot release. A site-owned health monitor must atomically supply `node`, `system`, `at` (UTC seconds), `revision` and `ok` every 5–10 seconds. A pilot must pass local replays and span at least two different healthy measurements over `soak_seconds` (default 60, minimum 30). Only a signed pilot report can unlock a fleet release. Pre-stage probe arrays by revision using `{"1": [...], "2": [...]}`. Service failure, expired health or failed replay rolls that node back. Check `onboard status` for the active and withdrawn revisions.
5. Add `--port 9192` to the site worker for signed checks on loopback. Provision a separate random `DI_SITE_CLIENT` key of at least 32 bytes for the local app. Use a different key for `DI_PILOT_CLIENT`. After native authorization and before executing an operation, call the SDK with authenticated context. The event timestamp must be within five seconds. The Base64 request must fit 8,192 characters.

```python
from dynamic_immunity.control.client import permits_record

site = {"port": 9192, "tenant": "example", "system": "ledger", "key_env": "DI_SITE_CLIENT"}
if not permits_record(site, raw_event, actor=authenticated_identity, target="service.export"):
    raise PermissionError("Local check refused this operation")
```

The SDK returns false on transport or authentication failure. In shadow mode, record the result without enforcing it. In active mode a missing identity, mismatched operation or missing condition field causes a veto. An active gate can also emit a signed, minimized signal for the [enterprise control plane](enterprise.md) with `onboard collect`.

## Continue learning

Set `feedback` on the designer and validator to the same reviewed JSONL feed. Only complete lines enter training. Previously verified normal patterns and restrictions must survive. New behavior requires an independent improvement. Every six hours by default the designer also tests an alternative program without new traffic. Set `research: true` to use the configured provider for those trials. A speed-only change needs identical outputs over the entire input vocabulary including unknown values (at most 4,096 vectors), fewer interpreter steps on both panels and a fresh approval. In the local regression case this reduced steps from 1,152 to 1,056 for 56 records across an input space of 729 vectors. Measure wall-clock latency separately.

The project provides the local decision service and adapter lifecycle. Product-specific plugins, authoritative labels, health signals, transport between roles and coverage of every execution path remain deployment responsibilities.
