# `immunity onboard` · Product integration

**English** · [한국어](cli-onboard.ko.md) · [Dynamic Immunity](../README.md) · [Operator manual](README.md) · [CLI reference](cli.md) · [control](cli-control.md)

Use the interactive wizard with `immunity onboard`. For automation, select a subcommand below. Discovery and observation do not grant authority to block. A product must call the approved gate before the operation runs.

```text
immunity [--home HOME] onboard COMMAND [ARGUMENTS] [OPTIONS]
immunity onboard wizard --help
```

Brackets mark optional arguments. Braces list alternatives. An ellipsis accepts additional values. Append `-h` or `--help` to inspect a command. Defaults shown here are parser defaults. A command may impose additional requirements for a selected mode.

| Task | Jump to command |
|---|---|
| [Product registration](#product-registration) | [`wizard`](#onboard-wizard) · [`discover`](#onboard-discover) · [`prepare`](#onboard-prepare) · [`inspect`](#onboard-inspect) · [`register`](#onboard-register) · [`list`](#onboard-list) · [`status`](#onboard-status) · [`step`](#onboard-step) · [`watch`](#onboard-watch) · [`review`](#onboard-review) · [`renew`](#onboard-renew) · [`sign`](#onboard-sign) · [`check`](#onboard-check) · [`collect`](#onboard-collect) · [`remove`](#onboard-remove) |
| [Custom adapters](#custom-adapters) | [`fields`](#onboard-fields) · [`adapter`](#onboard-adapter) · [`adapter-test`](#onboard-adapter-test) · [`skill`](#onboard-skill) · [`plugins`](#onboard-plugins) · [`plugin-install`](#onboard-plugin-install) · [`providers`](#onboard-providers) · [`kit`](#onboard-kit) · [`pull`](#onboard-pull) · [`oauth-init`](#onboard-oauth-init) · [`oauth-status`](#onboard-oauth-status) |
| [Inventory and coverage](#inventory-and-coverage) | [`connect`](#onboard-connect) · [`receive`](#onboard-receive) · [`connections`](#onboard-connections) · [`coverage-config`](#onboard-coverage-config) · [`coverage`](#onboard-coverage) · [`member-id`](#onboard-member-id) · [`fleet-draft`](#onboard-fleet-draft) · [`fleet-config`](#onboard-fleet-config) · [`fleet-gate-config`](#onboard-fleet-gate-config) |
| [OpenTelemetry](#opentelemetry) | [`telemetry-config`](#onboard-telemetry-config) · [`telemetry-check`](#onboard-telemetry-check) · [`telemetry-bind`](#onboard-telemetry-bind) · [`telemetry-id`](#onboard-telemetry-id) |
| [Hosts and sessions](#hosts-and-sessions) | [`host-config`](#onboard-host-config) · [`host-check`](#onboard-host-check) · [`host-bind`](#onboard-host-bind) · [`session-config`](#onboard-session-config) · [`ship`](#onboard-ship) · [`driver`](#onboard-driver) · [`monitor`](#onboard-monitor) |
| [Databases](#databases) | [`database-config`](#onboard-database-config) · [`database-check`](#onboard-database-check) · [`database-apps`](#onboard-database-apps) · [`database-views`](#onboard-database-views) |
| [Cache and SQL inspection](#cache-and-sql-inspection) | [`cache-module`](#onboard-cache-module) · [`cache-acl`](#onboard-cache-acl) · [`cache-stats`](#onboard-cache-stats) · [`script-review`](#onboard-script-review) · [`script-id`](#onboard-script-id) · [`statement-id`](#onboard-statement-id) |
| [TCP sessions and clients](#tcp-sessions-and-clients) | [`stream-config`](#onboard-stream-config) · [`stream-check`](#onboard-stream-check) · [`stream-profile`](#onboard-stream-profile) · [`stream-socket`](#onboard-stream-socket) · [`stream-agent-profile`](#onboard-stream-agent-profile) · [`stream-windows-init`](#onboard-stream-windows-init) · [`stream-endpoint`](#onboard-stream-endpoint) · [`stream-agent`](#onboard-stream-agent) |
| [Envoy and ingress](#envoy-and-ingress) | [`mesh-config`](#onboard-mesh-config) · [`mesh-check`](#onboard-mesh-check) · [`mesh-proxy`](#onboard-mesh-proxy) · [`haproxy-spec`](#onboard-haproxy-spec) · [`haproxy-config`](#onboard-haproxy-config) · [`haproxy-agent`](#onboard-haproxy-agent) · [`pod-spec`](#onboard-pod-spec) · [`pod-config`](#onboard-pod-config) · [`pod-admission`](#onboard-pod-admission) |
| [Virtual machines](#virtual-machines) | [`libvirt-config`](#onboard-libvirt-config) · [`libvirt-check`](#onboard-libvirt-check) |
| [Remote desktops](#remote-desktops) | [`guacamole-config`](#onboard-guacamole-config) · [`guacamole-check`](#onboard-guacamole-check) · [`guacamole-build`](#onboard-guacamole-build) |
| [Backup and recovery](#backup-and-recovery) | [`restic-draft`](#onboard-restic-draft) · [`restic-config`](#onboard-restic-config) |

## Product registration

[Guide](onboarding.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard wizard`

Guide system registration or run unattended with explicit options.

`immunity onboard wizard [OPTIONS] [DIRECTORY]`

| Option | Behavior and values |
|---|---|
| `--tenant TENANT` | Tenant identifier |
| `--system SYSTEM` | System identifier |
| `--training TRAINING` | Reviewed training data |
| `--intent INTENT` | Specification, trust settings and nodes for the role templates |
| `--openapi OPENAPI` | Local OpenAPI document |
| `--plugin PLUGIN` | Built-in plugin ID or reviewed manifest path |
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input |
| `--source SOURCE` | Operation ID of the paired audit GET |
| `--provider PROVIDER` | Select local generation, Defender or an approved author |
| `--fallback FALLBACK` | Fallback author · Repeatable |
| `--reviewer REVIEWER` | Independent reviewer |
| `--reviewer-model REVIEWER_MODEL` | Model used for independent review |
| `--model MODEL` | Model identifier |
| `--calls-per-day CALLS_PER_DAY` | Daily authoring call limit · None by default |
| `--research` | Opt in to scheduled research calls |
| `--example` | Prepare synthetic observation data locally |
| `--register` | Test the design and schedule it now |
| `--non-interactive` | Require explicit input without interactive prompts |

### `onboard discover`

Infer product and capabilities from an offline record array.

`immunity onboard discover [OPTIONS] RECORDS`

| Option | Behavior and values |
|---|---|
| `--openapi OPENAPI` | Local OpenAPI document |

### `onboard prepare`

Write role templates to a new directory without secrets or activation.

`immunity onboard prepare INTENT DIRECTORY`

### `onboard inspect`

Validate a registration against reviewed samples with no model calls.

`immunity onboard inspect SPEC SAMPLES`

### `onboard register`

Enroll a design job and immediately test an adapter.

`immunity onboard register CONFIG`

### `onboard list`

List registration IDs and last results for this home.

`immunity onboard list`

### `onboard status`

Inspect the current role and local release.

`immunity onboard status CONFIG`

### `onboard step`

Run one pass of a preconfigured role.

`immunity onboard step CONFIG`

### `onboard watch`

Run a role until stopped, with no automatic human decisions.

`immunity onboard watch [OPTIONS] CONFIG`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Polling interval in seconds · Default `5` |
| `--port PORT` | Offer a local signed operation check on a pilot or site |

### `onboard review`

Read the exact signed adapter, conditions and evaluation awaiting a decision.

`immunity onboard review CONFIG`

### `onboard renew`

Manually repeat an expired validation or request a fresh decision after timeout.

`immunity onboard renew CONFIG`

### `onboard sign`

Countersign an approved outbox ticket in the independent review home.

`immunity onboard sign CONFIG TICKET KEY`

### `onboard check`

Check one operation from trusted JSON on stdin.

`immunity onboard check CONFIG`

### `onboard collect`

Emit an authenticated control signal for a matching observation.

`immunity onboard collect CONFIG DESTINATION`

### `onboard remove`

Stop scheduled design work for a registration.

`immunity onboard remove IDENTIFIER`

## Custom adapters

[Guide](connecting-products.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard fields`

Inspect field paths and types without printing event values.

`immunity onboard fields [OPTIONS]`

Choose exactly one of `--sample`, `--read`.

| Option | Behavior and values |
|---|---|
| `--sample SAMPLE` | Local sample data in JSON, JSONL, NDJSON or CSV |
| `--read` | Read the explicitly approved GET endpoint once |
| `--envelope ENVELOPE` | Path to the list inside a JSON object |
| `--url URL` | Approved audit URL |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here |
| `--openapi OPENAPI` | Local OpenAPI document |
| `--operation OPERATION` | OpenAPI operation ID for the audit GET request |

### `onboard adapter`

Prepare a new observation-only adapter from explicit fields.

`immunity onboard adapter --event EVENT --actor ACTOR --time TIME [OPTIONS] TENANT SYSTEM DIRECTORY`

Choose exactly one of `--sample`, `--read`.

| Option | Behavior and values |
|---|---|
| `--sample SAMPLE` | Local sample data in JSON, JSONL, NDJSON or CSV |
| `--read` | Read the explicitly approved GET endpoint once |
| `--envelope ENVELOPE` | Path to the list inside a JSON object |
| `--url URL` | Approved audit URL |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here |
| `--openapi OPENAPI` | Local OpenAPI document |
| `--operation OPERATION` | OpenAPI operation ID for the audit GET request |
| `--file FILE` | Live export filename in the new directory |
| `--domain DOMAIN` | Signal domain · Default `service` · `agent`, `backup`, `cloud`, `database`, `gerrit`, `host`, `iam`, `jenkins`, `mcp`, `network`, `pam`, `recovery`, `service`, `vdi`, `virtualization`, `web` |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `300` |
| `--event EVENT` | Reviewed event field path · **Required** |
| `--actor ACTOR` | Reviewed actor field path · **Required** |
| `--time TIME` | Reviewed timestamp field path · **Required** |
| `--milliseconds` | Interpret integer timestamps in milliseconds |

### `onboard adapter-test`

Replay another local sample without contacting the product.

`immunity onboard adapter-test [OPTIONS] INVENTORY SAMPLE`

| Option | Behavior and values |
|---|---|
| `--envelope ENVELOPE` | Path to the list inside a JSON object |

### `onboard skill`

Install the unsupported-product skill in one application workspace.

`immunity onboard skill [OPTIONS] PROJECT`

| Option | Behavior and values |
|---|---|
| `--agent AGENT` | Target coding agent · Default `codex` · `codex`, `claude`, `agy` |

### `onboard plugins`

Show built-in capabilities or inspect a local plugin or registry.

`immunity onboard plugins [MANIFEST]`

### `onboard plugin-install`

Install a pinned manifest without activating it.

`immunity onboard plugin-install --sha256 SHA256 MANIFEST DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `onboard providers`

Check available authors without a prompt, or explicitly test one.

`immunity onboard providers [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--probe PROBE` | Make a synthetic call to the selected author. Charges may apply |
| `--model MODEL` | Model identifier |

### `onboard kit`

Generate the product-specific Python client, audit collector and hooks.

`immunity onboard kit SPEC DIRECTORY`

### `onboard pull`

Read unlabelled API or binary events into a private review inbox.

`immunity onboard pull --origin ORIGIN [OPTIONS] SPEC DIRECTORY`

Choose exactly one of `--key-env`, `--oauth`.

| Option | Behavior and values |
|---|---|
| `--origin ORIGIN` | Approved service origin · **Required** |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here |
| `--oauth OAUTH` | Directory containing the product reader grant |
| `--parameters PARAMETERS` | Local JSON with approved request parameters |
| `--interval INTERVAL` | Repeat every N seconds, at least 10 |

### `onboard oauth-init`

Bind an operator-authorized product grant to a new private directory.

`immunity onboard oauth-init --role ROLE --origin ORIGIN --client-id CLIENT_ID --refresh-env REFRESH_ENV --token-url TOKEN_URL [OPTIONS] SPEC DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--role ROLE` | Product grant role · **Required** · `reader`, `service` |
| `--origin ORIGIN` | Approved service origin · **Required** |
| `--client-id CLIENT_ID` | OAuth client ID · **Required** |
| `--refresh-env REFRESH_ENV` | Name of the refresh token environment variable · **Required** |
| `--token-url TOKEN_URL` | OAuth token endpoint · **Required** |
| `--secret-env SECRET_ENV` | Name of the client secret environment variable |

### `onboard oauth-status`

Show only product grant health, expiry and generation.

`immunity onboard oauth-status DIRECTORY`

## Inventory and coverage

[Guide](inventory.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard connect`

Reconcile an authorized inventory or audit export directory.

`immunity onboard connect [OPTIONS] INVENTORY`

| Option | Behavior and values |
|---|---|
| `--tenant TENANT` | Tenant identifier |
| `--reviewed REVIEWED` | Separate trusted directory with reviewed training panels |
| `--require-gates` | Require recent operation checks for every system |
| `--scope SCOPE` | Independent inventory and coverage requirements |
| `--peer NAME=HOME` | Additional trusted observer home for this organization · Repeatable |
| `--interval INTERVAL` | Reconcile every N seconds, at least 10 |
| `--provider PROVIDER` | Provider or configured author · Default `local` |

### `onboard receive`

Run private mTLS listeners and watch the authorized inventory.

`immunity onboard receive [OPTIONS] INVENTORY`

| Option | Behavior and values |
|---|---|
| `--tenant TENANT` | Tenant identifier |
| `--reviewed REVIEWED` | Separate trusted directory with reviewed training panels |
| `--require-gates` | Require recent operation checks for every system |
| `--scope SCOPE` | Independent inventory and coverage requirements |
| `--peer NAME=HOME` | Additional trusted observer home for this organization · Repeatable |
| `--interval INTERVAL` | Reconcile every N seconds, at least 10 · Default `10` |
| `--provider PROVIDER` | Provider or configured author · Default `local` |

### `onboard connections`

Inspect inventory health without contacting products.

`immunity onboard connections [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--history` | Include recent checks and daily history |

### `onboard coverage-config`

Prepare a private reference directory for enrollment and coverage checks.

`immunity onboard coverage-config --roster ROSTER --role ROLE=DOMAIN [OPTIONS] TENANT GROUP DIRECTORY`

Choose at most one of `--catalog`, `--exports`.

| Option | Behavior and values |
|---|---|
| `--roster ROSTER` | Approved membership list · **Required** |
| `--role ROLE=DOMAIN` | Role-to-domain binding · **Required** · Repeatable |
| `--require VALUE` | `ROLE=DOMAIN.OP` · For multiple operations, separate the values after the equals sign with commas. Operations required for the selected role · Repeatable |
| `--catalog CATALOG` | Match the selected catalog using a single member identifier |
| `--exports` | Enroll matching audit exports in a private directory |
| `--learn` | Use reviewed role files to learn observation-only adapters |

### `onboard coverage`

Inspect the last scope comparison without reading directories or contacting products.

`immunity onboard coverage [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--gaps` | Show only missing or incomplete coverage |
| `--summary` | Show counts without individual paths |
| `--resolve SCOPE` | Use local references to resolve current names |
| `--history` | Include recent checks and daily history |

### `onboard member-id`

Derive one catalog member ID from a local JSON array on stdin.

`immunity onboard member-id TENANT GROUP`

### `onboard fleet-draft`

Read approved directories and draft observation profiles.

`immunity onboard fleet-draft INVENTORY OUTPUT`

### `onboard fleet-config`

Prepare pinned signing channels for approved management profiles.

`immunity onboard fleet-config [OPTIONS] INVENTORY OUTPUT`

| Option | Behavior and values |
|---|---|
| `--site NODE=CHANNEL[,CHANNEL]` | Site binding or channel selection · Repeatable |
| `--guard NODE` | Publish signed membership and check operation receipts for a site · Repeatable |

### `onboard fleet-gate-config`

Prepare an inactive site file for approved fleet channels.

`immunity onboard fleet-gate-config --port PORT --exchange EXCHANGE --cert CERT --key KEY --client-ca CLIENT_CA --dns-suffix DNS_SUFFIX [OPTIONS] INVENTORY SITE OUTPUT`

| Option | Behavior and values |
|---|---|
| `--listen LISTEN` | Local bind address · Default `127.0.0.1` |
| `--port PORT` | Listener or endpoint port · **Required** |
| `--exchange EXCHANGE` | Directory for exchanging artifacts · **Required** |
| `--cert CERT` | TLS certificate path · **Required** |
| `--key KEY` | TLS private key file path · **Required** |
| `--client-ca CLIENT_CA` | CA for authenticating clients · **Required** |
| `--dns-suffix DNS_SUFFIX` | Dedicated DNS suffix for client certificates · **Required** |
| `--sensors SENSORS` | Trusted local sensor grants file |

## OpenTelemetry

[Guide](telemetry.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard telemetry-config`

Prepare local Collector and receiver settings without starting either one.

`immunity onboard telemetry-config --endpoint ENDPOINT --peer PEER [OPTIONS] TENANT GROUP DIRECTORY`

Choose at most one of `--pipeline`, `--all-pipelines`.

| Option | Behavior and values |
|---|---|
| `--endpoint ENDPOINT` | Service or receiver endpoint · **Required** |
| `--peer PEER` | Authorized peer certificate identity · **Required** |
| `--listen LISTEN` | Local bind address · Default `127.0.0.1` |
| `--instances` | Require an instance ID for each service resource |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `300` |
| `--retire-after RETIRE_AFTER` | Retire inactive unbound resources after this many seconds. Zero keeps them · Default `0` |
| `--error-limit ERROR_LIMIT` | Flag this many errors in 60 seconds. Zero disables this check · Default `0` |
| `--member-limit MEMBER_LIMIT` | Maximum members in the group · Default `512` |
| `--required REQUIRED` | Require this telemetry signal · Repeatable · `logs`, `metrics`, `traces` |
| `--grpc-port GRPC_PORT` | Collector gRPC port |
| `--http-port HTTP_PORT` | Collector HTTP port |
| `--host ALIAS` | Collect local CPU and memory metrics under this alias |
| `--nginx ALIAS=PORT` | Collect loopback nginx metrics · Repeatable |
| `--redis ALIAS=PORT` | Collect loopback Redis metrics · Repeatable |
| `--attach ATTACH` | Read an existing Collector configuration offline |
| `--pipeline PIPELINE` | Select a Collector pipeline · Repeatable |
| `--all-pipelines` | Include all log, metric and trace pipelines |

### `onboard telemetry-check`

Check the generated files and the digest of the original Collector configuration.

`immunity onboard telemetry-check [OPTIONS] DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--base BASE` | Original Collector configuration |

### `onboard telemetry-bind`

Match authorized site contracts to observed resources offline.

`immunity onboard telemetry-bind --site PORT=FILE INVENTORY OUTPUT`

| Option | Behavior and values |
|---|---|
| `--site PORT=FILE` | Site binding or channel selection · **Required** · Repeatable |

### `onboard telemetry-id`

Derive a resource ID locally from peer and resource attribute JSON on stdin.

`immunity onboard telemetry-id [OPTIONS] TENANT GROUP`

| Option | Behavior and values |
|---|---|
| `--instances` | Require an instance ID for each service resource |

## Hosts and sessions

[Guide](sessions.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard host-config`

Prepare a receiver and a shared cross-platform audit profile.

`immunity onboard host-config --endpoint ENDPOINT --dns-suffix DNS_SUFFIX [OPTIONS] TENANT GROUP DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--endpoint ENDPOINT` | Service or receiver endpoint · **Required** |
| `--listen LISTEN` | Local bind address · Default `127.0.0.1` |
| `--dns-suffix DNS_SUFFIX` | Dedicated DNS suffix for client certificates · **Required** |
| `--peer PEER` | Authorized peer certificate identity · Repeatable |
| `--windows ALIAS=CHANNEL` | Windows event channel · Repeatable |
| `--linux ALIAS=UNIT.service` | Linux systemd unit · Repeatable |
| `--macos ALIAS=SUBSYSTEM` | macOS log subsystem · Repeatable |
| `--inputs INPUTS` | Additional private input definitions |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `120` |
| `--member-limit MEMBER_LIMIT` | Maximum members in the group · Default `512` |

### `onboard host-check`

Test approved local readers without sending or advancing a cursor.

`immunity onboard host-check CONFIG`

### `onboard host-bind`

Join a host listener to one trusted directory and its host roles.

`immunity onboard host-bind INVENTORY DIRECTORY_INVENTORY OUTPUT`

### `onboard session-config`

Prepare an observation-only site copy from session catalogs.

`immunity onboard session-config [OPTIONS] INVENTORY SITE OUTPUT`

| Option | Behavior and values |
|---|---|
| `--zone ZONE` | Trust zone |

### `onboard ship`

Deliver projected local records to a private mTLS receiver.

`immunity onboard ship [OPTIONS] CONFIG`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Read and retry interval in seconds, at least 10 |

### `onboard driver`

Generate the optional Linux sensor Kbuild project without loading it.

`immunity onboard driver [OPTIONS] DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--sources SOURCES` | Sensor source directory · Default `drivers/linux` |
| `--capacity CAPACITY` | Event buffer capacity · Default `128` |

### `onboard monitor`

Consume the read-only Linux driver feed with a local allowlist.

`immunity onboard monitor [OPTIONS] CONFIG`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Polling interval in seconds |
| `--frames` | Emit only control ingestion frames |

## Databases

[Guide](databases.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard database-config`

Prepare a PostgreSQL or MySQL inventory without connecting.

`immunity onboard database-config --driver DRIVER --host HOST --catalog CATALOG --prefix PREFIX --ca CA --username-env USERNAME_ENV --key-env KEY_ENV [OPTIONS] TENANT GROUP OUTPUT`

| Option | Behavior and values |
|---|---|
| `--driver DRIVER` | Database driver · **Required** · `postgresql`, `mysql` |
| `--host HOST` | Database host · **Required** |
| `--catalog CATALOG` | Catalog identifier · **Required** |
| `--prefix PREFIX` | Literal name prefix · **Required** |
| `--ca CA` | Trusted CA bundle · **Required** |
| `--username-env USERNAME_ENV` | Name of the environment variable holding the username · **Required** |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here · **Required** |
| `--port PORT` | Listener or endpoint port |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `120` |
| `--activity` | Read aggregate activity counters |
| `--notify-above NOTIFY_ABOVE` | Notify above this activity rate per second · Default `0` |
| `--channel CHANNEL` | Evidence channel |
| `--zone ZONE` | Trust zone |
| `--map EVENT=database.FACT` | Map a product event to a supported fact · Repeatable |

### `onboard database-check`

Check one authorized TLS inventory without signing or retaining records.

`immunity onboard database-check INVENTORY`

### `onboard database-apps`

Draft private application profiles for currently granted database generations.

`immunity onboard database-apps --node NODE --endpoint ENDPOINT --dns-suffix DNS_SUFFIX --username-env USERNAME_ENV --key-env KEY_ENV INVENTORY GROUP DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--node NODE` | Site node identifier · **Required** |
| `--endpoint ENDPOINT` | Service or receiver endpoint · **Required** |
| `--dns-suffix DNS_SUFFIX` | Dedicated DNS suffix for client certificates · **Required** |
| `--username-env USERNAME_ENV` | Name of the environment variable holding the username · **Required** |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here · **Required** |

### `onboard database-views`

Draft private SQL views and a policy worker for authorized direct clients.

`immunity onboard database-views [OPTIONS] PROFILE RULES DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--all` | Prepare every exported profile in the directory |

## Cache and SQL inspection

[Guide](stream-commands.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard cache-module`

Prepare private Redis or Valkey server module inputs without installing them.

`immunity onboard cache-module --sha256 SHA256 INVENTORY CHANNEL USER DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `onboard cache-acl`

Preview a disabled Redis or Valkey ACL user from a reviewed channel.

`immunity onboard cache-acl --sha256 SHA256 INVENTORY CHANNEL USER`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `onboard cache-stats`

Compare native INFO commandstats from stdin with a cache channel.

`immunity onboard cache-stats --sha256 SHA256 INVENTORY CHANNEL`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `onboard script-review`

Analyze cache script operations from stdin without executing code.

`immunity onboard script-review`

### `onboard script-id`

Hash exact Lua script bytes from stdin for a reviewed cache contract.

`immunity onboard script-id`

### `onboard statement-id`

Hash exact SQL bytes from stdin for a reviewed stream contract.

`immunity onboard statement-id`

## TCP sessions and clients

[Guide](stream-access.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard stream-config`

Prepare continuous checks for TCP sessions including server-first services.

`immunity onboard stream-config --role ROLE=CHANNEL --node NODE --zone ZONE --service-suffix SERVICE_SUFFIX --plan PLAN [OPTIONS] TENANT GROUP DIRECTORY`

Choose exactly one of `--roster`, `--namespace`.

| Option | Behavior and values |
|---|---|
| `--roster ROSTER` | Approved membership list |
| `--namespace NAMESPACE` | Kubernetes namespace |
| `--api API` | Kubernetes API endpoint |
| `--ca CA` | Trusted CA bundle |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here |
| `--role-label ROLE_LABEL` | Resource label identifying the role · Default `dynamic-immunity.io/role` |
| `--role ROLE=CHANNEL` | Role or role-to-channel binding · **Required** · Repeatable |
| `--node NODE` | Site node identifier · **Required** |
| `--zone ZONE` | Trust zone · **Required** |
| `--service-suffix SERVICE_SUFFIX` | Service DNS suffix · **Required** |
| `--plan PLAN` | Reviewed connection plan · **Required** |
| `--share-attempts` | Send pseudonymous attempt evidence to the central collector |
| `--reader VALUE` | `CERT=CHANNEL` · Separate additional channels with commas. Pin a client certificate to selected channels for private discovery · Repeatable |

### `onboard stream-check`

Check an approved directory without opening any backend connections.

`immunity onboard stream-check INVENTORY`

### `onboard stream-profile`

Prepare a single-service mTLS client profile.

`immunity onboard stream-profile --sha256 SHA256 [OPTIONS] INVENTORY MEMBER OUTPUT`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--loopback` | Use loopback while retaining certificate name checks |

### `onboard stream-socket`

Serve a private Unix socket for a single reviewed mTLS destination.

`immunity onboard stream-socket --sha256 SHA256 --tls-dir TLS_DIR PROFILE SOCKET`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--tls-dir TLS_DIR` | Private TLS certificate and key directory · **Required** |

### `onboard stream-agent-profile`

Prepare a directory client for one approved certificate.

`immunity onboard stream-agent-profile --sha256 SHA256 [OPTIONS] INVENTORY CERT OUTPUT`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--loopback` | Use loopback while retaining certificate name checks |

### `onboard stream-windows-init`

Create a new account-private Windows agent directory and TLS folder.

`immunity onboard stream-windows-init DIRECTORY`

### `onboard stream-endpoint`

Read one live Windows service pipe from a private agent directory.

`immunity onboard stream-endpoint --sha256 SHA256 DIRECTORY MEMBER`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `onboard stream-agent`

Synchronize Unix sockets or Windows pipes with an authenticated service list.

`immunity onboard stream-agent --sha256 SHA256 --tls-dir TLS_DIR [OPTIONS] PROFILE DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--tls-dir TLS_DIR` | Private TLS certificate and key directory · **Required** |
| `--interval INTERVAL` | Polling interval in seconds · Default `5` |

## Envoy and ingress

[Guide](mesh.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard mesh-config`

Prepare fleet admission for an approved Envoy service directory.

`immunity onboard mesh-config --role ROLE=CHANNEL:http|tcp --node NODE --zone ZONE --proxy-cert PROXY_CERT --service-suffix SERVICE_SUFFIX --clients CLIENTS --origin ORIGIN --tls-dir TLS_DIR [OPTIONS] TENANT GROUP DIRECTORY`

Choose exactly one of `--roster`, `--namespace`.

| Option | Behavior and values |
|---|---|
| `--roster ROSTER` | Approved membership list |
| `--namespace NAMESPACE` | Kubernetes namespace |
| `--api API` | Kubernetes API endpoint |
| `--ca CA` | Trusted CA bundle |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here |
| `--role-label ROLE_LABEL` | Resource label identifying the role · Default `dynamic-immunity.io/role` |
| `--discovery DISCOVERY` | Approved rules for automatic upstream discovery |
| `--role VALUE` | `ROLE=CHANNEL:http\|tcp` · Role or role-to-channel binding · **Required** · Repeatable |
| `--node NODE` | Site node identifier · **Required** |
| `--zone ZONE` | Trust zone · **Required** |
| `--proxy-cert PROXY_CERT` | Proxy certificate identity · **Required** |
| `--service-suffix SERVICE_SUFFIX` | Service DNS suffix · **Required** |
| `--clients CLIENTS` | Authorized client definitions · **Required** |
| `--origin ORIGIN` | Approved service origin · **Required** |
| `--tls-dir TLS_DIR` | Private TLS certificate and key directory · **Required** |
| `--share-attempts` | Send pseudonymous attempt evidence to the central collector |

### `onboard mesh-check`

Inspect directory roles without probing any service.

`immunity onboard mesh-check INVENTORY`

### `onboard mesh-proxy`

Prepare inactive Envoy listeners for reviewed local services.

`immunity onboard mesh-proxy --sha256 SHA256 --tls-dir TLS_DIR INVENTORY ROUTES OUTPUT`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--tls-dir TLS_DIR` | Private TLS certificate and key directory · **Required** |

### `onboard haproxy-spec`

Emit a contract for a reviewed set of TCP services.

`immunity onboard haproxy-spec [OPTIONS] ROUTES`

| Option | Behavior and values |
|---|---|
| `--gate` | Prepare the contract for independent approval |

### `onboard haproxy-config`

Write inactive mTLS frontends and their local policy binding.

`immunity onboard haproxy-config ROUTES DIRECTORY`

### `onboard haproxy-agent`

Answer HAProxy connection checks over a private Unix socket.

`immunity onboard haproxy-agent --site-port SITE_PORT [OPTIONS] ROUTES DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--site-port SITE_PORT` | Port of the site policy service · **Required** |
| `--site-key-env SITE_KEY_ENV` | Name of the environment variable for the site credential · Default `DI_SITE_CLIENT` |

### `onboard pod-spec`

Write a namespace-scoped registration to stdout.

`immunity onboard pod-spec [OPTIONS] TENANT SYSTEM NAMESPACE`

| Option | Behavior and values |
|---|---|
| `--gate` | Prepare the contract for independent approval |

### `onboard pod-config`

Emit an inactive Kubernetes webhook manifest.

`immunity onboard pod-config --origin ORIGIN --server-ca SERVER_CA SPEC NAMESPACE`

| Option | Behavior and values |
|---|---|
| `--origin ORIGIN` | Approved service origin · **Required** |
| `--server-ca SERVER_CA` | CA for authenticating the server · **Required** |

### `onboard pod-admission`

Serve authenticated reviews against an approved local gate.

`immunity onboard pod-admission --port PORT --site-port SITE_PORT --cert CERT --key KEY --client-ca CLIENT_CA --client-cert CLIENT_CERT [OPTIONS] SPEC NAMESPACE`

| Option | Behavior and values |
|---|---|
| `--listen LISTEN` | Local bind address · Default `127.0.0.1` |
| `--port PORT` | Listener or endpoint port · **Required** |
| `--site-port SITE_PORT` | Port of the site policy service · **Required** |
| `--site-key-env SITE_KEY_ENV` | Name of the environment variable for the site credential · Default `DI_SITE_CLIENT` |
| `--cert CERT` | TLS certificate path · **Required** |
| `--key KEY` | TLS private key file path · **Required** |
| `--client-ca CLIENT_CA` | CA for authenticating clients · **Required** |
| `--client-cert CLIENT_CERT` | Client certificate identity · **Required** |

## Virtual machines

[Guide](virtualization.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard libvirt-config`

Prepare a read-only QEMU catalog or a deny-only native libvirt policy.

`immunity onboard libvirt-config [OPTIONS] TENANT GROUP DIRECTORY`

Choose exactly one of `--prefix`, `--all-domains`.

| Option | Behavior and values |
|---|---|
| `--prefix PREFIX` | Literal name prefix |
| `--all-domains` | Include the full local QEMU catalog |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `60` |
| `--client-cert CLIENT_CERT` | Client certificate identity |
| `--node NODE` | Site node identifier |
| `--endpoint ENDPOINT` | Service or receiver endpoint |
| `--channel CHANNEL` | Evidence channel |
| `--zone ZONE` | Trust zone |
| `--unix-group UNIX_GROUP` | Unix group subject to the policy |
| `--permission PERMISSION` | Select a libvirt permission to inspect · Repeatable · `checkpoint`, `delete`, `migrate`, `open-device`, `open-graphics`, `reset`, `screenshot`, `send-input`, `snapshot`, `start`, `stop`, `suspend`, `write` |
| `--share-attempts` | Send pseudonymous attempt evidence to the central collector |
| `--signal SIGNAL` | Use this operation as local evidence · Repeatable · `checkpoint`, `delete`, `migrate`, `open-device`, `open-graphics`, `reset`, `screenshot`, `send-input`, `snapshot`, `start`, `stop`, `suspend`, `write` |

### `onboard libvirt-check`

Read one local QEMU catalog without signing, applying rules or changing guests.

`immunity onboard libvirt-check INVENTORY`

## Remote desktops

[Guide](guacamole.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard guacamole-config`

Prepare a read-only JDBC directory and an optional dedicated broker.

`immunity onboard guacamole-config --driver DRIVER --host HOST --catalog CATALOG --ca CA --username-env USERNAME_ENV --key-env KEY_ENV [OPTIONS] TENANT GROUP DIRECTORY`

| Option | Behavior and values |
|---|---|
| `--driver DRIVER` | Database driver · **Required** · `postgresql`, `mysql` |
| `--host HOST` | Database host · **Required** |
| `--catalog CATALOG` | Catalog identifier · **Required** |
| `--ca CA` | Trusted CA bundle · **Required** |
| `--username-env USERNAME_ENV` | Name of the environment variable holding the username · **Required** |
| `--key-env KEY_ENV` | Name of the credential environment variable. Never pass the secret here · **Required** |
| `--port PORT` | Listener or endpoint port |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `60` |
| `--dedicated-broker` | Prepare a dedicated desktop access broker |
| `--client-cert CLIENT_CERT` | Client certificate identity |
| `--node NODE` | Site node identifier |
| `--endpoint ENDPOINT` | Service or receiver endpoint |
| `--tls-dir TLS_DIR` | Private TLS certificate and key directory |
| `--channel CHANNEL` | Evidence channel |
| `--zone ZONE` | Trust zone |
| `--share-sessions` | Share session evidence with the central collector |

### `onboard guacamole-check`

Check one read-only JDBC inventory without changing any permissions.

`immunity onboard guacamole-check INVENTORY`

### `onboard guacamole-build`

Build an inactive Guacamole 1.6.0 extension from a reviewed inventory.

`immunity onboard guacamole-build --sha256 SHA256 INVENTORY WAR OUTPUT`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

## Backup and recovery

[Guide](recovery.md) · [Back to commands](#immunity-onboard--product-integration)

### `onboard restic-draft`

Pin one authorized backup repository.

`immunity onboard restic-draft --tag TAG [OPTIONS] TENANT GROUP SOURCE OUTPUT`

| Option | Behavior and values |
|---|---|
| `--tag TAG` | Backup selection tag · **Required** |
| `--max-age MAX_AGE` | Maximum age in seconds · Default `86400` |

### `onboard restic-config`

Match known workloads and prepare verification grants offline.

`immunity onboard restic-config [OPTIONS] INVENTORY GRANTS OUTPUT`

| Option | Behavior and values |
|---|---|
| `--restore-site SITE COPY` | Prepare a separate site copy for restore requests |
| `--directory DIRECTORY` | Directory location · Default `quarantine` |
| `--exchange EXCHANGE` | Directory for exchanging artifacts · Default `exchange` |

---

[Operator manual](README.md) · [Deployment](deployment.md) · [Security](../SECURITY.md)
