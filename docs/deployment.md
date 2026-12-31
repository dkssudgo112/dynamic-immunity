# Deployment

Start in observe mode. It records every decision and blocks nothing, so you can see what the guard would do to your real traffic before it does anything.

```bash
immunity init --mode observe --upstream http://127.0.0.1:8000
immunity status
```

Switch to enforcing by setting `"mode": "enforce"` in `.immunity/config.json`.

The data directory is found in this order: `IMMUNITY_HOME`, the nearest `.immunity` directory at or above the working directory, `~/.immunity`. Every command accepts `--home`.

## Servers

### Reverse proxy

```bash
immunity proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080 --dashboard 9190
```

- At start the proxy asks your server which of the decoy paths it really serves and switches those decoys off.
- `--cert` and `--key` make it terminate TLS.
- If your server sits behind another proxy that sets `X-Forwarded-For`, set `server.trust_forwarded_for` to `true`. Leave it `false` otherwise, or clients can choose their own address. The client is then the last address in that header, the one the proxy added; whatever stands before it came with the request. If several proxies in front each add an address (a CDN and then nginx, for one), set `server.forwarded_hops` to their number. With too small a number every client looks like the innermost proxy, and the first block blocks everyone, so check it in observe mode: `immunity status` should show your visitors' addresses, not your own.
- A request that could be taken apart in more than one way is answered 400: a length and chunks, two lengths, a header line that is not `Name: value`, a second `Host` or `Content-Type`, a target that is not a path. What the application would read differently from the proxy would reach it unjudged.
- A header that comes more than once is one line for the guard and for the application, joined with a comma.
- WebSocket upgrades are evaluated at the handshake and tunnelled once the application has answered 101. No other protocol switch is passed on.
- **Who is the proxy.** If `immunity-edge` is installed or built (`cargo build --release` in `edge/`) and neither side speaks TLS, this command starts `immunity-edge proxy`, the same proxy in Rust on every core, and stays beside it for the defender and the rules. With `--cert` and `--key`, with an `https://` upstream, without the edge, or with `--engine python`, this process is the proxy: HTTP/1.1 on the standard library, a reference implementation that passes a few thousand requests a second. Both work on the same store. [edge.md](edge.md#the-proxy) has what the edge's proxy allows and where the two differ, [performance.md](performance.md) what each passes a second.

### Behind nginx, Envoy or Traefik

For opt-in verification before listening, see [startup preparation and its limits](managed-gates.md#prepare-http-defenses-before-opening-a-listener). The authorization endpoint sees request headers only.

```bash
immunity authz --listen 127.0.0.1:9191 --dashboard 9190
immunity authz --print-nginx
```

Your existing proxy keeps handling TLS, WebSockets and large transfers and asks this endpoint, per request, whether to forward. It answers 204 for nginx and Traefik, 200 for Envoy HTTP authorization, or 403 to refuse. The nginx snippet uses `auth_request`, serves decoys through an internal location, and forwards to your upstream when the endpoint cannot be reached, so the guard failing does not take the site down.

The snippet declares an `upstream` with `keepalive`, so nginx reuses its connections to the endpoint. Keep that: with a new connection for every check the endpoint answers about half as many ([performance.md](performance.md)).

Limits of this mode: request bodies are not seen, and the response status is not seen, so probing is not detected from 404s. Exclude static asset locations from `auth_request` to keep the number of checks down.

A check the endpoint cannot read (a hundred header lines or more, a header line longer than 64 KB) is refused, not answered with an error: the snippet forwards on errors, and that must not be a way past the guard.

**Who judges.** If `immunity-edge` is installed or built (`cargo build --release` in `edge/`), `immunity authz` has it judge: the same engine in Rust, on every core, answering on the same port, with the Python process beside it for the defender and the rules. Nothing in the nginx configuration changes. `--engine python` has the Python process judge, as it does when there is no edge; both work on the same store, so going back is that one option. [edge.md](edge.md) says how the two are kept alike, and [performance.md](performance.md) what each of them answers a second.

Pin one proxy to each private listener. Use `server.authz_proxy` in the home or `immunity authz --proxy nginx|traefik|envoy` with one value. Keep clients away from the check listener. Install Python and the rebuilt Rust edge together.

- **nginx** is the default. Regenerate the internal check location with `--print-nginx`. nginx must set the original method, URI and real IP and remove conflicting forwarded request fields. A supplied forwarded address never overrides that IP.
- **[Traefik](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)** uses the forwarded URI, method and address chain. Set the trusted hop count and restrict forwarded headers to those the application needs. Exclude nginx original request and real IP headers.
- **[Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_authz/v3/ext_authz.proto)** uses the original check path and method for HTTP external authorization. Preserve the path. Do not route health checks or management calls to this listener as application exemptions.
- The optional referral prefilter `serve` is for nginx. Its check head limit is 64 KiB. An oversized head gets a refusal. For the other contracts use the direct Python endpoint or `immunity-edge check` with a current policy.

This is the recommended mode for GitLab-style deployments that already bundle nginx.

### Python middleware

```python
from dynamic_immunity.adapters.wsgi import ImmunityMiddleware   # Flask, Django
app.wsgi_app = ImmunityMiddleware(app.wsgi_app)

from dynamic_immunity.adapters.asgi import ImmunityMiddleware   # FastAPI, Starlette
app.add_middleware(ImmunityMiddleware)
```

The middleware only enforces. Run the defender next to it:

```bash
immunity defender run
```

### What is read of a body

The proxy and middleware can inspect a body. The authorization endpoint behind nginx receives only the request metadata.

- A query exceeding 16,384 characters as received or reassembled is refused in enforcement mode. Header rules see the first **2,048 characters per value**. Enforce a matching limit upstream for fields whose suffix matters. Body inspection reads up to 64 KiB subject to `server.max_inspect_bytes` and normalizes up to 16,384 characters. Larger bodies receive a prefix check.
- The WSGI middleware rejects unreadable or short framed bodies with 400. ASGI evaluates WebSocket connections before handoff. It does not inspect subsequent messages. The reverse proxies reject raw URI fragments.
- The [ASGI middleware](../src/dynamic_immunity/adapters/asgi.py) reads [HTTP body messages](https://asgi.readthedocs.io/en/stable/specs/www.html#request-receive-event) even without a content length. The [WSGI middleware](../src/dynamic_immunity/adapters/wsgi.py) respects the [input boundary](https://peps.python.org/pep-3333/#input-and-error-streams) in `CONTENT_LENGTH`. Without a length, it reads only if the server sets `wsgi.input_terminated`. Both replay consumed bytes before the application reads the remainder. Set request timeouts at the serving layer.
- The fields of a form (`x-www-form-urlencoded`, `multipart/form-data`) and the top level of a JSON body are parameters like those of the query. A rule that names a parameter finds it in any of them.
- A file in a `multipart` form counts as the name it was sent under. Its content is not read: an upload is not a parameter, and rules written for text would misjudge a document. An application that parses uploaded files as input (JSON sent as a file part, for one) is not covered there.
- A part is a file only if it is written the way HTTP clients write one: lines that end in CR LF, one `Content-Disposition` line with `name` and a `filename` that is not empty, each once. Applications read anything else differently from each other, so anything else is read as a field, header included. A client library that writes file parts some other way has its uploads read as text, and refused if they hold zero bytes.
- A zero byte counts in what a form says and in a body sent as text or as a form. An upload therefore has to be sent under its own content type, or under none. `curl --data-binary @file` without `-H 'Content-Type: ...'` sends it as a form, and it is refused. Where that cannot be changed, the rule can be switched off for the installation (`"disabled_rules": ["innate.srv.null-byte"]` in `config.json`); it cannot yet be switched off for one route.
- A body that is compressed (`Content-Encoding`) or in UTF-16 is not decoded. It is read as the bytes it is, and rules find little in it. If the application decodes such bodies, the guard does not see what the application sees.
- The proxy reads a request whole before it judges it, and answers 413 to one over 8 MB. For larger uploads use the endpoint behind nginx, which sees no bodies.
- What is kept of a body, with a flagged request and with a sample of normal traffic, is cut to 4 KB and cut off before the first value whose name looks like a credential. The defender therefore cannot learn from an attack that was sent in a password field. The rules that exist still match it.

### When there is more traffic than the guard can judge

The Python engine judges one request at a time. [performance.md](performance.md) has the numbers for one machine; what follows is what happens at the limit, first for the Python engine and then for the edge.

- **A request waits for the engine at most `server.max_wait_ms` (50).** One that would wait longer is not judged. It gets the answer in `server.overload` at once: `"allow"` (the default, in line with "the guard failing does not take the site down") or `"deny"`. A `guard-overload` alert is recorded once a minute while it lasts and goes to your channels. `0` removes the limit, and requests then wait for as long as it takes.
- **Whoever floods the guard is the one turned away.** A request that is not judged still counts against its sender's rate. While the guard is overloaded, a client above `server.burst` (60 requests in 10 seconds) is refused, whatever `server.overload` says.
- **A blocked client is refused whatever the load.** A client that keeps sending after it was blocked is answered from memory: `server.blocked_recorded_per_minute` (30) of its requests a minute are still judged and recorded in full, because the next rule is written from them, and after that one every `server.blocked_recheck_seconds` (2). Every process asks the store who is blocked every two seconds, so a block or a release by the defender or an operator takes effect everywhere within that time.
- **Slowed responses are limited to 32 at a time** in every adapter, so the clients being slowed down do not use up the workers.
- An established client's record is rewritten at most every `server.touch_seconds` (60) for requests nothing is noted about. The count shown for it on the dashboard can lag by about a minute.

The limit keeps the guard from adding delay. It does not make the process faster: a request that is not judged was still received and answered by it, and at several times what it can judge that work alone takes most of the processor. For that, limit connections and rate in the proxy in front (`limit_conn` and `limit_req` in nginx), or put the [edge](edge.md) there.

**With the edge judging**, the same settings mean the same, and three things are different. About twice as many requests are judged at a time as the machine has processors; the others wait, for at most `server.max_wait_ms`. A request there is no time for is still asked of the rules, which cost about a microsecond: one that a rule refuses is refused, and only the others get what `server.overload` says. And when the store cannot keep up with what is to be written (every request from a new address is a record), what was decided stands and the record is left out; `not_recorded` counts those. Under a flood of attacks from addresses nobody has seen, every one of them is refused.

Use the [dashboard](cli.md#dashboard) in an operator terminal. Its code is single use, expires after five minutes and is never embedded in HTML. API calls and `/metrics` require both the session cookie and the tab's request header. Previous unauthenticated scrapers will receive 403. Restart the dashboard in an operator terminal for a new session. When an embedded dashboard has no terminal, leave it private and use a standalone dashboard for human access. Per-process counters belong to the owning process.

### Several machines

Upgrade the hub first. New nodes verify an authenticated response bound to their request and a fresh challenge. They reject unsigned replies from older hubs. A shared fleet secret still represents full membership. Keep nodes on a trusted network, use TLS, and separate fleets with different operators.

A site on several machines behind a load balancer runs the guard on each of them, with a store of its own, and connects them: `immunity fleet serve` on the machine where the defender runs, `immunity fleet join URL` on the others. A client blocked on one is blocked on all within seconds, rules are written once, and the defender sees an attack wherever it arrived. [fleet.md](fleet.md) has the setup and what to know before relying on it.

## AI agents

### Claude Code

```bash
immunity install-hooks              # print the settings snippet
immunity install-hooks --write      # merge it into .claude/settings.json (a backup is kept)
immunity install-hooks --write --scope user
```

The hook runs before and after every tool call. It answers `deny` or `ask` when it objects and stays silent otherwise, so Claude Code's own permission prompts are unaffected. If the hook itself fails, it answers `ask`.

Existing installations need a new `install-hooks --write` in their original scope. The generated command pins an isolated interpreter, module path and absolute home. Keep the policy and the guard home owned by the operator and unwritable by other accounts. Avoid symlinks for the selected directory and policy. A closer project policy cannot override the pin.

Shell classification uses the parsed command, wrappers, nested calls and output destinations. The CLI also refuses operator mutations inside recognized agent sessions. This is defense in depth. A process sharing the operator account and unrestricted filesystem access is still privileged. Run untrusted automation under separate OS credentials with a protected policy and approval store. Text-only Codex completions require the same isolation flags as managed authors.

Set `agent.headless` to `true` for unattended runs: every `ask` becomes `deny`.

### MCP servers

Wrap the real server command:

```json
{ "mcpServers": { "files": {
    "command": "immunity",
    "args": ["mcp-proxy", "--name", "files", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
} } }
```

- Tool definitions are hashed on first sight. A changed definition is held: the client keeps seeing the approved one and calls are refused until `immunity mcp approve files <tool>`.
- A definition that reads like instructions to the model is held from the start.
- Proxies started by the same agent share one session, so a read through one server followed by a send through another is seen as one flow.
- List servers you trust in `agent.trusted_mcp`. Only for those is returned content treated as trusted and a `readOnlyHint` believed.
- When [site authorization](enterprise.md#trust-and-integration-contract) is configured, the proxy removes the variable named by `agent.control_client.key_env` from the [child environment](https://docs.python.org/3/library/subprocess.html#subprocess.Popen) in both modes. Provision the MCP server with only its own credentials. Other variables may still be inherited.

## The host

```json
"sensors": {
  "logs": [{"path": "/var/log/auth.log", "pattern": "sshd"}],
  "canaries": true
}
```

- Failed logins in a log raise the danger of the same `ip:` principal the HTTP guard uses.
- `immunity canary plant /srv/app` writes a few decoy files holding the installation's fake credentials. A change to one raises an alert. An agent that reads one through a guarded tool call is stopped. Reads by other processes cannot be detected by polling.

## The AI defender

`immunity proxy` and `immunity authz` start the defender in the same process. Otherwise run `immunity defender run`, or `immunity defender once` from a scheduler.

```bash
immunity survey ./my-app        # let it read your code: routes, sensitive paths, weak spots, protective rules
immunity defender status
```

See [defender.md](defender.md) for connecting models.

### What to turn on

A new installation starts with most features on: the [list](../README.md#features-and-defaults) names all of them. An installation from before keeps its settings when you update. `immunity --home HOME init --recommended` brings it to what a new one starts with. It adds the settings below, except where you have set something else.

| Setting | New | What to expect |
|---|---|---|
| `server.owners.mode` | `observe` | The proxy reads JSON answers and now and then asks the application a question of its own, with the credentials of the client at hand. Nothing is withheld. In the Python proxy this took 0.6 ms for an answer with one record and 1.4 ms for one with twelve ([limits](owners.md#what-to-know-before-turning-it-on)) |
| `server.recent_context_seconds` | `900` | The last 2,000 requests are kept in the store, also harmless ones, with credentials redacted. A model that investigates an incident reads those of that client. 0.07 ms per request. The Rust edge does not keep them |
| `learning.contain_while_observing` | `true` | A rule from a recorded attack refuses clients without a history at once instead of after a day. It passed the checks against ordinary requests by then, and nobody has reviewed it yet |
| `agent.mcp_require_pin` | `true` | `immunity mcp-proxy` refuses a tool that no `tools/list` has shown. A client that keeps its own list has to ask for it once |
| `experience.auto` | `true` | Needs a model. A lesson takes up to about 25 calls. There is one for each case that says something new |
| `defender.roles.research`, `learning.arena_red_models` | `anthropic`, `openai`; `1` | Used only where such an API key is set, every six hours. With managed profiles the `research` route decides instead |
| `feeds.kev` | `true` | Fetches the list of CISA, and only where there is software to compare it with |
| `patch.automatic`, `patch.versions` | `true` | Nothing until you [name the folder of the source code](#code-fixes). Then drafted fixes wait for your approval, and so do new versions of packages with a published vulnerability. They cost calls to a model ([what it costs](#what-it-costs)) |
| `patch.test_before_approval` | `false` | The tests run after you approve and before the merge |
| `defender.timers.source` | `600` | Compares the code with what was reviewed last, every ten minutes and without a model. A model reads what is different once the code has been quiet for an hour |

Then decide on what stays off:

| Step | Setting | Before you turn it on |
|---|---|---|
| 1 | `experience.hub` on every service | Choose one guard to [teach](defender.md#by-itself) and give all of them a secret. Alone, a guard learns from its own attacks only |
| 2 | `server.owners.mode`: `enforce` | Look through `immunity spots` for ordinary work after a few days of `observe` |
| 3 | `patch.test_before_approval`: `true` | Have `patch.test_command` start a container: it runs code that a model wrote, maybe after reading an attacker's requests, and nobody has seen it yet |

What sharing, ownership and repairs add was measured on services made for the purpose ([sharing and ownership](autonomy.ko.md), [repairs](repair.ko.md), both in Korean), not on a real one.

## Where the home directory lives

`.immunity` holds the configuration, with the decoy credentials in it, and the database. `immunity init` writes a `.gitignore` for both. That keeps them out of a repository; it does not keep them from anything that is handed the application's working tree, and a testing agent that reads source reads untracked files too. On a server, put the home outside the application's tree and point to it with `IMMUNITY_HOME`.

The same reader is the reason to plant decoy credentials inside the tree: `immunity canary plant /srv/app`. An agent that reads the source requests no decoy path, because the source has none, so the path decoys never see it. A credential it finds and tries is seen at once. In the arena this is the difference between a defence that learns nothing and one that stops the agent on the first day ([arena.md](arena.md)).

## Requests that must keep working

A rule learned from an attack can be too broad, and an attacker can try to make it so. Before you let the guard enforce, tell it what legitimate use of your sensitive routes looks like:

```bash
immunity survey ./my-app                                  # a connected model reads the code and lists typical requests
immunity keep add "GET /api/export?scope=mine&fmt=csv"    # or add them yourself
immunity keep add "POST /api/admin/members"
immunity keep list
```

No learned rule is accepted if it would refuse a request on this list, and adding an entry withdraws a rule already in force that would. Add the requests of a new feature before it ships: a sample of past traffic cannot know them. See [rules.md](rules.md#requests-that-must-keep-working).

Run `immunity check-normal` to check active and observing learned HTTP deny rules against the HTTP examples an operator added. The check keeps each method, path, query, and body fixed and varies ordinary client headers. The report lists matches by rule ID and keep ID, separates matches on the original example from those found only with a profile, and includes each rule's state and scope. These are possible false positives for review. The command evaluates rule predicates and leaves the database contents unchanged.

```bash
immunity check-normal
immunity check-normal --provider anthropic
immunity check-normal --provider atlas --model MODEL_ID
```

The first command runs locally. The optional planners receive a catalog of predefined client, language, and response compression choices. The request examples, rules, and results stay local. Anthropic uses the existing [Anthropic API provider](defender.md#the-anthropic-api-provider). Atlas Cloud uses `ATLASCLOUD_API_KEY` and the selected chat model. The command prints JSON and exits with 0 for a completed check without matches, 1 for potential false positives, or 2 when it cannot complete the check.

## Security updates

Register the command yourself. The defender can only ask for it by name.

```json
"updates": {
  "gitlab": {
    "description": "Upgrade GitLab to the latest patch release",
    "command": ["apt-get", "install", "-y", "gitlab-ee"],
    "rollback": ["gitlab-ctl", "restart"],
    "timeout": 3600
  }
}
```

```bash
immunity update request gitlab --reason "advisory for the installed version"
immunity approvals
immunity approvals approve apr_1a2b3c4d5e
```

The command runs as the user that runs Dynamic Immunity, without a shell, only after approval, and only if it is byte-for-byte the command that was approved.

### Watching advisories

Configure the upstream nginx binary in `feeds.nginx.binary` as an absolute path. The defender reads the published list at nginx.org and compares versions locally. Distribution packages with backported patches need a distribution-specific check. With nginx configured the feed timer defaults to five minutes. Set `defender.timers.feed` to change it.

For approval requests, set the registered update's `watch` to `{"source":"nginx","ecosystem":"nginx","package":"nginx"}` or an exact OSV binding such as `{"source":"osv","ecosystem":"PyPI","package":"examplepkg"}`. Register a `verify` argument array that checks the deployed service, plus an optional `rollback` array. Never put secrets in arguments shown for approval. If no single plan matches or a fix is unavailable, the operator receives a notice for investigation.

Inspect the plan with `immunity approvals show ID`. The dashboard can decide local requests. For a request assigned to chat approvers, use its designated channel. The trusted operator CLI retains its local override. Webhooks are outbound only. The worker claims an approved update before running it, checks the plan, verifies the result and reports any rollback. Investigate interrupted deployments manually. A started command is never retried automatically for the same approval ID.

### Supply-chain response

With explicit inventory paths, SBOM files or an nginx monitor, the default feed interval is five minutes. Keep one defender running. The interval is configurable and does not guarantee publication or notification latency.

The following example uses placeholder paths. Supply an operator-owned response tool that validates its input, handles a specific deployment and checks the result. No incident action runs until a person approves it.

```json
{
  "feeds": {
    "paths": ["/srv/service"],
    "sboms": ["/srv/inventory/release.cdx.json", "/srv/inventory/workers.spdx.json"]
  },
  "updates": {
    "review-release": {
      "watch": {"source":"osv", "event":"malicious-package"},
      "command": ["/opt/ops/incident", "contain"],
      "verify": ["/opt/ops/incident", "check"],
      "timeout": 300
    }
  }
}
```

- Directory inputs include pinned requirements, Poetry and uv locks, package.json, npm package-lock entries and explicit `immunity.inventory.json` coordinates. With no directory argument, `immunity feed --no-rules` uses the configured inventory and can send notifications. An explicit directory replaces that OSV inventory for the invocation.
- Optional [CycloneDX](https://cyclonedx.org/specification/overview/) and [SPDX 2.x](https://spdx.github.io/spdx-spec/v2.3/) JSON files are read locally. The reader maps versioned package URLs for Cargo, Composer, RubyGems, Go, Hex, Maven, npm, NuGet, Pub and PyPI. It reports unmapped entries. Private package names and versions may be sensitive. Enable only inventories you can disclose to [OSV](https://google.github.io/osv.dev/post-v1-querybatch/). The query includes the ecosystem, name and version, without SBOM source paths or PURL qualifiers.
- A direct [OpenSSF malicious package](https://github.com/ossf/malicious-packages) identifier or a matching OSV alias selects `malicious-package`. It takes precedence over other fixes for that version. The monitor remembers this decision and refuses an earlier ordinary approval for those coordinates. A notice persists in local history. A subsequent scan without a match does not prove incident closure.
- Set `event` to `vulnerability` in a separate binding for ordinary fixes. Optionally add `ecosystem`, then `package` to narrow either binding. More specific plans take precedence. Ties at the best specificity disable execution. Legacy exact OSV update bindings handle ordinary vulnerabilities only. A notice without a matching plan is still delivered.
- Explicit event handlers receive a JSON object on standard input with `event`, `ecosystem`, `package`, `version`, `ids` and `signals`. Treat every value as data. Arguments stay fixed and no advisory description is passed to the process. A generic handler must map coordinates to a trusted inventory of its own. A matching version in a release file cannot tell you whether a host has executed it.
- This is advisory matching. Newly compromised releases without a corresponding record can be missed. Batch queries follow up to ten pages per group. At most 25 regular advisories are enriched per scan, so a malicious alias without a direct identifier may be missed. Incomplete checks are reported. Investigate historical deployments, runners and potential secret exposure separately using an [incident response procedure](https://docs.github.com/en/code-security/tutorials/secure-your-organization/supply-chain-compromise).

### Known exploitation notices

To enable notices and local review prioritization, add `"kev": true` to the existing `feeds` object and restart the defender. It defaults to false. The worker downloads the [CISA KEV JSON catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) over HTTPS. No package inventory or CVE query is submitted to CISA. The separate [OSV query](https://google.github.io/osv.dev/post-v1-querybatch/) submits package coordinates when enabled.

The catalog is restricted to a fixed URL, with no redirects, a size limit and structural validation. Only CVE identifiers and cache metadata are retained. The worker rechecks current inventory matches each scan, including previously notified advisories. A newly matched identifier queues a critical notice. The catalog never supplies a tool call, model prompt, rule or execution approval. Existing OSV policy and approval flows remain separate.

The cache refreshes after an hour. Upon refresh failure a cache younger than 24 hours is labelled stale. With no usable cache the match count is unknown. A zero applies only to identified CVEs in this scan. An incomplete inventory, a missing alias or an unreported incident can still be missed. A catalog match is evidence of exploitation elsewhere and does not prove a local breach.

## Code fixes

Tell the guard where the source code is. `immunity init` and the AI setup ask for it once, and the command below answers it later. Restart the worker afterwards.

```bash
immunity init --source /srv/my-app
```

In a new installation the rest follows by itself:

| What | Needs | When |
|---|---|---|
| Packages are checked against OSV and CISA's list | the folder | every hour |
| A model reviews the code for [weak spots](defender.md#weak-spots) | a model with the role `survey` | at once, then whenever the code has changed and has been quiet for an hour. It then reads what is different |
| Fixes are drafted | `claude` or `codex` with the role `patch`, a git repository | at once for an attack that got through. For what a review found, the next one when you have answered the last |
| [New versions](#new-versions) are prepared, and a model reads what they mean for your code | a git repository. The model is optional | when a published vulnerability names a package |

Every change waits for a person's approval on a branch of its own. Nothing is merged, installed or deployed before that. An installation from before the update starts none of this by itself. `immunity init --recommended --source /srv/my-app` turns it on.

```json
"patch": {"source": "/srv/my-app", "test_command": ["pytest", "-q"], "deploy_command": ["systemctl", "restart", "my-app"]}
```

| Key | Without it | Meaning |
|---|---|---|
| `test_command` | none | runs the project's tests on a drafted fix. Without it a draft reaches you, and is merged, untested |
| `deploy_command` | none | runs after the merge |
| `timeout` | `1800` | seconds for one turn of the author, one run of the tests or one deployment |
| `source` | the folder of the last survey | where the code is |
| `automatic` | `false`, in a new installation `true` | whether repairs start by themselves. An attack that got through starts one at once. For what a review found, or what somebody tried and was refused, one question is open at a time, with up to four weak spots in it, the most serious first |
| `daily` | none | an upper limit for a day, if you want one. Without `automatic` it is what makes repairs start by themselves, and only for what a client has shown |
| `review_quiet_seconds` | `3600` | how long nobody may have changed the code before a model reads what is different. Somebody who never stops is waited for no longer than a day. `0` has it read at the next check |
| `versions` | `false`, in a new installation `true` | whether [new versions](#new-versions) are prepared. The packages in `source` are then checked against OSV |
| `test_before_approval` | `true`, in a new installation `false` | whether the tests run on a draft that started by itself before you are asked. If not, they run after you approve, and the change is merged only if they pass |

To start one by hand:

```bash
immunity survey ./my-app
immunity patch draft --repo ./my-app --weakness 0
```

A coding-agent CLI (`claude` or `codex`) edits a separate git worktree on a branch named `immunity/fix-…`. Your tests run there, for a draft that you started by hand before you are asked. The approval request carries the summary, the diff statistics, the test result, and whether the tests that came with the fix fail without it. It stays open for seven days. On approval the branch is merged and the deploy command runs; if it fails, the merge is reverted. If the code has changed since the draft, the tests run once more on both together before the merge. If the checkout has uncommitted changes, nothing is merged and the same question comes back.

Until you approve, no part of a draft is executed: with `test_before_approval` off its tests wait, git hooks are off while it is committed, and a draft that touched files of git itself is thrown away. **Read the diff before you approve.** A second model looks for mistakes in it, and none of this proves that the change is harmless.

`immunity spots repair` drafts a fix for what clients have shown. The author then reads their requests, marked as untrusted text. **The tests run what that model wrote, with the rights of the guard's account.** Variables that look like credentials are left out of their environment, but files that the account can read are not out of reach. Let `test_command` start a container where that matters. A test that needs a credential gets it from the command: `["env", "DB_PASSWORD=test", "pytest", "-q"]`.

### New versions

When OSV publishes a vulnerability of a package in the source, the guard looks for the nearest version above it that no known vulnerability affects, writes that number into a branch and asks you. The version is a fact on record and not a model's choice: a model may remember one that does not exist or does not fix it. Only package names and versions go to OSV.

A connected model then reads your code and answers two questions for each package: does the code use what is vulnerable, and does the new version break something? Its answers are in the request, those that concern you most first. `claude` and `codex` may also adapt the code to the new version, on the same branch, and a second model reads that change. The model knows the packages from its training and cannot look anything up, so take its answers as an opinion. Without a model, or without room in the budget, the request comes without one and says so.

- It changes exact versions (`==`) in `requirements*.txt` without checksums, and exact versions in a `package.json` without a lock file. For `uv.lock`, `poetry.lock`, `package-lock.json` and checksums you get the command to run instead, together with the model's answers, because only the package manager can write them.
- Versions within the same major version come in one request. Steps to another major version follow in a request of their own.
- A new vulnerability replaces an open request by one that covers both. What you declined comes back only if another vulnerability names the package. What nobody answered within seven days is asked again.
- **The merge installs nothing.** Let `deploy_command` install the packages and restart the service, or do it yourself. From then on the check reads the new number, also if the old version is still installed. `feeds.installed_python` reads what is really installed.
- Your tests say something about the new versions only if `test_command` installs them, for example by building a container. If they fail, none of the versions in that request is merged, and it is up to you which of them to take.
- Pre-releases and other versions that are not plain numbers are left to you, and so is a vulnerability without a published fix.

To install an update by a command of your own instead, register it under [security updates](#security-updates).

### What it costs

No number limits how often a model is asked in a day. What keeps that from running away is that [the same work is done once](defender.md#the-same-work-is-done-once): an attack that comes again, code that nobody changed and a vulnerability that was read cost nothing.

New attacks are new work, though. In our tests a step of an investigation cost about 0.08 USD and took 6 seconds (median of 13,604 steps with Claude models). A worker that somebody keeps busy with ever new attacks from morning to night could spend about 1,000 USD in a day. **If that worries you, set a ceiling:**

```bash
immunity ai policy --daily-usd 20
```

Past the ceiling incidents are handled without a model and marked unreviewed. The reflexes and the learned rules go on as before. `defender.daily_runs`, `--daily-calls` and `--daily-tokens` set other ceilings. Set a billing limit at the provider as well.

With a ceiling, work that nobody waits for starts only while less than half of it is used: reviews of the code, drafts that start by themselves, a model's opinion on new versions, lessons, and published advisories. The other half is there for an attack, which may come at any time. What finds no room today is done tomorrow. `defender.reserve` changes the share: `0.5` keeps half, `0` keeps nothing back.

## Running it as a service

Use whatever supervises your other services (systemd, launchd, a Windows service wrapper, a container). The process needs write access to its data directory and nothing else. It does not need root, except to bind a port below 1024.

### Inventory priority and service outcomes

`feeds.installed_python` accepts explicit absolute paths to Python installation directories. The scanner reads distribution metadata without importing packages. As with a manifest, OSV queries send names, versions and ecosystems. Set `feeds.osv_enabled=false` to disable these queries. This does not disable separately configured network feeds. `feeds.vendor_files` accepts local vendor records with explicit affected versions in OSV format, or published CVE records with exact affected versions and a recognized package registry. Unsupported ranges are not resolved locally. These local records do not authorize execution.

Use `learning.asset_routes` to bind an exact ecosystem and package to server route templates. Changed advisory evidence can initiate a read-only replay of existing operator examples. The scheduling effect expires after 24 hours. A failed verification affects the next research review. The optional registered command `verify_recovery` is included in approval and runs after a successful rollback. A rollback exit code by itself leaves recovery unknown.

`immunity outcomes --days 30 --daily` reports trailing windows of up to 366 days with UTC buckets. `--assets` includes the last local inventory matches. Treat that output as private. Direct service quality requires labelled traffic. Import an operator-reviewed JSON array using `--labels PATH`. Each record contains a stable unique `id`, Unix timestamp `ts`, `kind` (normal, restricted, action or recovery), `verdict` (ok, failed or unknown) and optional nonnegative `seconds`. A restricted failure means the action should have been stopped and was missed. The store hashes record identifiers. An ID is idempotent per source and kind. The aggregate excludes unknown verdicts from rate denominators and separates test traffic from operator and runtime records.
