# Roadmap

Nothing here is promised. It is the order we would work in.

## Next

- Judge agent sessions after the fact even when nothing in them was flagged. Today a session is read only if an event raised a signal, so an injected call that looks ordinary is not learned from.
- Key standing on the authenticated user where there is one, instead of the client address.
- Notice one login session that is used by several kinds of client in turn (a browser, `curl`, a script). It is the clearest trace a source-reading testing agent leaves, and nothing keys on a session yet.
- Recognise a decoy credential in host logs (SSH, database logins), not only in HTTP requests and tool calls.
- On an agent, ask before a change to a CI workflow file when the session has read outside content.
- Check MCP tool arguments against the pinned input schema, and run the MCP proxy through the categories of [mcp-gateway-security-bench](https://github.com/mapyr/mcp-gateway-security-bench).
- Extend the drill to MCP calls and to the encodings an attacker controls (tool names, descriptions, result text).
- In the arena: keep a fixed outside test set next to the archive; give the scripted attacker a score instead of refused-or-not; build the model application from a site's own recorded routes, so that what the daily run learns can be proposed for the real ones.
- Standing that is not earned by traffic to a single route. In the arena, workers that sent nothing but the attack for an hour, unnoticed, counted as clients in good standing, and the built-in synthesizer then left the attack's parameter alone.
- Have the defender review rules that stayed scoped or disputed, and the clients that used passes on them.
- Run the learning benchmark with more models as the rule writer, and against a public agent suite.
- Measure how well a model fills the keep list from an application's code, and what the list misses.
- Read the two allergy-attack papers in full and check the cases built from their abstracts against them.
- Match rules against header values, cookies included. The built-in rules look at the target, the body and the User-Agent; an injection in another header (`${jndi:...}` in `X-Api-Version`, a serialized object in a cookie) is not seen.
- Decode a compressed request body (gzip, deflate) and a body in UTF-16 before reading it, and read both what was sent and what it decodes to. Today such a body is read as the bytes it is.
- Say in the view that a body was longer than what is read, so that a rule or a setting can refuse it. Today what comes after the first 16,000 characters is not looked at, and padding gets a payload past the body rules.
- Build and compare the edge on Windows, and publish built programs, so that the Rust engine does not need a Rust toolchain.
- Measure both engines with the load coming from another machine. So far the load generator ran beside the engine, and only on macOS.
- Try the endpoint with Envoy `ext_authz` and Traefik `forwardAuth`, and the edge's proxy behind a real front proxy. So far only nginx `auth_request` was run.
- TLS in the edge's proxy, on both sides.
- Run `immunity fleet` between machines in different places, and let a second hub take over when the first is away.
- Let several judging processes share one store safely: today two processes that judge the same client at the same moment can lose one of the two updates. One edge judges on every core, so this matters only where the Python proxy or middleware and an edge judge side by side.
- A way to exempt one route from one built-in rule, for the endpoints that take uploads as forms.
- Exercise the `codex`, `gemini`, `agy` and API-key providers against the real services.
- Try the chat channels against real Slack, Discord and Telegram workspaces.
- Keep the log tail's read position across restarts.

## Then

- Export antibodies as Sigma rules and as SecLang for CRS-compatible WAFs.
- Signed vaccine packs (in addition to hash pinning).
- A defender tool server over MCP, so any agent host can act as the defender with the same narrow tools.
- Guard adapters for other agent hosts: a pre-tool plugin for OpenClaw and for Hermes Agent.
- A streamable-HTTP MCP proxy next to the stdio one.
- An advisory source for products that are not in OSV, such as vendor security release feeds.
- Per-route sensitivity that the defender can raise for the component an advisory names.

## Later

- Score the guard on public scenario suites (AgentDojo, CRS regression tests). The benchmark in `benchmarks/` is synthetic.
- Inspect request bodies behind nginx. The edge's proxy and the middleware see them; the endpoint behind `auth_request` sees none. Envoy `ext_proc` or an nginx module would.

## Not planned

- Offensive tooling of any kind.
- Kernel-level sensors. Falco, Tetragon and EDR products do that well; we would rather read their alerts.
