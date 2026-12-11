# Roadmap

Nothing here is promised. It is the order we would work in.

## Next

- Run the CI matrix on Windows and macOS and fix what it finds.
- Measure the proxy and the authz endpoint under load and publish the numbers.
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

- An evaluation harness that scores the guard on public scenario suites (AgentDojo, CRS regression tests).
- A second engine implementation for high-traffic sites.

## Not planned

- Offensive tooling of any kind.
- Kernel-level sensors. Falco, Tetragon and EDR products do that well; we would rather read their alerts.
