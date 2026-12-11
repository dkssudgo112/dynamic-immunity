# Changelog

## 0.0.1 (pre-release)

First public version. Pre-release: commands, configuration keys and the rule format may still change.

- Reflex layer: deterministic rule engine with per-client stages, decoy paths, decoy credentials, burst and probing detection, and the agent exfiltration check.
- AI defender: an always-on agent built from short runs (inbox, timers, bounded steps) with a narrow tool set. Providers: `claude`, `codex`, `agy`, `gemini` CLIs, the Anthropic API, OpenAI-compatible endpoints, the Gemini API.
- Immune cycle: replay verification against recorded attacks and normal traffic, observation, automatic promotion, expiry, the self-test drill, vaccine packs.
- Adapters: reverse proxy, authorization endpoint for nginx / Envoy / Traefik, WSGI and ASGI middleware, Claude Code hook, stdio MCP proxy with tool pinning, log tail and canary files.
- People: Slack, Discord, Telegram and webhook notifications with approvals by reaction or reply, local dashboard, CLI.
- Advisory feed from OSV.dev with temporary rules; registered updates and AI-drafted patches that run only after approval.
