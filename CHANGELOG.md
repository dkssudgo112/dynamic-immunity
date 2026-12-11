# Changelog

## Unreleased

The learning loop was measured against the attack described in "Poisoning Self-Evolving Security Policies in LLM Agents" ([arXiv:2611.33385](https://arxiv.org/abs/2611.33385)) and hardened. [docs/evaluation.md](docs/evaluation.md) has the cases and the numbers before and after.

- Learned rules have a scope. A rule refuses everyone only when normal use of the same route or tool was seen and left alone; otherwise it leaves clients in good standing alone (a few passes per rule and day) and, on an agent, asks instead of refusing. `immunity antibody list` shows it as "applies to".
- A client in good standing that matches a learned rule is a dispute. Two independent ones narrow the rule; five reject a rule that is still observing. Before, one such match rejected the rule, which let a few aged addresses veto it.
- Samples of normal traffic record who sent them and whether that client was in good standing. A client's samples are removed when it touches a decoy or is refused by a built-in rule, and an event cited as evidence is removed. One client can own at most 200 samples.
- The model-free synthesizer learns only from clients with strong evidence against them. A rate limit is not evidence.
- Refusals that only learned rules asked for cannot quarantine or block a client and do not cost it its standing.
- The AI defender has to pass `must_allow` with every rule: legitimate requests on the same route or tool that must keep working. A rule that matches one is refused. The prompt explains why, and when `deny` is the right action.
- New: `benchmarks/learning_robustness.py` (scripted rule writers) and `benchmarks/live_writer.py` (a connected model writes the rule), with the results used in the documentation.
- New settings under `learning`: `clean_quorum`, `reject_quorum`, `clean_pass_budget`, `clean_pass_window_seconds`, `precedent_samples`, `standing_recovery_seconds`, `corpus_per_client`. An existing database is migrated when it is opened.
- Fixed on Windows: `immunity hook` and `Store.close()` now close every SQLite connection, including those opened on other threads.

## 0.0.1 (pre-release)

First public version. Pre-release: commands, configuration keys and the rule format may still change.

- Reflex layer: deterministic rule engine with per-client stages, decoy paths, decoy credentials, burst and probing detection, and the agent exfiltration check.
- AI defender: an always-on agent built from short runs (inbox, timers, bounded steps) with a narrow tool set. Providers: `claude`, `codex`, `agy`, `gemini` CLIs, the Anthropic API, OpenAI-compatible endpoints, the Gemini API.
- Immune cycle: replay verification against recorded attacks and normal traffic, observation, automatic promotion, expiry, the self-test drill, vaccine packs.
- Adapters: reverse proxy, authorization endpoint for nginx / Envoy / Traefik, WSGI and ASGI middleware, Claude Code hook, stdio MCP proxy with tool pinning, log tail and canary files.
- People: Slack, Discord, Telegram and webhook notifications with approvals by reaction or reply, local dashboard, CLI.
- Advisory feed from OSV.dev with temporary rules; registered updates and AI-drafted patches that run only after approval.
