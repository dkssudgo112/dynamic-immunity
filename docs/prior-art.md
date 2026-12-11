# Prior art

Dynamic Immunity borrows from a lot of existing work. This page lists what we read, what we took from each project, and where this project differs. Everything here was read on the web on 2026-12-11; nothing was installed or run. Star counts and version numbers are left out on purpose because they go stale.

If you maintain one of these projects and something here is wrong, please open an issue.

## What we were looking for

One loop, covering both running servers and running AI agents:

1. decide **before** an action runs (allow / ask / deny),
2. track trust per client or per session and reduce privileges as it drops,
3. turn observed attacks into candidate rules automatically,
4. check each candidate against recorded attacks **and** recorded normal traffic,
5. run it in observe-only mode, then promote it without a human,
6. share the result in a form the receiver verifies again.

As of the date above we did not find an open-source project that does all six for both servers and agents. Several do parts of it very well.

## Agent runtime guardrails, policy engines, sandboxes

| Project | What it does | Idea we borrowed | Difference |
|---|---|---|---|
| [Pipelock](https://github.com/pipelab-org/pipelock) | Egress and MCP firewall for agents with DLP | Per-session threat score with warn→block escalation and de-escalation timers; version-locked rule bundles | Rules are written by people; no replay gate or observe-then-promote stage |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Policy engine, sandbox rings, kill switch, MCP gateway | Decision engine kept separate from enforcement points | No learning loop |
| [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) | Sandboxed agent runtime with kernel-level file, network and process policy | Risky policy changes wait for review | Kernel-level, so not portable to all three desktop OSes; no attack-derived rules |
| [Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) | OS sandbox (Seatbelt, bubblewrap) | All egress forced through a local allowlist proxy | Static configuration; no session trust |
| [LlamaFirewall / PurpleLlama](https://github.com/meta-llama/PurpleLlama) | PromptGuard, AlignmentCheck, CodeShield scanners | Different scanners for different message roles | Needs ML models at decision time; no rule learning or sharing |
| [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Programmable rails for LLM apps | Separate stages for input, output and execution | Rails are hand-written |
| [Invariant Guardrails](https://github.com/invariantlabs-ai/invariant) | Rule language over agent traces | Flow rules ("read inbox, then send externally") | No promotion or sharing |
| [Cupcake](https://github.com/eqtylab/cupcake) | Rego policies through Claude Code and Cursor hooks | More than two decisions (allow, block, warn, require review) | No learning or sharing |
| [CaMeL](https://github.com/google-research/camel-prompt-injection) | Research interpreter that tracks data provenance | Provenance labels checked at tool-call time | Research code, not maintained as a product |
| [AARM specification](https://arxiv.org/abs/2602.09433) | Spec for pre-execution interception with session context | The forbidden / context-deny / context-allow split | A specification, not an implementation |
| [SED](https://github.com/Infini-AI-Lab/SED) | Distills judged attack trajectories into policies | Memory written only after an episode ends | Policies are injected as prompt text, not enforced deterministically; no benign replay |
| [OPA](https://github.com/open-policy-agent/opa), [Cedar](https://github.com/cedar-policy/cedar) | General policy engines | Engine and enforcement point are separate | Stateless; no feedback loop |

## MCP security

| Project | What it does | Idea we borrowed | Difference |
|---|---|---|---|
| [mcp-pin](https://pypi.org/project/mcp-pin/) | Lockfile of tool-definition digests | Changed or added tools are blocked until re-approved | Integrity only |
| [Snyk agent-scan](https://github.com/snyk/agent-scan) (formerly mcp-scan) | Scanner for agents, MCP servers and skills | Discover every local agent configuration | Scan-time, not in the call path |
| [Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | YARA and LLM analyzers for MCP tools | Signature packs for tool descriptions | Detection only |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) | Runs MCP servers in isolated containers | The gateway, not the agent, holds credentials | No content rules |
| [agentgateway](https://github.com/agentgateway/agentgateway) | MCP / A2A proxy | Policy at the gateway | Tool poisoning is out of scope |
| [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) | Taxonomy | Rule tags | Not a tool |

## Server runtime defense

| Project | What it does | Idea we borrowed | Difference |
|---|---|---|---|
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Log and HTTP detection with a shared blocklist | Only signals from hash-verified, unmodified scenarios count toward the shared list | Shares IP reputation; detection rules stay human-written |
| [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | Generic attack rules for WAFs | Anomaly scoring instead of single-rule verdicts; sampling mode for rollout | Human-curated |
| [Coraza](https://github.com/corazawaf/coraza), [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | WAF engines | Embeddable engine; detection-only mode | No learning |
| [Sigma](https://github.com/SigmaHQ/sigma) | Vendor-neutral detection rule format | `status` (experimental → test → stable) and a `falsepositives` field | Promotion is manual |
| [fail2ban](https://github.com/fail2ban/fail2ban) | Bans hosts after repeated failures | Bans that expire | Local only |
| [Falco](https://github.com/falcosecurity/falco), [Tetragon](https://github.com/cilium/tetragon) | Syscall-level detection and enforcement | Rules + lists + exceptions | Linux only |

## Vulnerability response

| Project | What it does | Idea we borrowed |
|---|---|---|
| [OSV.dev](https://github.com/google/osv.dev) and the [OSV schema](https://github.com/ossf/osv-schema) | Vulnerability database and API | Input format for the CVE feed |
| Dependabot `cooldown`, Renovate and pnpm `minimumReleaseAge` | Delay ordinary version updates | Security fixes take a fast path; ordinary updates wait |
| Google CodeMender with OSS-Fuzz | AI-written patches with compile, crash-reproduction and regression checks, then human review | Patches are proposed, not applied |

## Defenses that learn, and attacks on their learning

| Work | What it does | What we took | Difference |
|---|---|---|---|
| Self-Evolving Defense, SED ([arXiv:2609.36603](https://arxiv.org/abs/2609.36603), 2026) | A judge model reads each agent trajectory; harmful ones are distilled into plain-language policies, organised into a tree and retrieved into the agent's prompt | The evaluation questions: attack success after learning, benign utility, frozen versus evolving memory | Our learned rules are match conditions enforced by code before the action runs. Nothing is generalised into broader rules, and every rule passes replay, an observation period and a scope |
| Poisoning Self-Evolving Security Policies ([arXiv:2611.33385](https://arxiv.org/abs/2611.33385), 2026) | Shows that one real attack makes SED learn an over-broad policy that refuses legitimate requests, and that a broadness-check gate reduces it | The broadness check: the writer names legitimate requests that must keep working, and a rule that matches one is refused and narrowed. Also the measurement: legitimate tasks, unrelated tasks and attack success, with intervals | We found the same failure in our first measurement, plus the opposite one (rules vetoed by planted traffic), and added standing, scope and disputes. See [evaluation.md](evaluation.md) |
| Membrane ([arXiv:2606.05743](https://arxiv.org/abs/2606.05743), 2026) | Pairs each harmful condition with a similar benign case so the defense learns the boundary | Cited by the paper above as the precedent for contrastive examples; we did not read it ourselves | — |

## Formats we want to stay compatible with

- **In:** OSV schema for advisories.
- **Out (planned):** Sigma YAML, with `status` mapped to antibody states; SecLang for CRS-compatible WAFs.
- **Tags:** OWASP LLM / Agentic / MCP Top 10 IDs, MITRE ATLAS technique IDs, CWE.

## Names

At the time of writing, the PyPI names `dynamic-immunity` and `dynimmune` were unused. Nearby names in the same space are `immunity-agent` (an alias of Prismor) and the "AgentImmune" preprint. We did not check trademark databases.
