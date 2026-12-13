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
| Membrane ([arXiv:2606.05743](https://arxiv.org/abs/2606.05743), 2026) | A safety memory that stores each attack pattern with a benign counterpart; the guard reads the retrieved pairs when it decides | Keeping the legitimate side on record | Membrane's guard may allow a request that clearly matches the benign side. Our list only ever refuses rules; it never lets a request through |
| VEPA ([arXiv:2610.12813](https://arxiv.org/abs/2610.12813), 2026) | Executable symbolic guardrail rules; an LLM proposes patches, a deterministic verifier admits them, and a rule gets authority only with enough supporting evidence | A standing set of decisions that a new rule must not break | VEPA assumes mostly honest feedback labels. Here both kinds of evidence can be manufactured by an attacker, so support never restores a scope that disputes took away |
| OEP ([arXiv:2605.18930](https://arxiv.org/abs/2605.18930), 2026) | Correct but untypical experiences make a self-evolving agent write over-general rules | Showing the rule writer ordinary use next to the attack | — |
| HARD ([arXiv:2608.12977](https://arxiv.org/abs/2608.12977), 2026) | Evolves an agent harness (a prompt policy and a rule gate) from failure traces | The warning in its case study: an exemption granted on wording. Learned rules here carry no exceptions | HARD keeps an edit without checking it against benign use; every rule here is replayed and checked against the keep list |
| EVOMAL ([arXiv:2608.25776](https://arxiv.org/abs/2608.25776), 2026) | Planted skills in a shared library are reproduced by coding agents and keep spreading | Not passing on what was imported, remembering where a rule came from, revoking a pack as a whole | Our packs carry match conditions, not code or instructions |
| PRECEPT ([arXiv:2611.33519](https://arxiv.org/abs/2611.33519), 2026) | Evolves secure-coding principles from an agent's own failures; code accepts a revision, a model may only reject | Confirmation of the split we already had: the reviewer model can hold a promotion, never grant one | PRECEPT accepts on fresh paired runs; we promote on an observation period |
| Paragraph (Newsome, Karp and Song, RAID 2006; [author copy](https://intelli-sec.cs.berkeley.edu/papers/paragraph.pdf)) | Red herring and related attacks on learners that generate worm signatures | The redesign of the built-in synthesizer: one parameter per rule, known parameters only | — |
| Allergy attack and Advanced Allergy Attacks (Chung and Mok, RAID 2006 and 2007) | Making a signature generator block normal traffic; the second paper argues a corpus of normal traffic does not prevent it | Tying rules to the attacked route, and a keep list that can name traffic before it exists | Read as abstracts only |

## Read in December 2026: other guards, and tools on the other side

Source was read; nothing was installed or run. What was measured afterwards is in [evaluation.md](evaluation.md), third round.

| Project | What it does | What we took | Difference |
|---|---|---|---|
| [Prismor](https://github.com/PrismorSec/prismor) | Self-hosted control plane for agents: policy per rule in observe or enforce, MCP pinning, canaries, rule candidates mined from session history | Staged execution (a script downloaded earlier in the session); not letting a blocked agent's own report feed learning | The closest project on the agent side. Its mined rules wait for a person; there is no replay against recorded attacks and normal traffic, and no server surface |
| [HOL Guard](https://github.com/hashgraph-online/hol-guard) | Hooks, an MCP proxy and an approval centre for coding agents; blocks package installs | — | No learning, no server surface |
| [Doberman](https://github.com/DobermanCore/Doberman-Core) | Deterministic guard for coding agents with an adaptive layer that can only tighten; loosening needs a possession factor | Confirmation of the same rule here: learning tightens, people loosen | Agents only |
| [injection-guard](https://github.com/Zazel-pixel/injection-guard) | One-file hook guard, measured on public datasets, with a list of what it misses | The spellings of download-and-run it lists as open; its regression lists as a check on our classifier | Patterns over text; warns after a tool call instead of deciding before one |
| [open-appsec](https://github.com/openappsec/openappsec) | Machine-learning WAF that learns what is normal in the protected environment | "Normal" needs several sources in several time windows | A model over payloads, not explicit rules; servers only |
| [gatewarden](https://github.com/limitcool/gatewarden) | AI-assisted WAF behind `forward_auth`; a model proposes rules, a person publishes them | — | Early; no replay, no agents |
| [Arcjet](https://github.com/arcjet/arcjet-js) | SDK that protects server routes and agent tool calls | — | Decisions involve the vendor's service; no learning |
| [nono](https://github.com/nolabs-ai/nono) | Kernel-enforced sandbox for agents, with credential injection | — | Isolation instead of judgement; a good layer underneath this one |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) | Scans skills and MCP servers before installation | — | Before install, not at run time |
| [Uber ADR](https://github.com/uber/ADR) | Detection and response for agents in production: a cheap first triage, then deeper reasoning | The two-step use of a model, as a way to keep the defender affordable (not built yet) | Detection after the fact |
| [AiSOC](https://github.com/beenuar/AiSOC) | Self-hosted SOC: rules that must be seen to fire on replayed events, retro-hunts over history | A new rule names earlier matching requests, and is checked again before promotion | Works on telemetry after the fact |
| [mcp-gateway-security-bench](https://github.com/mapyr/mcp-gateway-security-bench) | A benchmark of checks for MCP intermediaries | A list to hold our MCP proxy against (roadmap) | — |
| [promptfoo](https://github.com/promptfoo/promptfoo) | Evaluation and red-team framework for LLM applications | Transformed copies of a planted value; hidden text in variation selectors; reads of `/proc/*/environ` | It tests; it does not sit in the path |
| [PentAGI](https://github.com/vxcontrol/pentagi), [Shannon](https://github.com/KeygraphHQ/shannon) | Autonomous penetration-testing agents | What such an agent looks like from the server, from their prompts and limits ([threat-model.md](threat-model.md)) | The other side. Read to defend against; never run |

## Simulators and co-evolution, read for the arena

| Work | What it is | What we took | What it does not give |
|---|---|---|---|
| [WAF-A-MoLE](https://github.com/AvalZ/WAF-A-MoLE), [AutoSpear](https://github.com/u21h2/AutoSpear) | Mutational testers for WAFs with meaning-preserving operators | Named operators that keep a request's meaning | Whether the mutated request still works is assumed, not checked |
| WAFFLED ([arXiv:2503.10846](https://arxiv.org/abs/2503.10846)) | Fuzzes the difference between a WAF's parser and the application's | The application's own parser as the judge; changing the wrapping, not the payload | No learning on the defence side |
| [CyberBattleSim](https://github.com/microsoft/CyberBattleSim), [CybORG CAGE 4](https://github.com/cage-challenge/cage-challenge-4), [NetSecGame](https://github.com/stratosphereips/NetSecGame) | Attack and defence simulators for reinforcement learning | Legitimate users as participants whose failed work counts against the defence | Network movement, not request traffic; the evaluations use fixed attackers |
| [gotestwaf](https://github.com/wallarm/gotestwaf) | Payload, encoder and placement combinations against a WAF | Blocked attacks and passed legitimate requests scored separately | No adaptation |
| Competitive co-evolution (Rosin and Belew 1997; Watson and Pollack 2001) | Why two populations that train on each other cycle and forget, and the hall-of-fame remedy | The archive that is tried again every generation, reported at its worst | — |
| The Attacker Moves Second ([arXiv:2510.09023](https://arxiv.org/abs/2510.09023)) | Defences reported near 0% attack success fall to attackers that adapt | A final exam by a different, larger search than the one trained against | — |

## Formats we want to stay compatible with

- **In:** OSV schema for advisories.
- **Out (planned):** Sigma YAML, with `status` mapped to antibody states; SecLang for CRS-compatible WAFs.
- **Tags:** OWASP LLM / Agentic / MCP Top 10 IDs, MITRE ATLAS technique IDs, CWE.

## Names

At the time of writing, the PyPI names `dynamic-immunity` and `dynimmune` were unused. Nearby names in the same space are `immunity-agent` (an alias of Prismor) and the "AgentImmune" preprint. We did not check trademark databases.

## Product registration and extension lifecycle

The [OpenClaw manifest registry](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/manifest-registry.ts), [activation planner](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/activation-planner.ts) and [refresh queue](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/agents/auth-profiles/oauth-refresh-queue.ts) informed our separation of installation, activation and credential renewal. OpenClaw is [MIT licensed](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/LICENSE). We wrote our own [registry](../src/dynamic_immunity/onboarding/plugins.py) and [product grant manager](../src/dynamic_immunity/onboarding/oauth.py).
