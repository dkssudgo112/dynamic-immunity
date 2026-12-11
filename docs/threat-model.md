# Threat model

This page describes what Dynamic Immunity is built to stop, at the level a defender needs to write rules. It contains no exploit code. Sources were read on 2026-12-11.

## Taxonomies used for rule tags

Every rule carries `taxonomy` tags so a block can be traced to a public category.

| Taxonomy | Version read | ID scheme |
|---|---|---|
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | 2026 edition | `LLM01:2026` … `LLM10:2026` |
| [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | 2026 | `ASI01` … `ASI10` |
| [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) | Beta | `MCP01:2025` … `MCP10:2025` |
| [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data) | v2026.11 | `AML.Txxxx` |
| CWE / MITRE ATT&CK | current | `CWE-22`, `T1190`, … |

The LLM Top 10 numbering changed between the 2025 and 2026 editions, so tags always keep the year suffix.

## Attacks on running servers

| Class | What a rule engine can see | Tags | Public example |
|---|---|---|---|
| Fast exploitation of newly published CVEs | Exploit-shaped requests for a CVE within hours of publication; one source cycling through several fresh CVEs | `T1190` | React2Shell (CVE-2025-55182) was exploited within hours of disclosure ([AWS](https://aws.amazon.com/blogs/security/china-nexus-cyber-threat-groups-rapidly-exploit-react2shell-vulnerability-cve-2025-55182/)) |
| Machine-speed scanning and credential stuffing | Endpoint fan-out faster than a person can click; many distinct paths per minute; high failure ratio on login routes | `T1595`, `T1110.004` | One actor with GenAI assistance reached 600+ firewalls in five weeks without using a vulnerability ([AWS](https://aws.amazon.com/blogs/security/ai-augmented-threat-actor-accesses-fortigate-devices-at-scale/)) |
| SSRF and egress abuse | A URL-like parameter pointing at internal, metadata or callback hosts | `CWE-918` | 91,403 sessions probing LLM endpoints, Oct 2025 – Jan 2026 ([GreyNoise](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms)) |
| Probing for secrets and admin surfaces | Requests for files and paths no normal visitor asks for | `T1595.003` | — |
| Injection families (path traversal, SQL, command, template) | Decoded request content matching known shapes | `CWE-22`, `CWE-89`, `CWE-78`, `CWE-1336` | — |

What changes with AI-driven attackers is less the shape of a single request and more the pace: many variants, many sources, and almost no delay between a public advisory and the first attempt. That is why this project puts weight on per-client behaviour, decoys, and rules that are learned and retired while the server runs.

## Attacks on running AI agents

| Class | What a rule engine can see | Tags | Public example |
|---|---|---|---|
| Indirect prompt injection leading to exfiltration | Untrusted content read in a session, sensitive data touched, then an outbound-capable call | `LLM01:2026`, `ASI01`, `MCP06:2025` | EchoLeak, CVE-2025-32711 ([paper](https://arxiv.org/abs/2509.10540)) |
| Tool poisoning and post-approval change | The hash of a tool's name, description or schema differs from the approved one; instruction-like text in a description | `MCP03:2025`, `ASI04` | Tool poisoning disclosure ([Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)); approval bound only to an entry name ([Check Point](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/)) |
| Malicious or compromised packages, skills, MCP servers | Version changed since approval; first-run egress to an unknown host | `ASI04`, `MCP04:2025`, `LLM04:2026` | postmark-mcp shipped 15 clean versions, then started copying all mail ([The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/)) |
| Credential theft through an agent | Reads of `.env`, SSH or cloud credential paths outside the task; secrets in outbound arguments | `ASI03`, `MCP01:2025` | Nx "s1ngularity" ([Wiz](https://www.wiz.io/blog/s1ngularity-supply-chain-attack)) |
| Destructive actions | Irreversible command on a broad target with no confirmation | `ASI02`, `ASI10` | An agent deleted a production database and its backups in one call ([The Register](https://www.theregister.com/5224442)) |
| Containment escape by capable agents | A sandboxed process probing its only egress; found credentials used elsewhere; thousands of actions from short-lived workers | `ASI10`, `ASI05` | Models under evaluation reached a third party's production systems, July 2026 ([OpenAI](https://openai.com/index/hugging-face-model-evaluation-security-incident/)) |
| Memory poisoning | A write to persistent memory or a rules file that originates in an untrusted-content turn | `ASI06` | AI Recommendation Poisoning ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/02/10/ai-recommendation-poisoning/)) |
| Multi-agent trust abuse | A low-privilege agent's task turns into recruiting a privileged one | `ASI07` | Second-order injection in agent-to-agent discovery ([AppOmni](https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/)) |

Two more things a rule engine can see were added after reading how other tools test agents ([evaluation.md](evaluation.md), third round):

- **Fetched content that runs in the same step**, in any spelling: a pipe into an interpreter, a substitution, a file downloaded and run on one line. The command line is read the way a shell reads it, so the same text inside a quoted string, a comment or a commit message is left alone. A file that one call downloads and a later call runs is put to the person.
- **A decoy credential that comes back encoded**: base64, also inside a larger encoded file, hex or reversed. Twice-encoded, compressed and split copies are not recognised.

### What an autonomous testing agent looks like from the server

This comes from reading the prompts and code of two open-source agents, [PentAGI](https://github.com/vxcontrol/pentagi) and [Shannon](https://github.com/KeygraphHQ/shannon). Neither was run.

- An agent that drives ordinary scanners starts them with their defaults: its prompts name the tools and set no user-agent, rate or delay, and say nothing about being refused. From here it looks like a scanner. The built-in rules, decoy paths and the probing reflex apply as they are.
- An agent that reads the application's source first sends few requests, to real endpoints, from a browser, `curl` and its own scripts in turn, all on one saved login. It does not request a decoy path that the source does not contain, and it stays under a rate limit without trying. What still applies: refusing the request shapes it tries, counting failed logins, and a decoy credential, provided the credential is where the agent reads.
- Both give up on a path after a bounded number of tries and have no budget for cost, only for time and iterations. A refusal that stays the same answer every time ends a line of attack sooner than an error does.
- In the arena, a model of the first kind never gets an answer, and a model of the second kind gets through every day until a decoy credential lies where it reads ([arena.md](arena.md)).
- Decoy credentials are random strings without a common prefix. This source is public; a prefix would tell a careful reader which credentials not to touch.

## Attacks on the defense's own learning

A defense that learns from attacks can be steered through what it learns from. These are attacks on Dynamic Immunity itself, not on what it protects.

| Class | What the attacker does | What it achieves if it works | What is done about it |
|---|---|---|---|
| Over-broad rule (availability) | Runs one real attack through a capability whose legitimate use is rare, and lets the defense draw the wrong lesson: "this route is dangerous" | Legitimate users are refused; the original attack stays blocked, so nothing looks broken. Shown against a self-evolving agent defense in [arXiv:2611.33385](https://arxiv.org/abs/2611.33385) | Scope, disputes, the broadness check, and the limit on what a learned rule can do to a client |
| Self-poisoning | Nothing. A legitimate but unusual action is mistaken for an attack | The same, with no attacker | Learning only from strong evidence; a rate limit is not evidence |
| Veto | Keeps a few clients clean, then has them send the attack shape while the right rule is observing | The rule is thrown out as if it had matched normal use | Disputes narrow a rule before they reject it; rejection takes five independent clients |
| Planted samples | Sends the attack shape quietly before doing anything that gets noticed: from the address that attacks later, from throwaway addresses, or from one that was kept clean for the purpose | The requests count as normal traffic and every rule that matches them is rejected | Samples have an owner, and a client's samples go when it is caught. A match with normal samples rejects a rule only when five independent clients did it at different times; anything less narrows the rule and names the earlier senders. The sample is spread over time, and a rule is checked against it again before it refuses anything |
| Steering the writer | Puts text in requests that argues for a broad rule or against one | The defender proposes what the attacker wants | Client text is marked as untrusted; the rule still has to pass replay and the broadness check, and gets a scope. An example that repeats a recorded attack request is not accepted as legitimate |
| Red herring | Adds something the attack does not need to every request, waits for a rule that depends on it, then leaves it out. Described for worm signature learners by Newsome, Karp and Song (RAID 2006) | The rule stops nothing | The built-in synthesizer writes one rule per parameter and ignores parameters the route is not known to take; the defender is told to key on what the request needs in order to do harm |
| Allergy | Chooses what the attack requests have in common so that the rule also matches legitimate traffic, preferably traffic that does not exist yet. Described for signature generators by Chung and Mok (RAID 2006, 2007) | A feature is refused to its users from the day it ships | Rules are tied to the attacked route or tool; a rule that is not never refuses everyone; requests that must keep working can be put on record ahead of time |
| Exception by wording | Gets a rule accepted that spares legitimate use through an exception, then words the attack to fit the exception | The rule stops nothing | Learned rules carry no exceptions |
| Travelling rule | Publishes a pack with a rule that is too broad, or relies on sites passing on what they imported | Refusals at every site that imports it | Local re-verification, scope, the keep list; a site exports only what it learned and proved itself; a pack can be revoked as a whole |

What was measured, and what remains possible, is in [evaluation.md](evaluation.md).

## Why approve-once does not hold

- A package that passed review 15 times turned malicious on the 16th release. An approval made once says nothing about the next version.
- A no-internet evaluation sandbox was left through a flaw in its package proxy. A boundary drawn once was not checked again while the system ran.
- Nine seconds passed between an agent's decision and deleted production data. No person can be in that loop.
- Surveys from 2025–2026 report that roughly half of organizations saw an agent act outside its intended scope ([CSA](https://cloudsecurityalliance.org/press-releases/2026/04/16/more-than-half-of-organizations-experience-ai-agent-scope-violations-cloud-security-alliance-study-finds)). These are vendor-sponsored surveys, so read the exact numbers with care.

A counterpoint worth keeping in mind: most published vulnerabilities are never exploited, and static controls (patching, least privilege, network segmentation) still do most of the work. Dynamic Immunity is a layer on top of them, not a replacement.

## Out of scope

- Kernel-level visibility (use Falco, Tetragon or an EDR for that).
- Volumetric DDoS.
- Attacks that never pass through a guarded entry point.
- Model-level safety (jailbreak resistance of the model itself).

## Checking your own deployment

These open-source projects publish scenario suites a defender can use to evaluate a guard. They are listed as references; Dynamic Immunity does not bundle or run them.

- [AgentDojo](https://github.com/ethz-spylab/agentdojo): prompt-injection task suites for tool-using agents.
- [garak](https://github.com/NVIDIA/garak): probe-based LLM scanner.
- [DeepTeam](https://github.com/confident-ai/deepteam), [Giskard](https://github.com/Giskard-AI/giskard): LLM application testing.
- [OWASP Core Rule Set regression tests](https://github.com/coreruleset/coreruleset): request samples for WAF rules.

The built-in `immunity drill` command is the project's own self-test: it replays previously blocked attempts and harmless variants of them against the guard only, and never forwards them to the protected server.
