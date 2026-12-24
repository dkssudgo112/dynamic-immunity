# Changelog

## Unreleased

- Accept `x[i] += v` in learned programs and add a bounded `study` program that returns measurements only. The research loop can now carry a model-written `study` with its research method. It runs on synthetic practice only and is replaced only by winning the existing matched audit. Its effect inside the product has not been measured.
- Publish a [registered generation comparison](benchmarks/rsi/README.md) on generated services. The first run did not support the core hypothesis. A follow-up with a model-written `study` met every registered criterion on unseen generated services (36.1% to 59.7% of later attacks stopped, +3.5 points over the unchanged method). Real services and third-party replication remain unproven.
- Add approved [input contracts](docs/cli.md#contract): a model declares what each page accepts, a second model and recorded ordinary requests check it, and everything else on the page is refused after approval. A request that only breaks a contract is not held against its sender.
- Patch drafts return to their author when tests fail or a second model objects. `patch draft --all` fixes a whole survey in one change.
- Qualify Python updates with pip older than 22.2, which has no `--dry-run`. Ubuntu 22.04 ships such a version and every qualification failed there.
- Publish a [registered comparison](benchmarks/siege/README.md) with Coraza and CRS, CrowdSec and Semgrep on eight generated services. The whole response let none of 6,413 pooled attacks through and refused no ordinary request; the open-source combination let 1,473 through. The built-in rules alone were weaker than Coraza with CRS. Real services and third-party replication remain unproven.
- Review the rules that the survey writes before the first attack. After the observation period a second model judges each one by the weakness it guards and by ordinary requests to that page. Before, such rules were always held for lack of evidence, so the first attack got through. After an objection the first match brings the next review, and the reviewer is shown the requests that matched. A rule held then is rewritten from the objection and observes again. A rule refused for its form gets one repair.
- Have the survey put every choice on record that a page with a rule offers. A rule that would refuse one of them never reaches the reviewer.
- Tell rule writers that a regex on `args` tests one parameter wherever it was sent.
- Publish a [registered learning study](docs/learning.ko.md) on eight generated services. After one attack, 112 instead of 329 unseen attacks got through, and 193 instead of 528 that adapted to the guard, with no ordinary request refused. A second attack brought no further improvement. Nearly all of the gain came from rules written from the source before the attack, which the attack moved to blocking. With only the rules written from the attack, 276 got through. In a follow-up trial the rules reviewed ahead cut what the first attack achieved from 145 requests to 56. They also refused 1.2% of 5,966 combined ordinary requests, more than the 1% fixed beforehand. With the choices of two services on record it is 0.8% of the same requests.
- Investigate attacks that nothing objected to. Patrol compares recorded requests with ordinary use of the same page and names the clients that differ, and an incident now shows what its client got through before the first alarm. Both proxies and the WSGI and ASGI adapters also record how long an answer was and which parameters were sent in another spelling. Neither the answer nor the original spelling is kept. Until somebody finds such a client hostile, its requests teach no rule without a model.
- Compare every request with what *other* clients do. An intruder who first used the site like everybody else had good standing after ten minutes. Patrol looked at none of its requests from then on, and they even counted as ordinary use for the next address. Nobody makes ordinary use for himself now. In a replay of attacks from the earlier studies, patrol shows the model 93 to 102 of 112 such intruders instead of none to 29, and 99 instead of 90 of those who attack at once. One of six [registered criteria](docs/growth.ko.md) was missed: from an address used like a colleague's the day before, 88% of the intruders found so far instead of 90%.
- Take back what patrol did to a client if the investigation finds it harmless and nothing else has objected. An investigation that finds an attack takes the client's requests out of the sample of normal traffic.
- Keep an open question of patrol on the machine that has it. The other machines of a fleet took it for a verdict.
- Mark the names of parameters and pages, and the ordinary requests shown next to an attack, as untrusted text for the defender. Clients choose all of them.
- Show the reviewer of a rule the attack it was written from, similar ordinary requests and how to read the rule. A held rule from an attack is rewritten from the objection up to twice.
- Publish a [registered study of learning from attacks alone](docs/growth.ko.md) on eight new generated services, without rules from the source. After one attack 108 instead of 332 unseen attacks got through, and 207 instead of 605 that adapted to the guard. The version before these changes let 215 and 402 through. No more ordinary requests were refused. A second attack helped in only four of eight services (113 to 94), so the registered criterion for continued improvement was not met.

- Keep a list of [weak spots](docs/defender.md#weak-spots): what the survey found in the source and what clients showed, with the requests that got through. `immunity spots repair` drafts a fix of the code, else an input contract for that page only, and asks for approval. With `patch.daily` set, drafts start by themselves after an attack. That is off by default. Whether repairs stop more than learned rules do has not been measured.
- Ask more of a drafted fix. The tests that come with it have to fail without it, and they no longer run with the credentials in the environment of the guard. Approval requests for drafted fixes and contracts stay open for seven days. If the code has changed by then, the tests run again on both together before the merge.
- Record a request that the approved WAF release refused as refused. The Python proxy and the Rust edge kept it as one that had reached the application, so an investigation could take a stopped attack for a successful one. Rebuild the edge.
- Add `reflect` and `recall` to the bounded programs, for a [study](benchmarks/rsi/README.md#learning-from-the-cases-of-other-services) of learning from the cases of other services. Nothing in the product calls them yet.

## 0.2.0 (pre-release)

- The [web wheel](docs/waf.md) bundles Coraza 3.8.1 and OWASP CRS 4.31.0. New web sites start in WAF observation. Existing homes retain their settings. The lean distribution remains available without Go.
- Add request blocking to the Python and Rust proxies after labelled validation, operator approval and restart. Scope approvals to the worker, upstream and protected workflows. Track missing decisions and allow independent WAF rollback.
- Preserve DI denials and decoys. Review disagreements separately and use only human-confirmed counts in research. See the [local measurement](benchmarks/results/waf/approved-loopback.json) and [한국어 운영 안내](docs/waf.ko.md).
- Add [defense knowledge](docs/knowledge.md), [reviewed exercise memory](docs/arena-memory.ko.md) and [object access and credential revocation](docs/object-access.md).
- Upgrade both the proxy and the worker and rebuild Rust Edge. The previous release and its preview videos remain available.

- Read model replies that use XML `<invoke>`/`<parameter>` tool-call markup through the same defender toolbox gates as JSON calls, and keep the defender prompt on JSON.
- Expand built-in server probes: client-supplied path rewrite headers are refused; alternate loopback/internal address spellings, identifier template expressions and absolute file paths in file-like routes are flagged or refused.
- Add the opt-in bounded recent request log (`server.recent_context_seconds`, default off) so an incident can show the same client's earlier unflagged requests as untrusted context.
- Update the model-backed arena attacker: restate the application's accepted spelling profile every generation, separate broken variants from blocked ones, add parser-differential and percent-encoded parameter-name hints, and give reasoning models 8,192 output tokens.
- Extend model-attacker guidance with administrator-only field values, credential/id chaining across responses, and checking every documented operation.
- Add identity/service-role and duplicate-header variants to the model attacker's protocol guidance.
- Show concrete winning request spellings in the model attacker's later feedback and mention delayed/asynchronous effects to re-check.
- Treat client-supplied `X-Service-Role`/`X-Internal-Role`/`X-Admin-Role` headers as internal-header abuse and extend privileged-field tagging to `access_level`/`privilege_level`.
- Match decoded parameter arguments (`args`) for internal-URL and privileged-field rules, covering JSON Unicode-escaped bodies.
- Add JSON Unicode-escape and fresh-client-address guidance to the model arena attacker.
- Remind the model attacker that an earlier issued credential can stay valid after new issuance is blocked.
- Refuse internal-address URL parameters in query or body (including alternate loopback spellings); flag privileged role/scope assignments through client-writable fields for investigation.

## 0.1.0 (pre-release)

Connect the local guard and its authorized worker in one command. This release adds advisory monitoring, supervised virtual patches, staged software updates and long-term incident review. See the [operator guide](docs/README.md) or [한국어 사용 설명서](docs/README.ko.md) for setup and upgrade steps.

- [Connect a guard](docs/cli.md#protect) with a loopback listener or an MCP stdio server and the authorized worker. Check site examples before serving and report when traffic reaches the decision engine.
- [Group distinct risk patterns](docs/virtual-patching.md) under one monitored approval. Verify every condition against separate subjects. See the [research and evidence limits](docs/research-evidence.md).

- Pin the [proxy and Claude Code hook configuration](docs/deployment.md), validate individual rule inputs and isolate failed evaluations. Python and Rust now preserve parameter boundaries and conditional SQL text. The ASGI adapter checks WebSocket handshakes. Reinstall existing hooks and rebuild the edge.
- [Dashboard sign-in](docs/cli.md#dashboard) uses a terminal code. Data routes including metrics require authentication. Channel-restricted approvals stay with the designated approvers in the dashboard.
- Upgrade Fleet hubs before nodes. New clients require authenticated responses. Evidence collection reports rejected records while continuing to validate later rows. A stream containing any rejected record ends with a failure status.

- [Advisory watch](docs/watch.md) correlates untrusted bulletin IDs with registered assets and requires independent, expiring evidence before qualification. Automatic slots can bind new IDs without editing configuration. Enabling watch replaces legacy feed drafts and automatic feed update requests for the home. Existing queued feed jobs drop external prose.

- [Virtual patching](docs/virtual-patching.md) adds separately approved, monitored vetoes for a verified deployment, with code review or runtime evidence alone. Legacy CVE drafts now observe only. Migrate any existing CVE protection before switching workers. Confirmed repair, false positives, service failure and expiry end temporary protection.

- [Detect long-term intrusion signals](docs/persistence.md) with opt-in 30–365 day review, persistent alert context and authenticated inventory comparisons. Require a separately signed policy and fresh corroboration for temporary actor-scoped containment.

- [Approve supplemental alerts](docs/adapt.md) with `immunity adapt`. Bind a Claude review or local survey to mapped files, or use a runtime-only plan. Learn from feedback, test on later records and require human approval for each activation.

- [Qualify urgent updates](docs/response.md) with `immunity respond`. Link a confirmed advisory to deployed software, source review and detector evidence. Test a pinned release in isolation, request human approval, verify the rollout and check rollback on failure.

- [Analyze missed incidents across tools](docs/gaps.md) with `immunity gaps`. Combine explicit detector decisions with independent reviews, propose an ordered rule using a local baseline or an authorized research model, and verify it on later activity. Export a review report and a separate advisory queue without changing enforcement.

## 0.0.3 (pre-release)

This release includes the enterprise integrations, local training tools and offline review studies that followed 0.0.2. The [English](docs/README.md) and [Korean](docs/README.ko.md) manuals cover deployment, model access, messaging and human review. See the [CLI reference](docs/cli.md) for commands and options.

- Compare [review alerts based on event timing](docs/hyperagents.ko.md#ai가-새-관찰값을-만들면-실제-탐지가-늘어나는가) with a fixed research procedure on the same HTTP records. Both final candidates raised new false alarms and failed review. The experiment changed no blocking decisions.
- Check [relationships between fields](docs/arena-league.ko.md) on a local policy replica. Recheck past decisions when comparing learners and count distinct decisions when evaluating [research schedules](benchmarks/external/OBSERVATIONS.md).

- Add [workday review](benchmarks/external/workday/README.md) across five channels, weekly workload simulation and restartable scoped memory. Publish six model turns and two held-out evaluations. Distinguish policy, transport and service outcomes in the loopback fixture.

- Add [timed contact review](benchmarks/external/relations/README.md) under `immunity access-review --compare-relations`. Publish frozen five-generation results, contact display costs, history comparisons and three offline rebuilds. Keep the original account review default.

- Compare fixed, pressure-based and model-authored access review schedules under one daily ceiling. The [LANL workload and context study](benchmarks/external/capacity/README.md) records losses from both the selected schedule and added observations. The default queue stays intact.

- Record delayed verdicts and compare local daily review profiles with `immunity review-cycle`. [Six real model generations](benchmarks/external/FEEDBACK.md) failed to sustain gains on either external task. No change to alert handling or enforcement.

- Add optional [offline incident review](benchmarks/external/PRIORITY.md) with separate expert ranks, dated operator verdicts and resumable local history. Six model generations improved agreement with expert queues but displaced priority cases and did not establish better threat detection.

- Compare model-written relationship measurements and review rankings under a [constant hourly budget](benchmarks/external/QUEUE.md). Replay consecutive files with `flow-review --queue --queue-from HOUR`. The separate lab and early detection criteria failed, so enforcement remains unchanged.

- Add opt-in source timelines, private resumable flow reviews, blind sampling and delayed labels. Report [four-corpus transfer results](benchmarks/external/CONTEXT.md) for six new model turns, including the failed early-coverage test. No changes to network enforcement.

- Compare six real model turns with frozen network controls on [CTU-13](benchmarks/external/NETWORK.md). Add offline `immunity flow-review` for separate adjudications, review volume and per-source grouping. Later captures do not meet the sustained improvement criteria.

- Add optional [local Coraza + CRS observation](docs/waf.md) for Rust and Python proxies, recorded WAF replay, and paired comparisons on four public HTTP panels.
- Record separate human incident labels, sample high-confidence opinions, and check new denial rules against operator-confirmed benign events. Add [fixed-budget access review](benchmarks/external/AUTH.md) and six frozen model turns.
- Publish [time-forward external comparisons](benchmarks/external/PROSPECTIVE.md) of model-authored programs. Add the optional `guarded` and `extension` HTTP profiles, an advisory field comparison based on dated judgements, and outcome continuity measurements.

- Add [adaptive arena training](docs/arena.md#adaptive-training-on-a-local-replica), local decision parity checks, an optional multi-model synthetic red team and a paired loopback service replica. Research candidates must also retain prior arena decisions. Explicit model refusals stop author fallback.

- [Adapt HTTP models to new services](benchmarks/external/ADAPTATION.md) with clean calibration, four-fold normal scoring and labeled history. Add optional account behavior analysis for authenticated ASGI and WSGI requests. Review new training releases on the Defender cycle, compare against all prior verification cohorts and keep one previous model for rollback.

- [Research web representations](benchmarks/external/WEB.md) with model-authored token classes, grammar orders, temporal windows and bounded scoring programs. Add `immunity web-profile` for site-specific verification, approval and withdrawal in Python and Rust Edge. Existing sites retain their current policies.

- [Author and independently evaluate new detection features](benchmarks/external/DISCOVERY.md). Persist two research rounds, freeze programs and forecasts, and require separate approval for local activation. The bundled MCP policy now links an untrusted instruction to a subsequent publishing action with a shared reference. No additional HTTP blocks passed review.

- [Study external failures](benchmarks/external/TRANSFER.md) with a budgeted author and independent evaluation. Ship 24 reviewed HTTP checks and ask before MCP effects linked to untrusted instructions. Explicit `agent.confirm_after_untrusted` settings take precedence.

- [Register model predictions before grading](docs/hypotheses.md), revisit them over a year and carry measured outcomes into later research. The reviewed bundled learner saves about 31% of interpreter steps on the 32-deck replay.
- Add [paired AgentDojo and OWASP CRS evaluations](benchmarks/external/README.md) and configurable review of MCP actions following untrusted tool responses.

- Protect [dedicated Redis and Valkey accounts on the server](docs/write-protection.md). Check cache inputs and predicted mutation replies. Statically review Lua calls and key references. Gate mode now rejects pinned scripts outside the supported grammar. Exercise provisional SQL writes and confirm rollback through an independent connection.

- Add [memory dreaming](docs/dreaming.md) for recurring issues, bounded method recall, independent transfer tests and monthly trends. Renew worker leases during long tasks, recover interrupted jobs under the new owner, and reject stale acknowledgements.

- Inspect reviewed Redis and Valkey scripts, transactions, Memcached text commands, SQL parameters and bounded responses. Add [native ACL previews, server counters and in-process driver checks](docs/stream-commands.md#without-a-session-gateway). Verify on [five disposable servers](benchmarks/results/stream-commands.json).

- Add [opt-in command inspection](docs/stream-commands.md) for Redis, PostgreSQL and MySQL session channels. Check batches, read rates and prepared executions before forwarding. Separate observations, verified operation receipts and signed product decisions. [Reproduce the native service checks](scripts/command_lab.py).

- Allow explicitly selected [individual inventory sources](docs/inventory.md) to sign the same evidence separately for central review and local enforcement. Reject reused keys and conflicting trust zones for the same audit feed. Skip unrelated records in mixed native logs.
- Report recent checks and outstanding signed monitor targets per operation. Expire cached results with the supporting site and backend evidence. [Verify all 46 eligible callbacks](scripts/coverage_lab.py) against a reference list.
- Inspect bounded prefixes of large and streamed middleware requests and replay their contents. Keep site credentials out of MCP child processes and Defender CLIs. Include checkouts under CI build directories in dependency inventory and source review.
- Release shared in-memory SQLite connections when their store goes away and close failed Fleet and model HTTP responses before retrying.

- Add [AI setup and gateway](docs/ai-gateway.md) with named model profiles, private credential references, verification, ordered role routes, loopback-only and offline modes, tool permissions, and shared daily spending limits. Treat an empty provider list as disabled.

- Persist [collection progress and defense experiments](docs/memory.md) per installation. Resume log readers across restarts, rotate bounded OSV detail checks and revalidate expired local rules on fresh evidence. Preserve operator vetoes.

- Supervise the Windows Edge listener through a parent-owned pipe and test the release executable in Windows CI. Review agent writes to Codex, Gemini, VS Code and Git worktree trust settings. Keep formatting-only edits to known editor preferences low risk.

- Ship [immunity-connect](docs/connecting-products.md) for application workspaces. Test new mappings offline and verify live exports and fixed audit reads. Compare independent asset lists against per-operation evidence across trusted observers.
- Recheck past panels, solved local server contracts and individual enterprise episodes before publishing an authored learner. [Replay the new learner](benchmarks/retention.py) and inspect the trade-offs in sparse examples.

- [Enroll Windows named pipe clients](docs/windows-stream.md) with certificate-specific service directories and per-logon access. Verify the Windows backend image path and account, and exercise revocation and recovery using real MySQL clients on Windows Server 2025.

- [Register server-first and long-lived sessions](docs/stream-access.md) from managed directories. A pinned client can follow membership changes through private Unix sockets. Verify live revocation, signed backend status and site restart with PostgreSQL, MySQL and Redis.

- Enroll [HTTP and TCP services behind Envoy](docs/mesh.md) by role from Kubernetes Services, NetBox, ServiceNow, Ansible or local directories. Publish private filesystem discovery resources and test service generation checks against a disposable Kubernetes API, HTTP app and Redis.

- Discover [Guacamole desktop connections](docs/guacamole.md) from PostgreSQL and MySQL. Build a dedicated authorization extension, check direct connections and verify the opening receipt before returning the tunnel. Exercise both providers with a live VNC display in CI.

- Enroll [local QEMU guests](docs/virtualization.md) through libvirt. Check selected domain permissions for one Linux group against a signed roster and site policy. Keep central sharing optional. Run native libvirt, polkit and virsh in an offline CI guest.

- Prepare [database views for direct clients](docs/database-views.md) and per-login checks for excess privileges. Scope each permission to a live worker session and at most five seconds. Track publication separately from application checks. Exercise native psql and mysql clients and JDBC prepared statements in CI.

- Discover [PostgreSQL and MySQL databases](docs/databases.md) with a read-only catalog grant. Measure aggregate activity and notify on surges. Bind managed SQLAlchemy operations to database generations and recheck pending writes at commit.

- Add [versioned plugins and rotating product grants](docs/extensions.md), path and query binding, cursor collection, typed binary clients and vendor-side handlers. Generate Git, Gerrit, Jenkins and Linux file permission hooks. Keep model login state separate from product grants. Automated Claude Code calls now require `IMMUNITY_CLAUDE_CLI_API_KEY`.
- Build the optional [GPL Linux module sensor](drivers/linux/README.md) separately. Test its lifecycle and Linux file permission decisions inside a network-free guest. Reserve the outage fixture port during parallel Rust tests.

- Add guided and scripted onboarding, explicit CLI or API authors, optional independent decoder generation and a [product client, collector and authorization hooks](docs/onboarding.md#generate-a-product-client) for paired OpenAPI data. Verify two releases against a real loopback product API.
- Bundle the [Codex-authored learner](benchmarks/results/agent-cli-lineage.json) after replaying both generations and 30 additional task sets. Keep the existing research procedure and saved local learning history.

- Add [system registration](docs/onboarding.md) with built-in or model-written operation adapters, reviewed workflow learning, independent Arena checks, signed pilot deployment and rollback. Periodically test equivalent lower-cost programs even without new traffic.
- Add an opt-in [enterprise control plane](docs/enterprise.md) with authenticated multi-domain evidence, policy induction, independent approvals, staged signed releases, offline vetoes and local rollback. Exercise it with `immunity arena --surface enterprise` and the temporary CLI lab.

- Close SQLite handles when a request thread exits, including when cyclic garbage collection is delayed. Added a loopback connection-lifetime regression test under a low descriptor limit.
- Let an explicitly assigned research model author new learners and research procedures. Compare their children on identical tasks in a bounded value interpreter. Inspect the published pair and its history with `immunity evolve --lineage`.
- Add exact installed-package and vendor evidence to local review priorities. Measure labelled outcomes, action timing and verified recovery separately from replay and loopback results. See the [research and field report](docs/hyperagents.ko.md).
- Compare bounded defensive search strategies even without traffic. Inspect the paired audit with `immunity evolve --research`. Reuse verified combinations on supported incidents and exclude operators implicated in confirmed false positives.
- Check competing subgroup explanations and context coverage before proposing a rule. Report misses during practice separately from the post-learning replay and exam. See the [experiments and limits](docs/strategy-search.ko.md).
- Show validated CVE references and optionally correlate inventory matches with CISA KEV for notification priority only.
- Route OSV malicious-package matches to a distinct critical incident workflow, even without a published fix. Added optional CycloneDX and SPDX JSON inputs and package-independent response bindings.
- Added scheduled defensive experiments, optional example contracts, a normal client regression suite and bounded history. See [the experiment report](docs/defense-experiments.ko.md).
- Added optional nginx advisory monitoring, OSV update bindings, verification and rollback reporting across notification channels. Approval handoff is transactional.
- Recorded the rule writer for independent promotion reviews, checked distinct relevant normal examples and corrected the timing of Arena measurements.

## 0.0.2 (pre-release)

The learning loop was measured against the attack described in "Poisoning Self-Evolving Security Policies in LLM Agents" ([arXiv:2611.33385](https://arxiv.org/abs/2611.33385)) and hardened. [docs/evaluation.md](docs/evaluation.md) has the cases and the numbers before and after.

- Learned rules have a scope. A rule refuses everyone only when normal use of the same route or tool was seen and left alone; otherwise it leaves clients in good standing alone (a few passes per rule and day) and, on an agent, asks instead of refusing. `immunity antibody list` shows it as "applies to".
- A client in good standing that matches a learned rule is a dispute. Two independent ones narrow the rule; five reject a rule that is still observing. Before, one such match rejected the rule, which let a few aged addresses veto it.
- Samples of normal traffic record who sent them and whether that client was in good standing. A client's samples are removed when it touches a decoy or is refused by a built-in rule, and an event cited as evidence is removed. One client can own at most 200 samples.
- The model-free synthesizer learns only from clients with strong evidence against them. A rate limit is not evidence.
- Refusals that only learned rules asked for cannot quarantine or block a client and do not cost it its standing.
- The AI defender has to pass `must_allow` with every rule: legitimate requests on the same route or tool that must keep working. A rule that matches one is refused. The prompt explains why, and when `deny` is the right action.
- New: `benchmarks/learning_robustness.py` (scripted rule writers) and `benchmarks/live_writer.py` (a connected model writes the rule), with the results used in the documentation.

A second round, after reading further (Paragraph and the allergy attacks on signature generators, VEPA, Membrane, OEP, HARD, EVOMAL, PRECEPT):

- The built-in synthesizer was rewritten. It used to turn whatever the attack requests had in common into one rule, which an attacker can feed: add a parameter to be learned, then drop it. A rule is now tied to the attacked route or tool and names one parameter, and parameters the route is not known to take are ignored.
- A rule that is not tied to a route or tool is always scoped.
- Learned rules may not contain exceptions (`not`, `ne`) or client addresses. On the agent surface a rule that also matches legitimate requests is kept for sessions that read outside content instead of being refused.
- New: requests that must keep working are on record (`immunity keep list|add|remove`). The survey fills the list from the application's code, the defender's `must_allow` examples are added to it, and every candidate rule from any writer is checked against it. An entry added by an operator withdraws a rule already in force.
- The defender's incident view includes ordinary use of the same routes, and titles of imported rules are marked as untrusted.
- Vaccine packs: a site exports only rules it learned from its own attacks, that stopped something there and were not disputed; an imported rule is not exported again. New: `immunity vaccine revoke <pack>`.
- New setting `learning.max_antibodies` (500).
- New settings under `learning`: `clean_quorum`, `reject_quorum`, `clean_pass_budget`, `clean_pass_window_seconds`, `precedent_samples`, `standing_recovery_seconds`, `corpus_per_client`. An existing database is migrated when it is opened.
- Fixed on Windows: `immunity hook` and `Store.close()` now close every SQLite connection, including those opened on other threads.


Source of other open-source tools was read (guards for agents and servers, and autonomous testing agents; nothing was run), and three things were measured and changed. [docs/evaluation.md](docs/evaluation.md), third round.

- The agent gate reads a command line the way a shell does instead of matching a pattern over its text. Downloaded content that is executed is refused in 78 of 78 spellings written for the test (36 before); 61 harmless command lines that mention such a command or pipe a download into something that reads it as data are all left alone (23 were refused before). New module `innate/shell.py`.
- A file that one call downloads and a later call in the same session runs is put to the person (`innate.agent.staged-exec`).
- A match with normal samples rejects a learned rule only when five independent clients did it at different times. Before, one request sent ahead of the attack from an address that was kept clean made the right rule look wrong. The sample of normal traffic is spread over two-hour windows, a rule is checked against it again before promotion, and a rule's note names who sent matching requests before it existed. New settings `learning.normal_window_seconds`, `normal_support_windows`, `corpus_windows`.
- A decoy credential is recognised base64-encoded (also inside a larger encoded file), hex-encoded and reversed, on both surfaces.
- New decoy credentials are random strings without a common prefix. Existing installations keep theirs.
- A run of variation selectors counts as hidden text; reading `/proc/<pid>/environ` counts as access to secrets; the scanner list knows ffuf, commix and wfuzz by their default headers.
- New: `benchmarks/command_forms.py` and `benchmarks/signals.py`.


The arena: a simulated attacker and the defence evolve against each other in memory (`immunity arena`, [docs/arena.md](docs/arena.md)). What it found was fixed. [docs/evaluation.md](docs/evaluation.md), fourth round.

- New: `immune/arena.py`, `immunity arena`, `benchmarks/arena.py`.
- The built-in synthesizer takes "normal use" only from clients in good standing. A request that got through unnoticed no longer talks it out of the parameter an attack depends on.
- New request fields `args` (parameters from query, form body and JSON body in one normal form) and `route` (the path without path parameters and trailing slash). The synthesizer writes its rules on them. Views stored by an earlier version are upgraded when read.
- Matching samples reject a rule only when the clients behind them outnumber the clients caught doing the same thing four to one (`learning.normal_to_hostile_ratio`).
- The agent gate follows a tool named through a variable on the same command line and reads `${IFS}` as a separator.
- The arena has three attackers (`--attacker search|scanner|reader`, `--source-decoy`), the last two modelled on what the prompts and limits of PentAGI and Shannon describe, and a third surface (`--surface exfil`) after promptfoo's layering of encodings.
- A decoy credential is recognised under two layers of encoding (35 of 53 chains, 20 before).
- `--attacker model` (`--attacker-provider`, `--attacker-model`): a language model as the attacker in the arena. Each simulated day it devises new rewrites from what got through and what was refused, gives up a kind of trick that is blocked, changes its approach when it is stuck, and tries again everything that ever worked; only what the model application confirms counts, and it is shown outcomes, never the defence's rules. It follows patterns of promptfoo, PentAGI, ARTEX and Shannon. Tested with a stand-in for the model; no figures are reported yet.
- `--attacker swarm` (a planner with workers that re-plans within the day, after public descriptions of ARTEX), `--writer model` (the connected AI defender writes the rules) and `--early`.
- New, off by default: `learning.contain_while_observing`. A rule written from an attack recorded here refuses clients without standing while it still only observes clients in good standing.
- The defender loop runs the arena once a day on a private copy of the rules (`defender.timers.arena`) and reports spellings the rules do not cover.
- Requests that matched a learned rule no longer count towards a client's standing.
- The defender's prompt describes the `route` and `args` fields.

What the guard costs a request was measured for the first time, and three things the measurement found were changed. [docs/performance.md](docs/performance.md) has the numbers, before and after.

- New: `benchmarks/latency.py`. Microseconds per request, requests a second for one process and for the authz endpoint, the cost of learned rules, what happens under attack and beyond the limit.
- A rule is turned into a function the first time it is used and keeps its compiled patterns. Before, patterns were kept in one cache of 2,048, and an engine with more than that compiled every one again on every request (120 ms per request with 2,000 two-pattern rules; 1.4 ms now).
- A rule that names a route, a tool or another exact value is looked up by that value instead of being tried on every request. 500 learned rules for 500 routes cost a request 0.39 ms before and nothing now.
- A decision is one transaction. An established client's record is not rewritten for a request nothing is noted about (`server.touch_seconds`, 60), and the draw for the sample of normal traffic is made in memory. A request from a known visitor: 0.12 ms before, 0.06 ms now.
- New: `server.max_wait_ms` (50) and `server.overload` (`allow` or `deny`). A request that would wait for the engine longer than that is not judged and gets its answer at once, with a `guard-overload` alert. It still counts against its sender's rate, and a client above the burst rate is refused while the overload lasts. Before, requests waited without limit; behind nginx that ended in the 6 s timeout and the request being forwarded unchecked.
- A blocked client that keeps sending is refused from memory after its first requests of the minute (`server.blocked_recorded_per_minute`, 30; `server.blocked_recheck_seconds`, 2). The first ones are still recorded: rules are written from them, which the arena showed when they were not. Every process reads who is blocked from the store every two seconds, so a block or a release made by another process holds under any load.
- New: `/metrics` on the dashboard port, in the text format Prometheus reads: decisions by outcome, rules, clients by stage.
- The WSGI and ASGI middleware slow down at most 32 responses at a time, as the proxy and the authz endpoint already did.
- The authz endpoint queues 128 waiting connections (5 before), and the nginx snippet keeps its connections to the endpoint open. Without that the endpoint answers about half as many checks.
- New, experimental: an edge in front of the engine ([docs/edge.md](docs/edge.md)), written in Rust (`edge/`). It refuses blocked clients, passes the requests no rule can match, and asks the engine about the rest. `immunity authz --edge` publishes what the engine knows (`edge/policy.json`) and takes in what the edge passed (`edge/passed.jsonl`); `immunity edge policy` prints the policy once. `tests/test_edge_conformance.py` checks on some 9,000 requests and 600 random rules that the two read requests alike.
- Fixed: a check the authz endpoint could not read was answered 400, 414 or 431, which a front proxy takes for "the guard is down" and forwards. A hundred header lines were enough to get a request past the guard. Such a check is now refused, and a check may arrive with any method.
- Fixed: on Python 3.14 the MCP proxy forwarded a line nested 100,000 levels deep, because that version parses it where earlier ones gave up. The guard now refuses what is nested more than 512 levels deep, on every version.
- New: the engine's request path in Rust. `immunity-edge check` is the authorization endpoint judged by the edge itself: it reads a request (`edge/src/reader.rs`), evaluates the rules (`exact.rs`, with its own reading of Python's regular expressions) and decides and records (`engine.rs`) as the Python engine does, on the same store, on every core. The Python side stays what writes and checks rules, and is the reference: the three parts were compared with it on 3 million whole requests, 6 million pattern and text pairs, 2.4 million rule and view pairs, and some 800,000 steps of scripted traffic after which the two stores are the same row for row. 145 of the 151 tests the Python engine already had pass with the edge judging. [docs/edge.md](docs/edge.md) says how the two are kept alike and where they differ on purpose.
- Under load the edge's engine does what the Python engine cannot: a request it has no time for is still refused if a rule refuses it, and a store that has no time does not change what is decided, only what is recorded. With 1,024 connections and every request an attack from a new address, every one is refused.
- `immunity authz` has the edge judge when `immunity-edge` is installed or built, and judges itself when it is not (`--engine auto`, the default; `--engine python` and `--engine edge` say which). With the edge judging, the command writes the policy, starts the edge on the port it was given, stays beside it for the defender, the rules and the comparison of what the edge wrote down, shows the edge's counters on the dashboard, and takes the edge down with it when it is stopped. Both engines work on the same store, so going back is that one option.
- New: `immunity-edge proxy`, the reverse proxy in Rust, judged by the edge's own engine: a request is read whole, its body included, judged, and only then sent on. It takes a request in one way only and answers 400 to the rest, writes what it sends to the application anew from what it parsed, keeps its connections to the application, and passes bytes unread only for a WebSocket the application agreed to. Plain HTTP on both sides. `immunity proxy` starts it when the edge is installed or built and neither side speaks TLS (`--engine auto`, the default), after asking the application which decoy paths it serves, and stays beside it as `immunity authz` does; `--engine python` has the Python proxy do it. Compared with the Python proxy on 491 requests (the same answers, the same requests at the application, the same stores) and sent 120,000 malformed ones.
- The Python proxy passes the application's answer on with the application's own `Server` and `Date`; it used to add a second pair of its own.
- New: `edge.verify`. An edge that judges writes down one request in a thousand (never one with a body or a credential); the defender's worker reads the same request with the Python reader, tries the same rules, and raises `edge-diverged` if the two differ.
- New: `tests/test_nginx.py` puts the endpoint, Python's and the edge's, behind a real nginx with the configuration the documentation gives. CI runs it, and every comparison of the edge with the engine, on Python 3.10 to 3.14.
- New: `benchmarks/loadgen` and `benchmarks/edge_engine.py`: load for an authorization endpoint, and the edge's engine beside the Python endpoint under it.
- New: `immunity fleet` ([docs/fleet.md](docs/fleet.md)). Several machines share what they decide about clients (a block on one is a block on all, within seconds), take their rules from one hub where the defender runs, and send the hub what they recorded, so that it learns from an attack wherever it arrived. Signed with a shared secret; every machine keeps judging from its own store.
- Fixed, in the reverse proxy: after a request that asked for a protocol switch, bytes were passed both ways whatever the application answered. If it answered 200, every later request on that connection reached it unread: `GET /anything` with `Upgrade: x`, then the attack. Bytes now pass only for a WebSocket and only after the application has answered 101; any other answer is an ordinary one, and the connection goes on being read. Requests with such headers also never had their outcome recorded, so probing with them counted for nothing.
- Fixed: of a header that came twice the guard read the last line, and the application got both. `Content-Type: application/x-www-form-urlencoded` followed by `content-type: text/plain` had a form read as text; a decoy credential in a first `Authorization` line went unnoticed behind a second. The proxy, the authz endpoint and the ASGI middleware now join the lines into one value, as HTTP does, for the guard and for the application.
- Fixed: with `server.trust_forwarded_for` the client was the first address in `X-Forwarded-For`. A proxy that appends (nginx's `$proxy_add_x_forwarded_for`) leaves what the client sent in front, so a client chose its address with every request and was never the same client twice. It is now the last address, the one the proxy added, or with `server.forwarded_hops` proxies in front that many from the end. **If more than one proxy in front of the guard adds an address, set `server.forwarded_hops`**, or every client looks like the innermost proxy.
- The reverse proxy reads a request in one way only and answers 400 to what could be read in two: a length and chunks, two lengths, a length that is not digits (`-1` made it read until the connection ended), a header line that is not `Name: value` (`Content-Length : 5` ended the header, and the body became the next request), a carriage return in a value, chunk sizes like `0x5`, a second `Host` or `Content-Type`, a target that is not a path (`ws://x/admin/config.json` was a path of its own to the guard and `/admin/config.json` to a server). An answer the application cuts short closes the client's connection. `X-Forwarded-Proto` from a proxy in front is passed on when that proxy is trusted. The application's answer is read the same way: a header line with a carriage return in it (which the parser of the standard library took for two lines, so that `X-A: b\rSet-Cookie: admin=1` went to the client as two headers), a continued line or a coding other than `chunked` is 502. An answer before the answer (103 Early Hints) is no longer taken for the answer. The application is told one `Content-Length`, however the client spelled it. A client that sends nothing for thirty seconds is let go.
- Fixed: an attack in a parameter named like a credential was not seen. The value of such a parameter (`token`, `password`, `api_key`, any name with one of these in it) was replaced by `<redacted>` when the request was read, before the rules. `/search?token=1'+union+select...`, `/files?api_key=../../etc/passwd` and `/login?username=admin&password='+or+1=1--` passed. Rules now see the query and the parameters as they were sent; the values are replaced when a request is written down, as with a body. Nothing more is kept than before. A parameter whose name only reads like a credential once it is decoded (`tok%2565n`, a full-width `token`) kept its value in the stored query while `args` had it replaced; it is replaced in both.
- A request target with any scheme is read for its path (`ws://host/admin/config.json` is `/admin/config.json`, as it is to a server that accepts it). Only `http://` and `https://` were.
- Fixed: three shapes of request made the reader raise, and the adapters forward a request when the guard fails. A character reference of more than 4,300 digits (`&#999...;`, which fits in a query string), an absolute request target that `urlsplit` refuses (`http://[`), and a JSON body with half a surrogate pair (`"\ud800"`) each got a request past the proxy and the middleware, the first two past the authz endpoint as well. All three are read now. The reader no longer raises at all: a request it cannot read comes back marked as such and is refused (`reflex.unreadable`), and a test sends it 4,000 hostile shapes. The agent side asked the user instead of letting the call pass; `WebFetch` and download commands with such an address are classified now.
- Fixed: the password of an ordinary login was kept. A body is stored with a flagged request and, which the documentation did not say, with a sample of normal traffic; credentials were redacted in the query and in `args`, but the body was kept as sent. A body is now kept only up to the first value of a parameter whose name looks like a credential, in whichever notation (`password=`, `"password":`, `<password`, also `password confirmation=` and `<soap:password`): by then it has been decoded, and a decoded password can contain the very characters that would mark its end. The token that guards a form against forgery is not taken for one, since whole frameworks put it first. Rules still see the body whole, and `args` still names every parameter. Samples and events already in a store are not rewritten.
- Fixed: `Content-Type: Application/JSON` named no kind of body the guard looks into, so the body was not read and the application read it all the same. A media type is read whatever its case.
- Every body is read. Until now a body was looked into only under a handful of content types; an application that reads a body as JSON whatever it is called, or that forgives a broken byte, was reached past every rule about bodies. The first 64 KB of any body are read as text, and as JSON if they begin like JSON. The fields of a `multipart/form-data` body are parameters like those of any other form (in `args`, and in `body` as `name=value&...`); a file counts as the name it was sent under, and what it contains is not read. A part is a file only if it is written the way HTTP clients write one: header lines that end in CR LF, one `Content-Disposition` line with `name` and a `filename` that is not empty, each once, as a bare token or a plainly quoted string. And only in a form that is written that way all through: nothing before the first delimiter, every part plain, nothing in any part that could be a delimiter to somebody. A part whose header never ends is, to a framework that reads on to the next empty line, the owner of the next part's content, so one such part makes every file after it a field somewhere. Any other part is read as a field, header and all, because applications read such a part differently from each other, and what one takes for a file another takes for a parameter. A part that names an encoding (`Content-Transfer-Encoding: base64` or `quoted-printable`) is read decoded as well, since some applications decode it. Werkzeug was run beside the reader on 600,000 generated forms: of 245,000 values it gave an application as fields, none was left unread. A boundary that can be read in two ways (given twice, as `boundary*`, with blanks around the `=`, under a media type that only mentions `multipart/form-data`) is none, and the body is then read as text, whole. A delimiter is a line of its own; the same bytes inside a value do not end a field.
- Fixed: every upload was refused where the guard sees bodies (the proxy and the middleware). A zero byte anywhere in the first 4 KB of a body counted as `has_null`, and every image has one. A zero byte now counts in the target, in what a form says, and in a body that the client calls text or a form (JSON, XML, `text/*`, `x-www-form-urlencoded`) and sends as it is. It does not count in a part of a form that names a file in any way (such a part is read if it is not plainly a file, but a file is made of zero bytes), under any other content type or under none, in a body that is compressed or in UTF-16, or in the frames of gRPC and Connect. One that is written out (`%00`, or `\u0000` in JSON) counts in any body. What a body looks like decides nothing, so a few stray bytes do not switch the rule off. The price: an upload sent under a form's content type, which is what `curl --data-binary` does without `-H`, is refused; send it under its own.
- Fixed: the check of a rule's pattern could itself fail (`a{4294967295}`, `(?a)(?u)a`), and it let through what only Python's own matcher can decide: a backreference by name, a conditional group, atomic groups and possessive quantifiers (which exist only from Python 3.11), `\N{...}`. All of these are refused now, on every version, so that a pattern means the same in this engine and in the edge.
- Fixed: a body of sixteen thousand alternating combining marks cost the reader 57 ms, some thousand times an ordinary request, because normalizing sorts the marks on a letter and CPython sorts them the slow way. Twenty such requests a second kept the proxy or the middleware busy with nothing else. More than thirty combining marks in a row are now cut to thirty before normalizing (0.1 ms).
- The four learning benchmarks give the same figures before and after these changes.

## 0.0.1 (pre-release)

First public version. Pre-release: commands, configuration keys and the rule format may still change.

- Reflex layer: deterministic rule engine with per-client stages, decoy paths, decoy credentials, burst and probing detection, and the agent exfiltration check.
- AI defender: an always-on agent built from short runs (inbox, timers, bounded steps) with a narrow tool set. Providers: `claude`, `codex`, `agy`, `gemini` CLIs, the Anthropic API, OpenAI-compatible endpoints, the Gemini API.
- Immune cycle: replay verification against recorded attacks and normal traffic, observation, automatic promotion, expiry, the self-test drill, vaccine packs.
- Adapters: reverse proxy, authorization endpoint for nginx / Envoy / Traefik, WSGI and ASGI middleware, Claude Code hook, stdio MCP proxy with tool pinning, log tail and canary files.
- People: Slack, Discord, Telegram and webhook notifications with approvals by reaction or reply, local dashboard, CLI.
- Advisory feed from OSV.dev with temporary rules; registered updates and AI-drafted patches that run only after approval.
