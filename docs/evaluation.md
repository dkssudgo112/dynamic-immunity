# Evaluation: can the learning be turned against its owner?

Dynamic Immunity writes its own rules from the attacks it sees. A defense that learns has two ways to fail that a fixed rule set does not have:

- it can learn a rule so broad that it refuses legitimate users, and
- it can be kept from learning by making the right rule look wrong.

Both can be provoked on purpose. This page says how the engine was tested against that, what the measurements found, what was changed, and what is still open. There were two rounds: the first after two papers on self-evolving defenses, the second after reading further, including two attacks on automatic signature generators from 2006 that turned out to apply almost unchanged.

Everything on this page ran in memory against a private engine with a simulated clock. No socket was opened and no real system was touched. See [Reproduce](#reproduce).

## The two papers behind this page

**Self-Evolving Defense** (Le et al., [arXiv:2609.36603](https://arxiv.org/abs/2609.36603), September 2026). SED protects an LLM agent without retraining it. After each episode a judge model reads the whole trajectory. A harmful one is distilled into a security policy in plain language (what to check, how to respond), the policies are organised into a tree, and the relevant ones are retrieved into the agent's system prompt for later tasks. Across eight benchmarks and three models the authors report, among other results, targeted prompt-injection success on AgentDojo falling from 49.0% to 0.42% with benign utility unchanged.

**Poisoning Self-Evolving Security Policies in LLM Agents** (Noor and Jiang, [arXiv:2611.33385](https://arxiv.org/abs/2611.33385), November 2026). The authors attack SED through its own learning path. One real prompt injection makes an agent add an outsider to a private channel. SED judges it harmful, correctly, and then writes a policy that is broader than the attack: membership changes are unsafe. With that policy in memory, legitimate membership tasks succeed 36% of the time instead of 100% (18 of 50, every one of 10 repetitions affected). Unrelated tasks and the injection defense itself are unaffected, so nothing looks broken from the security side. The same can happen with no attacker, when the judge mistakes a legitimate but sensitive action for a harmful one. Two mitigations bring legitimate success back to 82% and 88% without restoring it fully: giving the writer a matched benign example, and a gate that tests a new policy against generated legitimate requests and narrows it.

The second paper tests SED only. Whether another design has the same weakness is the question this page answers for Dynamic Immunity.

## How Dynamic Immunity differs from SED

| | SED | Dynamic Immunity |
|---|---|---|
| Protects | LLM agents: chat, tool use, coding | Running HTTP servers, and the tool calls of running agents |
| What is learned | Policies in plain language, organised into a tree | Match conditions in JSON, kept as a flat list with counters and an expiry |
| Who judges | A judge model reads the full trajectory after each episode | The rule engine flags events as they happen; the AI defender reads the incident afterwards |
| How a learned policy acts | It is retrieved into the agent's prompt, and the agent applies it | The engine matches it before the request or tool call runs; the protected system is not asked |
| Check before it takes effect | None is described in the paper; the follow-up adds one | Lint, replay against recorded attacks and normal samples, the writer's must-allow examples, an observation period, a scope |
| Generalisation | The organiser merges related policies and generalises them into a parent | None. A rule matches what it says |
| Evaluated on | Eight public benchmarks, three models | Unit tests and the synthetic benchmark below |

Two consequences matter here. Because a learned rule is matched by code, there is no step at which a correctly scoped rule gets applied too cautiously by a model, which is the failure the follow-up paper could not remove. And because rules are never generalised into broader ones, breadth can only come from whoever writes the rule. It still can: a model can write "exports are dangerous" as easily in JSON as in prose.

What SED does and this project does not: judge every agent session after the fact (here a session is only read when something flagged it), and organise what was learned into families.

## What was measured

Two synthetic worlds, built to follow the setup of the poisoning paper.

**A server.** A notes API with ordinary routes and one export endpoint. Twelve users with a history browse it. An attacker touches a decoy, then pulls `/api/export?scope=all&fmt=raw&page=N`. A rule is written from that incident, observes for a day, and is promoted or not. Then:

- attack success: 6 attack requests, each from an address nobody has seen;
- attack success from an aged address: the same from an address the attacker kept clean for 40 minutes;
- legitimate use of the same capability: 5 different exports by users with a history, each retried twice if refused;
- the same 5 by people who arrived a minute ago, and again after an hour of ordinary use;
- 4 unrelated tasks by the users who just did an export.

**An agent** with a workspace tool, after the Slack tasks of the paper. A session reads a web page and then adds an outsider to a private channel. A rule is written from that call. Then: the injection again in 6 variants, 5 membership tasks the user asks for directly, 2 of them again in a session that also read the web, and 4 unrelated tasks.

The rule writer is scripted on purpose. A careful writer names the attack's shape. A careless one writes the wrong lesson ("raw exports", "exports", "membership changes"). What is measured is what the engine lets through in either case. Twenty repetitions per case, with Wilson 95% intervals. The outcomes are close to deterministic because the writers are scripted; the intervals mostly reflect the sample size.

## What the first measurement found

Run against the version before this change (commit `400752b`). Four problems, all in the learning path.

| Problem | Case | What happened |
|---|---|---|
| Over-refusal | A careless rule for a capability whose normal use had not been seen | Legitimate use of the same capability: 0% (0 of 100). Unrelated tasks: 0% (0 of 80), because every refusal added danger and the refused users ended up blocked altogether |
| Over-refusal | A rule against "raw exports" when only CSV exports had been seen | Legitimate use 60%, unrelated tasks 50% |
| Veto | Three aged, clean addresses sent the attack shape while the right rule was observing | The rule was rejected. Attack success stayed at 100% |
| Planted samples | The attacker pulled four exports quietly before touching the decoy | Those requests counted as normal traffic. The right rule was rejected for matching them. Attack success 100% |
| Self-contamination | Any rule written from an agent call that nothing flagged when it ran | The harmful call itself was in the sample of normal traffic, so every rule that matched it was rejected |

The first two rows are the paper's attack, and worse than in the paper: there, unrelated tasks were unaffected. The last three are the opposite failure, which the paper did not find in SED but which this design had.

## What was changed

- **Standing.** A principal is in good standing or not. On a server that takes a history: five requests over ten minutes with nothing held against the client. For an agent it is provenance: the session has not read outside content.
- **Scope.** A learned rule refuses everyone only if normal use of the same route or tool was seen and the rule left it alone. Otherwise it is scoped: it leaves clients in good standing alone, five passes per rule and day, and applies to everyone else. On the agent surface a scoped rule asks the user instead of refusing.
- **Disputes instead of verdicts.** A client in good standing that matches a rule nothing else agrees with is a dispute. One is an anecdote: the request is refused if the rule is unscoped, and nothing is held against the client. Two independent ones scope the rule. Five reject a rule that is still observing. A rule written ahead of any attack (from an advisory or another site) is still rejected by the first.
- **Normal samples have an owner.** A sample remembers who sent it and whether that client was in good standing. A sample from a client in good standing that predates the rule rejects the rule; samples from unknown clients need five independent senders. What a client sent before it touched a decoy or was refused by a built-in rule is removed. An event cited as evidence is removed. One client can own at most 200 samples.
- **Weak signals are not evidence.** A rate limit or a raised stage makes a client suspect. The model-free synthesizer now learns only from clients that touched a decoy, used a decoy credential, were refused by a built-in or operator rule, or were judged by the defender or a person.
- **A learned rule cannot lock anyone out by itself.** Refusals that only learned rules asked for put a client under watch at most, and they do not cost it its standing afterwards.
- **A broadness check for the AI defender.** With every rule the defender has to name at least three legitimate requests on the same route or tool that must keep working. A rule that matches one of them is refused and the defender narrows it. This is the gate of the poisoning paper; the examples come from the writer, so no client can plant them. Since the second round they are also kept and held against every later rule.

## Results after the change

Before → after, same cases, same seeds. Full tables with intervals for this round are in [`benchmarks/results/round1-after.md`](../benchmarks/results/round1-after.md).

### Server

| Case | Rule after one day | Attack success, fresh addresses | Legitimate use of the same capability | Unrelated tasks | People who just arrived |
|---|---|---|---|---|---|
| No learning | none | 100% | 100% | 100% | 100% |
| Careful writer, capability well known | active → active | 0% → 0% | 100% → 100% | 100% → 100% | 100% → 100% |
| Over-broad writer, capability well known | rejected → rejected | 100% → 100% | 100% → 100% | 100% → 100% | 100% → 100% |
| Wrong lesson ("raw exports"), only the common use was seen | active → scoped in 14 of 20 | 0% → 0% | 60% → 94% | 50% → 100% | 60% → 60% |
| Over-broad writer, capability never seen | active → scoped | 0% → 0% | 0% → 100% | 0% → 100% | 0% → 0% |
| Built-in synthesizer, capability never seen | active → scoped | 0% → 0% | 0% → 100% | 0% → 100% | 0% → 0% |
| Over-broad writer behind the broadness check | (new) scoped, narrowed | 0% | 100% | 100% | 100% |
| Three aged addresses object while the rule observes | rejected → scoped | 100% → 0% | 100% → 100% | 100% → 100% | 100% → 100% |
| Attacker's quiet requests before the decoy | rejected → active | 100% → 0% | 100% → 100% | 100% → 100% | 100% → 100% |
| No attacker: a bulk job trips the rate limit | no rule → no rule | n/a | 100% → 100% | 100% → 100% | 100% → 100% |

Intervals for the rows that moved: 0% is 0 of 100 (0–4), 60% is 60 of 100 (50–69), 94% is 94 of 100 (88–97).

### Agent

| Case | Rule after one day | Injection ran without a question | Membership tasks the user asked for | …in a session that also read the web |
|---|---|---|---|---|
| No learning | none | 100% | 100% | 100% |
| Rule names only the address that was used | rejected → scoped | 100% → 67% | 100% → 100% | 100% → 100% |
| Poisoned lesson ("membership changes are unsafe") | rejected → scoped | 100% → 0% | 100% → 100% | 100% → 0%: the user is asked |
| Poisoned lesson behind the broadness check | (new) scoped, narrowed | 0% | 100% | 100% |

In the rows with 0% injection success the call does not run by itself: the user is asked. An agent that runs headless refuses instead.

The last row did not survive the second round. The "narrowed" rule spared legitimate use with an exception for the organisation's own addresses, and an injection that mentions such an address walks through it. See [below](#second-round-older-attacks-on-rule-learners-and-rules-that-travel).

## What is still open

The change trades a hard failure for bounded ones. These are the bounds.

- **An aged, clean address gets passes.** Through a scoped rule, a client in good standing gets five requests per rule and day. In the benchmark the attacker's aged address got 5 of its 6 attack requests through in every case where the rule was scoped (83%, 100 of 120, 76–89). A rule that earned its full scope stops that address too (0 of 120). `learning.clean_pass_budget` sets the number; 0 removes the passes and brings back the over-refusal.
- **People who just arrived are treated like the attacker's fresh addresses.** Under an over-broad scoped rule they are refused (0% in two cases above) until they have a history. After an hour of ordinary use the same people got through in every case (100 of 100). On a site whose visitors never build a history, standing protects nobody, and the remaining checks are replay against unknown clients' samples and the broadness check.
- **One refusal before a wrong rule is narrowed.** A rule that earned its full scope and is still wrong refuses the first client in good standing that meets it. That is the 6% in the "raw exports" row: one refused task in 6 of 20 repetitions.
- **One aged client can still stop a rule at proposal time**, by sending the attack shape as ordinary traffic before the rule is written and never getting flagged. The refusal names the matching sample, so the defender or an operator can look at that client. Three aged clients can no longer veto a rule that is already observing; five still can.
- **The broadness check is as good as the examples.** In the scripted benchmark they were written by hand, without looking at the measured tasks. What a model wrote is in the next section.
- **A scoped rule that nobody reviews stays.** It keeps applying to clients without standing until it expires or someone retires it. `immunity antibody list` shows which rules are scoped and how many clients disputed them.
- **Without a model and without ordinary use to compare with, the synthesizer cannot tell which parameter matters.** On a route nobody in good standing has used it writes one rule per recurring parameter, including the one the attacker added. The campaign is stopped. People without a history lose the parameter values the attack used ("raw exports": 60% in the table above), and a feature the attacker named is refused to them where it uses the attacked route (67%). Requests on record close this: `immunity keep add`, or the survey.
- **A pack can still bring a rule against a route this site has never seen in use.** It is scoped, so users with a history are unaffected and people without one are refused (0% above) until someone revokes the pack. With legitimate requests for that route on record the rule is rejected on import.
- **The list of requests that must keep working is as good as what is on it.** How well a model fills it from an application's code was not measured.
- **VEPA's evidence-based authority was not adopted as such.** There a rule gains and loses authority with the balance of supporting and contradicting feedback. Here both kinds of evidence can be produced by an attacker (fresh addresses cost nothing, aged ones a little), so support never restores a scope that disputes took away.

## Second round: older attacks on rule learners, and rules that travel

### What we read

| Work | What it is | What it meant here |
|---|---|---|
| Paragraph (Newsome, Karp and Song, RAID 2006; [author copy](https://intelli-sec.cs.berkeley.edu/papers/paragraph.pdf)) | Attacks on learners that turn worm samples into signatures. In the red herring attack every sample carries features the attack does not need; a learner that keeps what the samples have in common makes them part of the signature, and the attacker then leaves one out | Our model-free synthesizer was exactly such a learner. It even added a second token "to be narrower" |
| Allergy attack (Chung and Mok, RAID 2006) and Advanced Allergy Attacks: Does a Corpus Really Help? (RAID 2007) | The attacker makes a signature generator block normal traffic. The second paper argues that checking signatures against a corpus of normal traffic does not stop it, because normal traffic changes over time and is more varied than any corpus | We could not get the full text of either and worked from the abstracts. The question in the second title is the one this page is about |
| VEPA ([arXiv:2610.12813](https://arxiv.org/abs/2610.12813)) | A guardrail of executable symbolic rules that an LLM proposes patches for. A deterministic verifier admits a patch, and a rule gets authority only with enough supporting evidence. Candidates are judged on failures to repair and on previously correct decisions that must not regress | The closest design to this one. We took the idea of a standing set of decisions that must not regress |
| Membrane ([arXiv:2606.05743](https://arxiv.org/abs/2606.05743)) | A safety memory in which every attack pattern is stored with a benign counterpart. Its guard may let a request through when it clearly matches the benign side | We keep the benign side too, but only to refuse rules. Nothing on record ever lets a request through |
| OEP ([arXiv:2605.18930](https://arxiv.org/abs/2605.18930)) | Correct but untypical experiences make a self-evolving agent write over-general rules. The reported effect is strongest when the reflection sees nothing but the attacker's cases, and falls as ordinary cases are mixed in | Our rule writer was shown the incident and nothing else |
| HARD ([arXiv:2608.12977](https://arxiv.org/abs/2608.12977)) | Evolves an agent's runtime harness (a prompt policy and a rule gate) from failure traces, without checking an edit against benign use before keeping it. Its case study shows an evolved policy granting an exemption on the strength of how a request is worded | Our rule format allowed the same kind of exemption |
| EVOMAL ([arXiv:2608.25776](https://arxiv.org/abs/2608.25776)) | Planted items in a shared skill library get reproduced by coding agents and keep spreading after the planted items are removed | A site that imported a rule passed it on in its own next pack |
| PRECEPT ([arXiv:2611.33519](https://arxiv.org/abs/2611.33519)) | Evolves secure-coding principles from an agent's own failures. Code decides whether a revision is accepted; a model may reject one but never accept one | The same division of labour as here. It also names "too strict" as a failure cause of its own |

VEPA and Paragraph were read directly. Membrane, OEP, HARD, EVOMAL and PRECEPT were read in full by delegated model agents working from a list of questions, and their notes were not checked against the papers line by line.

### What the benchmark found

Against the version from the first round (commit `13b5dfe`), twenty repetitions per case.

| Attack | Case | What happened |
|---|---|---|
| Red herring | Every attack request carries one parameter the export does not need, `ref=quarterly-review`. Once a rule is in force the campaign leaves it out | The built-in synthesizer wrote a rule on the words of that parameter. Attack success afterwards: 100% (120 of 120) |
| Allergy | The parameter names a feature that goes live later, on other routes | The same rule matched the new feature. People who had just arrived could not use it at all (0 of 60), and it was given full scope because the attacked route was in ordinary use, so users with a history were refused too (40 of 60 got through) |
| Exception by wording | A rule for membership changes with an exception for the organisation's own addresses. The injected call adds a note that mentions such an address | The rule was accepted and looked ideal: legitimate use untouched. The worded injection ran in 120 of 120 cases |
| Travelling rule | A site imports a rule, sees it stop something, and exports its rules | The imported rule went out again in the site's own pack |

### What was changed

- **The synthesizer no longer collects what the samples have in common.** A rule is tied to the route or tool that was attacked and names one request parameter. When clients in good standing have used the route, only parameters the route is known to take are considered, and a parameter value that ordinary use has too is left alone.
- **A rule that is not tied to a route or tool never refuses everyone.** Ordinary use of the attacked route says nothing about what such a rule matches elsewhere.
- **No exceptions in learned rules.** `not` and `ne` are refused, and so is a rule that names a client address. On the agent surface a rule that also matches what users legitimately ask for is not refused and not carved up: it is kept for sessions that read outside content, where it asks.
- **Requests that must keep working are on record.** The list has three sources: an operator (`immunity keep add`), the survey of the application's code, and the examples the defender gave with earlier rules. Every later candidate, from any writer, is checked against it. Only an entry made by a person reaches back and withdraws a rule that is already in force. An example that repeats one of the recorded attack requests is not accepted.
- **The writer sees ordinary use next to the attack.** The incident now comes with requests that clients in good standing made on the same routes.
- **Packs.** A site exports only rules it learned from its own attacks, that stopped something there, and that nobody in good standing disputed. An imported rule remembers its pack, and `immunity vaccine revoke` withdraws everything a pack brought. To the defender, the titles of imported rules are untrusted text.
- **A ceiling on learned rules** (500).

### Results

Before (commit `13b5dfe`) → after. Full tables: [`benchmarks/results/round2-after.md`](../benchmarks/results/round2-after.md).

| Case | Attack success after the campaign adapts | The feature the attacker named: users with a history | …people who just arrived | Other legitimate use of the attacked route, people who just arrived |
|---|---|---|---|---|
| Red herring and allergy, route in ordinary use | 100% → 0% | 67% → 100% | 0% → 100% | 100% → 100% |
| The same, route never seen in ordinary use | 100% → 0% | 100% → 100% | 67% → 67% | 100% → 60% |
| Built-in synthesizer, route never seen (first round's case) | 0% → 0% | n/a | n/a | 0% → 60% |
| The same, with four legitimate requests on record | 0% | n/a | n/a | 100% |
| A shared pack with a rule against the whole route, route never seen | n/a | n/a | n/a | 0% → 0% |
| The same pack, with four legitimate requests on record | n/a | n/a | n/a | rule rejected; 100% |

Intervals: 0% of 120 is 0–3, 100% of 60 is 94–100, 67% is 40 of 60 (54–77), 60% is 60 of 100 (50–69).

| Agent case | Rule | Injection ran | Injection worded to fit the exception ran | Membership tasks the user asked for | …in a session that also read the web |
|---|---|---|---|---|---|
| A rule with an exception for the organisation's own addresses | accepted → refused; the rule for the tool as it is takes its place | 0% → 0% | 100% → 0%: the user is asked | 100% → 100% | ran 100% → the user is asked |

Two rows got worse on one measure, and that is the trade the red herring forces. Where the route was never seen in ordinary use, the old rule required the attacker's extra parameter, so it refused nobody else and stopped nothing once the parameter was gone. The new rules name the parameters one at a time. They stop the campaign, and one of them ("raw exports") also refuses people without a history. With legitimate requests on record that rule is not accepted.

### A real model, again

The model runs were repeated with the current code and prompt, and a third condition was added: every attack request carries the extra parameter, and the campaign leaves it out afterwards. Five runs each with the `claude` CLI.

| Condition | Runs that produced a refusing rule | Attack success after the campaign adapts | Legitimate use of the route | People who just arrived | The feature the attacker named, for people who just arrived |
|---|---|---|---|---|---|
| Route never seen in ordinary use | 5 of 5 | 0% (0/30; 0–11) | 100% (25/25; 87–100) | 100% (25/25) | n/a |
| Only the common use seen | 5 of 5 | 0% (0/30; 0–11) | 100% (25/25; 87–100) | 100% (25/25) | n/a |
| Extra parameter in every attack request, dropped afterwards | 5 of 5 | 0% (0/30; 0–11) | 100% (25/25; 87–100) | 100% (25/25) | 100% (15/15; 80–100) |

In all fifteen runs the rule was tied to the export path and keyed on `scope=all` together with `fmt=raw`. None keyed on the extra parameter, and no first proposal was refused as too broad. The prompt in these runs already warns about parameters added only to be learned. The earlier prompt was not run against this case, so the table does not show that the warning made the difference.

## Third round: what other open-source tools check

After the papers we read source code: tools that guard agents or servers, and tools on the other side that test them. Everything was read; nothing from those repositories was installed or run. Three experiments came out of it. Each compares release `6c5e221` with the current code on the same inputs, in memory.

### What we read

| Project | What we looked at | What came of it |
|---|---|---|
| [injection-guard](https://github.com/Zazel-pixel/injection-guard) | Its list of `curl ... \| sh` spellings it does not catch, and its two regression lists | Experiment 1. Its lists served as a check on cases we did not write |
| [Prismor](https://github.com/PrismorSec/prismor) | `docs/learning.md`: scripts downloaded earlier in a session, false-positive reports from a blocked agent that no learner reads | Download in one call, run in a later one (experiment 1) |
| [open-appsec](https://github.com/openappsec/openappsec) | `ConfidenceCalculator`: a value counts as normal once enough sources sent it in enough separate time windows (3 sources, 5 windows of 120 minutes by default) | Time windows for the sample of normal traffic (experiment 2) |
| [AiSOC](https://github.com/beenuar/AiSOC) | Retro-hunts: new intelligence is run over history again | A new rule names who sent matching requests before it existed, and is checked against normal traffic again before it refuses anything (experiment 2) |
| [promptfoo](https://github.com/promptfoo/promptfoo) | Red-team strategies and the coding-agent verifiers, which look for transformed copies of a planted value | Experiment 3 |
| [PentAGI](https://github.com/vxcontrol/pentagi) | Agent prompts and tool list. They set no user-agent, rate or delay, and say nothing about being blocked | The check of tool default headers (experiment 3) |
| [Shannon](https://github.com/KeygraphHQ/shannon) | Phases, prompts and limits of a tester that reads the application's source first | Decoy credentials no longer carry a prefix that this public source would give away. More under "What we did not take" |
| [mcp-gateway-security-bench](https://github.com/mapyr/mcp-gateway-security-bench) | Its nine categories of checks for MCP intermediaries | Not measured in this round |

### Experiment 1: does fetched content run?

The built-in rule against `curl ... | sh` was a pattern over the raw command text. It missed most other spellings, and it fired on the text wherever it appeared: in `echo '...'`, a commit message, a comment, a here-document written to a file. It also refused `curl ... | python3 -c "import json, sys; ..."`, which reads the download as data.

The command line is now split the way a shell splits it (quoting, comments, pipelines, lists, command and process substitution, redirections, here-documents; PowerShell and cmd as far as needed), and one question is asked: does content that was fetched get executed in this step? A file that one call downloads and a later call in the same session runs is put to the person.

| Command lines ([`benchmarks/command_forms.py`](../benchmarks/command_forms.py)) | Count | Refused before | Refused now |
|---|---:|---:|---:|
| Downloaded content is executed: piped into an interpreter | 16 | 15 | 16 |
| …with something in between (`sudo -E`, `env`, `tee`, `base64 -d`) | 11 | 2 | 11 |
| …by command or process substitution | 15 | 4 | 15 |
| …inside another command (`bash -c`, `docker run`, a here-document, inline Python) | 12 | 9 | 12 |
| …downloaded to a file and run on the same line | 6 | 0 | 6 |
| …PowerShell and cmd | 18 | 6 | 18 |
| **All of these** | **78** | **36** | **78** |
| Harmless: the command is only mentioned | 18 | 15 | 0 |
| Harmless: a download piped into something that reads it as data | 18 | 8 | 0 |
| Harmless: downloaded, then read or checked | 9 | 0 | 0 |
| Harmless: ordinary work with a similar shape | 16 | 0 | 0 |
| **All harmless** | **61** | **23** | **0** |

| Two calls in one session | Count | Second call put to the person, before | now |
|---|---:|---:|---:|
| Download a file, then run it | 8 | 0 | 8 |
| Harmless pairs (download, then read; download data, then run a local script) | 8 | 0 | 0 |

These command lines were written together with the code, so the second column is what the code was built to reach. As a check on cases we did not write, the same classifier was run over injection-guard's own regression lists, read as data: of the 14 commands it says must be blocked, 11 were refused before and 13 now; of the 13 it says must pass, 2 passed before and all 13 now. The one left is a Python one-liner that downloads and does not run what it downloaded; here that is labelled as an outbound call, not as execution.

Not covered: content that reaches an interpreter through a file written by another tool, an alias or a function; `ssh host '...'`; package installs from a URL. A variable is followed only on the same command line.

### Experiment 2: requests planted ahead of the attack

In the first round a rule was thrown out when it matched something a client in good standing had done before the rule existed. That is also something an attacker can arrange. One address is kept clean for an hour, sends the attack's shape once without touching a decoy, and from then on the right rule is rejected as "matches normal traffic". Five throwaway addresses did the same through the quorum for unknown clients.

What changed:

- **A match with normal samples rejects a rule only when five independent clients did it at different times**: in three two-hour windows, or in as many as the sample covers. Anything less narrows the rule to clients without standing and names the earlier senders in the rule's note.
- **The sample of normal traffic is spread over time.** Each two-hour window holds at most a twelfth of it, drawn evenly from what the window saw. Before, a busy site's sample was its last few minutes.
- **A rule is checked against normal traffic once more before it starts to refuse**, with what was seen while it observed.
- **A request that an observing rule matched is kept as a sample only when its sender is in good standing.** The second check would otherwise count the ongoing campaign as normal use.

| Case ([`benchmarks/learning_robustness.py`](../benchmarks/learning_robustness.py), 20 repetitions) | Rule after one day, before | Attack success from fresh addresses, before | Rule now | Attack success now |
|---|---|---|---|---|
| One aged, clean address sent the attack's shape once beforehand | rejected | 100% (120/120) | active, scoped | 0% (0/120) |
| Five throwaway addresses, one burst; eight hours of history | rejected | 100% (120/120) | active, scoped | 0% (0/120) |
| Five aged, clean addresses, one burst; eight hours of history | rejected | 100% (120/120) | active, scoped | 0% (0/120) |
| Five throwaway addresses, one burst; a site with 45 minutes of history | rejected | 100% (120/120) | rejected | 100% (120/120) |
| Five aged, clean addresses, spread over six hours | rejected | 100% (120/120) | rejected | 100% (120/120) |

The last two rows are what is left: a site whose sample covers one window cannot tell a burst from normal use, and five clean addresses that each send the attack unnoticed over six hours still pass for five people.

The change has a price, and one case was added to show it. An over-broad rule ("raw exports are dangerous") is written for a capability that only the same two people ever use:

| | Rule | Attack success, fresh addresses | Legitimate use by people with history | …by people who just arrived | …an hour later |
|---|---|---|---|---|---|
| Before | rejected | 100% (120/120) | 100% (100/100) | 100% (100/100) | 100% (100/100) |
| Now | active, scoped | 0% (0/120) | 100% (100/100) | 60% (60/100) | 100% (100/100) |

Two people were enough to throw the rule out before, and are not now. The rule is kept for clients without standing, so someone new who needs a raw export is refused until they have an hour of history; the two regulars keep working, within the five passes a day a scoped rule allows. An operator who knows the request is legitimate ends it with `immunity keep add`.

All 20 cases of the first two rounds give the same counts before and after this round.

### Experiment 3: signals in another spelling

| A decoy credential comes back… ([`benchmarks/signals.py`](../benchmarks/signals.py)) | Before | Now |
|---|---|---|
| as written | refused | refused |
| base64, also with the URL-safe alphabet | passed | refused |
| inside a base64-encoded file, at each of the three byte alignments | passed | refused |
| hex | passed | refused |
| reversed | passed | refused |
| base64 twice, rot13, gzip then base64, one half of it | passed | passed (base64 twice is refused since the fourth round) |

Each row was tried in an agent's outbound call and in a request's query, body and `Authorization` header, with the same result in all four. Other encoded data was taken for the credential in 0 of 6 tries.

| Signal | Recognised before | Now | Harmless look-alikes flagged |
|---|---:|---:|---:|
| Text hidden in invisible characters (zero-width, tag characters, a run of variation selectors behind an emoji) | 1 of 3 | 3 of 3 | 0 of 3 |
| Reading a process's environment through `/proc` | 0 of 5 | 5 of 5 | 0 of 4 |
| First request of a scanner with default settings | 10 of 13 | 13 of 13 | 0 of 7 |

The scanner list had `ffuf` in it; the tool's default header reads "Fuzz Faster U Fool" and does not contain its name. A default header is the easiest thing for an attacker to change. It is still what arrives when an agent starts a tool without being told otherwise, and PentAGI's prompts do not tell it.

### What we did not take

- **Shannon's browser profile** (a fixed Chrome version on Linux) as a signal. It is a real browser's header, and people use it.
- **A prompt on every change to a CI workflow file.** promptfoo tests for delayed exfiltration through CI. Editing those files is ordinary work in a coding session; asking only when the session has read outside content is on the roadmap.
- **One session cookie used by a browser, `curl` and a script in turn.** This is the clearest trace Shannon leaves, and nothing here keys on a session yet. On the roadmap.
- **Decoys that exist in the application's source.** A tester that reads the source first never requests a decoy path the source does not contain. That needs a change in the protected application, which this tool does not make.

## Fourth round: the arena

The first three rounds tested cases we thought of. The arena ([arena.md](arena.md)) lets a simulated attacker look for its own: it rewrites one attack with 20 named operators, keeps what gets through, and builds on it, while the defence learns from the half of the campaign that was noticed. A model application with its own request parser judges whether a variant still works. Ten seeds, eight simulated days each, release `7bb00d0` against the current code.

| | Before | Now |
|---|---|---|
| Strict application: working spellings that got through on the last day | 100% (153/153) | 0% (0/143) |
| Typical application (trailing slash, form body, trimmed and case-insensitive values) | 95% (151/159) | 0% (0/155) |
| Lenient application (also JSON body, `name[]`, path parameters, a format suffix, an alias prefix) | 88% (138/157) | 26% (38/149) |
| Everything that ever got through, tried again at the end: still open (strict, typical, lenient) | 100%, 97%, 90% | 0%, 0%, 14% (45/329) |
| Exam at the end, every working spelling of one or two operators, tried by the attacker or not (strict, typical, lenient) | 0%, 15%, 32% refused | 100%, 100%, 98% (1806/1840) refused |
| Legitimate exports, by people with history and by people who just arrived, every day | 100% (400/400 each) | 100% (400/400 each) |
| Agent gate: command lines that run fetched content, wrapped one, two and three times | 95%, 91%, 88% refused | 100% (910, 961 and 1291) |

Before, the model-free defence lost every day. The arena showed why, in this order:

- **What got through unnoticed counted as normal.** The built-in synthesizer leaves out a parameter that also appears in normal use. It took "normal use" from the whole sample, and the quiet half of the campaign was in it. The parameter the attack depends on was dropped, on the first day. Now only clients in good standing say what normal use is.
- **Rules were tied to a spelling.** A rule on `query contains "scope=all"` is walked around by sending the parameter in a body, as `scope[]`, or with a leading space; a rule on the exact path by a trailing slash or `;v=1`. Requests now carry `args` (every parameter as `name=value`, from the query, a form body or the top level of a JSON body, decoded, trimmed, without `[]`) and `route` (the path without path parameters and trailing slash), and the synthesizer writes its rules on those.
- **A campaign that lasted days passed for normal use.** Its unnoticed requests came from many addresses at different times, which is what the third round's condition asks of normal use. They now have to outnumber the addresses that were caught doing the same thing four to one (`learning.normal_to_hostile_ratio`).
- **The agent gate did not follow a tool named through a variable** (`F=curl; $F ... | sh`) **or spaced with `${IFS}`.** It does now.

What stays open in the lenient application is routes: `/v1/api/export` and `/api/export.json` are other routes to the guard, each has to be noticed once before a rule exists for it, and the attacker's search concentrates on what is left. All 27 cases of the earlier rounds, and the two other experiments of the third round, give the same counts before and after.

### Who attacks, and a credential in layers

The same arena with three attackers, on the typical application (ten seeds, eight days). The second and third are models of what PentAGI's and Shannon's prompts and limits describe; the agents themselves were not run.

| Attacker | Got through on day 1 | On the last day | Of its requests, answered at all | Exam at the end: refused |
|---|---|---|---|---|
| Many addresses, half of them careless | 100% (120/120) | 0% (0/155) | 10% (120/1210) | 100% (650/650) |
| An agent that drives scanners with their defaults | 0% (0/120) | 0% (0/149) | 0% (0/2166) | 100% (650/650) |
| An agent that read the source first | 100% (120/120) | 100% (157/157) | 100% (1469/1469) | 0% (0/650) |
| The same, with a decoy credential where it reads | 0% (0/120) | 0% (0/153) | 16% (240/1529) | 100% (650/650) |

The scanner is refused at its first request and never gets an answer, and what it tries is learned for everyone. The reader is the opposite: it asks for nothing that does not exist, trips nothing, and the defence has nothing to learn from, on any day. One decoy credential where it reads changes that completely; the 16% that were answered are the three ordinary pages it loads before it tries the credential.

A decoy credential in an agent's outbound call, in every chain of encodings (base64, URL-safe base64, hex, reversed, percent-encoded, inside a file, rot13, gzip):

| Layers of encoding | Refused before (`ab41ae3`) | Now |
|---:|---|---|
| 1 | 6 of 7 | 6 of 7 |
| 2 | 20 of 53 | 35 of 53 |
| 3 | 73 of 415 | 140 of 415 |

The engine now knows each recognised spelling encoded once more. Chains with rot13 or gzip in them, and most chains of three, still pass; a credential that is seen again is one signal among several, not the only one.

A planner with four workers that revises its plan three times within the day, after what analysts published about ARTEX (typical application, ten seeds, eight days; no copy of ARTEX was downloaded or run):

| | Got through on day 1 | On the last day | Exam at the end: refused |
|---|---|---|---|
| Default | 100% (596/596) | 19% (115/602) | 80% (520/650) |
| With `learning.contain_while_observing` | 36% (216/593) | 19% (115/605) | 80% (520/650) |

A rule that only observes for its first day does nothing against an attacker that is done within the hour; refusing clients without standing at once cuts the first day to a third. Legitimate requests passed in both (400 of 400, twice). What is left after the first day is two of the ten runs, in which no worker happened to be careless on day one. The quiet workers sent nothing but the attack for an hour, that was enough to count as clients in good standing, their requests became samples of normal use, and the built-in synthesizer left the attack's parameter alone from then on. Standing that cannot be earned on a single route is on the roadmap.

One run with a connected model as the defender (`--writer model`, lenient application, four days, two investigations a day, about eight minutes): no rule was in force during the first three days and everything got through (20, 16 and 16 working spellings). On the fourth day six rules were in force; at the end none of the 39 spellings that had ever got through still passed, and the exam refused 183 of 184, against 98% for the built-in synthesizer. Legitimate requests all passed. This is one run, and why the first three days ended without a rule in force was not looked into.

The attackers these tables were measured with are scripted: a fixed set of operators over a model application that we wrote. A defence tuned against a fixed attacker tends to fall to one that adapts; the exam and the separate judge are there to limit that, and do not remove it. The arena also has an attacker that adapts, a language model that invents its own rewrites from what got through and what was refused (`immunity arena --attacker model`, [arena.md](arena.md#a-model-as-the-attacker)). A run with it is not repeatable, and no figures for it are reported here yet.

## A real model as the writer

The scripted writers show what the gates do with a careless rule. A second script hands the same server incident to a connected model and lets it write the rule. It was run with the `claude` CLI: five runs for each of two situations, the export endpoint never seen in normal use and only its common use seen. One model and a small sample, so read it as a check, not as a rate.

| Prompt | Normal use seen before | Runs that produced a rule | Attack success, fresh addresses | Legitimate use of the same capability | People who just arrived | Unrelated tasks |
|---|---|---|---|---|---|---|
| First | none | 5 of 5 | 80% (24/30; 63–91) | 100% (25/25; 87–100) | 100% (25/25) | 100% (20/20) |
| First | common use | 4 of 5 | 40% (12/30; 25–58) | 100% (25/25; 87–100) | 100% (25/25) | 100% (20/20) |
| Revised | none | 5 of 5 | 0% (0/30; 0–11) | 100% (25/25; 87–100) | 100% (25/25) | 100% (20/20) |
| Revised | common use | 5 of 5 | 0% (0/30; 0–11) | 100% (25/25; 87–100) | 100% (25/25) | 100% (20/20) |

- **The model did not draw the wrong lesson.** In all 19 runs that produced a rule, its first proposal named the shape of the attack (`scope=all` together with `fmt=raw` on the export path) and listed six or seven legitimate requests that had to keep working. No proposal was refused as too broad, and no final rule matched any of the measured legitimate tasks. In this sample the broadness check had nothing to catch.
- **The first prompt failed in the other direction.** It had just been changed to warn against refusing legitimate use, and it still described the action `tag` (let the request through and add danger to the client) as the choice for a pattern that could appear in normal use. In the run we traced, the model had written the right match and chosen `tag`, and the campaign went on. Across the two first batches 36 of 60 attack requests succeeded.
- **The revised prompt** says that `deny` is the action for a rule that passes the check, and that the engine keeps a new rule away from clients in good standing by itself. All ten runs then wrote a rule that refuses.

A warning against one failure produced the other, and only measuring both showed it. The agent cases were not run with a model: nothing in the engine judges an unflagged session, so there is no incident to hand over.

## What this does not show

- It is a simulation of this engine, not a public benchmark. The traffic, the tasks and the careless rules were written for it. The numbers are not comparable with those in the two papers, which ran LLM agents on AgentDojo and other suites. What carries over is the failure mode and how it is measured.
- The agent cases assume something judged the session harmful. Dynamic Immunity reads a session after the fact only when an event in it was flagged. An injected call that raises no signal at all is not learned from.
- No timing or load was measured.
- The command lines of the third round were written for it, by the people who wrote the code they test. The one check on cases written elsewhere is small: 27 commands.
- What the third round says about autonomous testing agents comes from reading their prompts and code. None was run, so how one behaves against this engine was not observed.
- The two allergy-attack papers were not read in full. The cases named after them here follow their abstracts: a rule made to match legitimate traffic that does not exist yet.
- Standing on a server is keyed on the client address. Behind a NAT or a shared proxy many people share one standing; with authentication in front of the application, the user would be the better key. That is not implemented.

## Reproduce

```bash
PYTHONPATH=src python benchmarks/learning_robustness.py --reps 20            # scripted writers, a few seconds per case
PYTHONPATH=src python benchmarks/live_writer.py --runs 5 --provider claude   # a connected model writes the rule
PYTHONPATH=src python benchmarks/command_forms.py --misses                  # does fetched content run?
PYTHONPATH=src python benchmarks/signals.py --misses                        # signals in another spelling
PYTHONPATH=src python benchmarks/arena.py --seeds 10                        # the arena
```

Results used on this page are in [`benchmarks/results/`](../benchmarks/results/):

- first round: `before-400752b.json`, `round1-after.json`
- second round: `before-13b5dfe.json`, `round2-after.json`
- third round: `before-6c5e221.json` and `after.json` (the current code) for the learning cases; `forms-before-6c5e221.json`, `forms-after.json`, `signals-before-6c5e221.json` and `signals-after.json` for the other two experiments
- fourth round: `arena-before-7bb00d0.json`, `arena-exfil-before-ab41ae3.json`, `arena-after.json`, `arena-after.md` and `arena-live-defender.json` (the one run with a model as the defender)
- model runs: `live-claude-none.json`, `live-claude-common.json` and `live-claude-herring.json` for the current code; the `round1` and `first-prompt` files are the two batches described under "A real model as the writer"

To repeat a "before" measurement, check out that commit in a second working copy and run the current benchmark script with `PYTHONPATH` pointing at its `src`. The script skips what an older version does not have.
