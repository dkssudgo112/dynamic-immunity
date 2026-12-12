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
- New: `edge.verify`. An edge that judges writes down one request in a thousand (never one with a body or a credential); the defender's worker reads the same request with the Python reader, tries the same rules, and raises `edge-diverged` if the two differ.
- New: `tests/test_nginx.py` puts the endpoint, Python's and the edge's, behind a real nginx with the configuration the documentation gives. CI runs it, and every comparison of the edge with the engine, on Python 3.10 to 3.14.
- New: `benchmarks/loadgen` and `benchmarks/edge_engine.py`: load for an authorization endpoint, and the edge's engine beside the Python endpoint under it.
- New: `immunity fleet` ([docs/fleet.md](docs/fleet.md)). Several machines share what they decide about clients (a block on one is a block on all, within seconds), take their rules from one hub where the defender runs, and send the hub what they recorded, so that it learns from an attack wherever it arrived. Signed with a shared secret; every machine keeps judging from its own store.
- Fixed: three shapes of request made the reader raise, and the adapters forward a request when the guard fails. A character reference of more than 4,300 digits (`&#999...;`, which fits in a query string), an absolute request target that `urlsplit` refuses (`http://[`), and a JSON body with half a surrogate pair (`"\ud800"`) each got a request past the proxy and the middleware, the first two past the authz endpoint as well. All three are read now. The reader no longer raises at all: a request it cannot read comes back marked as such and is refused (`reflex.unreadable`), and a test sends it 4,000 hostile shapes. The agent side asked the user instead of letting the call pass; `WebFetch` and download commands with such an address are classified now.
- Fixed: the password of an ordinary login was kept. A body is stored with a flagged request and, which the documentation did not say, with a sample of normal traffic; credentials were redacted in the query and in `args`, but the body was kept as sent. A body is now kept only up to the first value of a parameter whose name looks like a credential, in whichever notation (`password=`, `"password":`, `<password>`): by then it has been decoded, and a decoded password can contain the very characters that would mark its end. The token that guards a form against forgery is not taken for one, since whole frameworks put it first. Rules still see the body whole, and `args` still names every parameter. Samples and events already in a store are not rewritten.
- Fixed: `Content-Type: Application/JSON` named no kind of body the guard looks into, so the body was not read and the application read it all the same. A media type is read whatever its case.
- Every body is read. Until now a body was looked into only under a handful of content types; an application that reads a body as JSON whatever it is called, or that forgives a broken byte, was reached past every rule about bodies. The first 64 KB of any body are read as text, and as JSON if they begin like JSON. The fields of a `multipart/form-data` body are parameters like those of any other form (in `args`, and in `body` as `name=value&...`); a file counts as the name it was sent under, and what it contains is not read. A part is a file only if it is one however its header is read: with `filename*` alone, or a `filename` that depends on how quotation marks and backslashes are taken, it is read as a field too. A delimiter is a line of its own; the same bytes inside a value do not end a field.
- Fixed: every upload was refused where the guard sees bodies (the proxy and the middleware). A zero byte anywhere in the first 4 KB of a body counted as `has_null`, and every image has one. A zero byte now counts in what a request says (the target, the fields of a form, a body that is text, whatever it is called), not in a file or in a body of which more than a tenth is not text.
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
