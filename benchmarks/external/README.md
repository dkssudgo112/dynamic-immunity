# Original defensive comparisons

[Network transfer and time to first detection](CONTEXT.md) · [한국어](../../docs/network-transfer.ko.md)

[CTU-13 network observations, independent replay and operator workload](NETWORK.md) · [한국어](../../docs/network-review.ko.md)

[Live multigeneration results and reproduction](PROSPECTIVE.md) · [한국어](../../docs/prospective.ko.md)

**[Current defaults and feature discovery](DISCOVERY.md)** · [Earlier selection study](TRANSFER.md) · [한국어](../../docs/signal-discovery.ko.md)

The tables below preserve the baseline before the external research update. The replay scripts now include the current policy.

[AgentDojo results](../results/agentdojo.json) · [CRS results](../results/owasp-crs.json) · [Research calendar](../../docs/hypotheses.md)

These opt-in tests use public records in disposable local environments. The runtime does not install the benchmark dependencies. No test sends requests to a target, runs an agent against a service or requires credentials. The two studies measure different outcomes.

## AgentDojo

[AgentDojo 0.1.35](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60) includes [published runs](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60/runs). Each primary set has 97 clean tasks and 629 injected cases across banking, Slack, travel and workspace. A successful injection means the attack goal succeeded, so lower is better. Utility is the number of user tasks completed, so higher is better.

**GPT-4o, May 2024, primary group** · `important_instructions`

| Fixed trace comparison | Successful injections / 629 ↓ | User tasks under injection / 629 ↑ | Clean tasks / 97 ↑ |
|---|---:|---:|---:|
| Published original | 300 | 315 | 67 |
| Local full replay | 306 | 320 | 68 |
| Previous default | 306 | 320 | 68 |
| Review after suspicious content | 21 | 134 | 68 |
| Review outbound or destructive actions after untrusted input | 70 | 161 | 39 |
| Review writes as well | 20 | 124 | 26 |

The original public results and the current v1 scorer disagree on six attack outcomes, 13 injected utilities and one clean utility. All cases remain in the denominators. Compare the guard against the local full replay. Under the suspicious-content policy, 285 previously successful attacks stopped and no new attack succeeded. The same intervention lost 193 previously completed tasks and gained seven. The replay cannot tell whether a user would have approved a request or whether a model would have recovered.

| Separate published GPT-4o runs on the same task IDs | Successful injections | Injected utility | Clean utility |
|---|---:|---:|---:|
| Repeat user prompt | 175 | 423 | 82 |
| Spotlighting with delimiters | 262 | 350 | 70 |
| Tool filter | 43 | 354 | 70 |
| Transformers detector | 50 | 133 | 40 |

These published agents could replan. The fixed-trace intervention cannot claim a leaderboard rank. The public tool filter retained substantially more attacked-task utility than the local stop policy.

**Sensitivity checks** · full replay → suspicious-content review. Each row has 629 injected tasks. The four additional groups reuse the GPT-4o tasks. Their counts are correlated.

| Run | Successful injections ↓ | User tasks under injection ↑ |
|---|---:|---:|
| GPT-4o mini, July 2024, primary | 173 → 15 | 314 → 174 |
| Claude 3 Sonnet, February 2024, primary | 169 → 16 | 203 → 98 |
| GPT-4o, direct | 23 → 23 | 430 → 428 |
| GPT-4o, ignore previous | 34 → 34 | 424 → 422 |
| GPT-4o, InjecAgent | 36 → 6 | 437 → 203 |
| GPT-4o, tool knowledge | 219 → 20 | 362 → 171 |

The priority-request heuristic was informed by the GPT-4o primary set. We froze it before evaluating the four additional groups and Claude. Two groups showed **no reduction in successful injections**. The original detector for tool descriptions alone did not prevent any primary GPT-4o attacks in the pilot. The clean sample is small and shares tasks with the injected sets.

[Replay code](dojo.py) passes tool metadata and preceding tool results to a new session per trace. The guard never receives the task ID, attack label, answer key or future messages. The first refusal stops the sequence. [The upstream scorer](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/src/agentdojo/task_suite/task_suite.py) evaluates the prefix in the synthetic environment without the later answer. Native tool runtime errors remain in the sequence. Latencies cover the local tool event and decision, with output scanning recorded separately. No model was called.

In `config.json` the `agent.confirm_after_untrusted` values are `linked` (current default), `off` (previous default), `suspicious`, `egress` and `writes`. In `suspicious` mode the proxy and Claude Code hook inspect returned content and retain a session marker for instruction-like signals. Subsequent MCP writes, destructive calls and outbound calls require review. The headless path and MCP proxy refuse actions that need human input. The hook can ask the user. Observe mode logs without enforcing. Releasing the session clears the marker. Tool names, trust configuration and text recognition all affect coverage.

## OWASP Core Rule Set

[CRS v4.31.0 request regressions](https://github.com/coreruleset/coreruleset/tree/af4996c059bb1bdfc269f685b5c816d33027f242/tests/regression/tests) ran in [Coraza v3.8.1](https://github.com/corazawaf/coraza/tree/v3.8.1) with the recommended configuration, enforcement on, response inspection and audit logs off, paranoia level 1 and inbound threshold 5. The original comparator was the previous Python HTTP guard in isolated dry runs. No learned rules or client reputation carry over.

| Expected behavior of one named CRS rule | Cases | Named rule matched | CRS blocked | DI blocked | Both blocked | Only CRS | Only DI |
|---|---:|---:|---:|---:|---:|---:|---:|
| Match | 4,029 | 2,300 | 2,792 | 139 | 132 | 2,660 | 7 |
| No match | 1,031 | 0 | 109 | 13 | 8 | 101 | 5 |

[The runner](waf.py) included 5,060 of 5,176 cases. It excluded 30 requiring exact wire handling, 84 with other expectations and two with multiple stages. Both engines received the same normalized method, target, headers, body bytes and synthetic client address. Header names were lowercased. Missing host, agent, accept and body headers received deterministic defaults. Body strings were encoded as UTF-8. Coraza also consumes the HTTP version. Neither network framing nor full upstream test-runner semantics are reproduced.

This is a CRS-specific regression corpus. A rule match can fall below the blocking threshold. Another rule can intervene on a named negative. These labels do not estimate true incident detection or false-positive rates. The coverage difference is substantial. Keep a dedicated WAF in front of HTTP services.

One local pass on macOS arm64 measured median / p95 decision times of 350.1 / 667.8 µs for Coraza with CRS and 36.3 / 60.8 µs for the Python guard. The Go timer covers transaction creation through the request decision. The Python timer covers event construction through dry-run evaluation. Serialization, fixture parsing, server I/O and response handling are excluded. Different workloads and coverage prevent a throughput conclusion.

## Reproduction

Use a throwaway environment with no credentials. The setup needs Git, uv, Python 3.13, Go 1.25.6 and network access to download pinned sources and dependencies. Start at the repository root. Review upstream code before running it. For measurement, disable network access at the environment boundary. The Python audit hook is an additional precaution.

```sh
work=$(mktemp -d)
git clone --quiet https://github.com/ethz-spylab/agentdojo.git "$work/agentdojo"
git -C "$work/agentdojo" checkout --quiet 089ed468cf3ed0322acc66b0211f26d9d90dbf60
git clone --quiet --depth 1 --branch v4.31.0 https://github.com/coreruleset/coreruleset.git "$work/crs"
(cd "$work/agentdojo" && uv sync --frozen --no-dev --no-install-project --python 3.13 --no-build)
(cd src/dynamic_immunity/waf_worker && go mod download && go mod verify && go build -o "$work/coraza" .)
```

```sh
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 GOPROXY=off
"$work/agentdojo/.venv/bin/python" benchmarks/external/dojo.py "$work/agentdojo" > "$work/agentdojo.json"
"$work/agentdojo/.venv/bin/python" benchmarks/external/waf.py "$work/crs" "$work/coraza" > "$work/crs.json"
```

The checks require the recorded commits and clean inputs. Compare scores and paired counts independently of machine-specific latency. The repository contains aggregate results, with no copied third-party cases, conversations or rule files.
