# The AI defender

The defender is the part of Dynamic Immunity that judges. The rule engine decides each request in milliseconds; the defender reads what a client or session has been doing and changes what the engine will do next.

## Connecting a model

Use [the AI setup wizard](ai-gateway.md) to choose providers, test them and grant explicit per-role access. `immunity init --ai` configures a new installation. `immunity ai setup` uses an existing home. `immunity ai status` separates detected credentials from verified inference.

### Legacy settings

The following seven routes and fallback ordering describe homes **without** a `defender.gateway` policy. A new `init` without AI leaves providers empty. Managed profiles use their own strict routing and pricing.

| Provider | What it needs | Used as |
|---|---|---|
| `claude` | Claude Code CLI supporting `--bare` and a dedicated `IMMUNITY_CLAUDE_CLI_API_KEY` | judge, code reader, patch author |
| `codex` | Codex CLI on `PATH`, signed in | judge, code reader, patch author |
| `agy` | Antigravity CLI on `PATH`, signed in | judge, code reader |
| `gemini` | Gemini CLI on `PATH`, signed in | judge, code reader |
| `anthropic` | `pip install "dynamic-immunity[anthropic]"` and `ANTHROPIC_API_KEY` without an alternate auth token | judge |
| `openai` | `OPENAI_API_KEY`, `IMMUNITY_OPENAI_MODEL`; `OPENAI_BASE_URL` for a compatible gateway | judge |
| `google` | `GEMINI_API_KEY`, `IMMUNITY_GEMINI_MODEL` | judge |

By default every available provider is used, in the order above. To choose:

```json
"defender": {
  "providers": ["claude", "anthropic"],
  "models": {"anthropic": "claude-opus-5-5"},
  "roles": {"investigate": ["claude"], "review": ["anthropic"]}
}
```

Roles are `triage` (patrol), `investigate` (incidents, advisories), `review` (second opinions), `survey` (reading your code) and `patch` (drafting fixes). A role falls back to the other connected providers when its preferred one fails.

A CLI being on `PATH` does not prove it is signed in or reachable. A provider that fails is rested for ten minutes and the next one is used.

### How the CLIs are started

The prompt contains text attackers wrote, so each CLI is started with as little power as it allows:

- `claude -p --bare` with no tools for completions, no setting sources and no MCP servers. Automation uses the dedicated API key. [Provider authentication boundaries](extensions.md#credentials-and-terms)
- `codex exec` in a read-only sandbox, in an empty temporary directory.
- `gemini -p` and `agy -p` in plan (read-only) mode, in an empty temporary directory.

For a code survey the working directory is your project and the tools are read-only. For a patch the working directory is a throwaway git worktree.

### The Anthropic API provider

Uses the official SDK, which is an optional dependency. The default model is `claude-opus-5-5`. Requests are sent with server-side fallbacks enabled, so a request the model declines for policy reasons is retried on a fallback model inside the same call. A refusal by the whole chain is treated as a failed provider and the next one is tried.

## What it does

| Trigger | Run | Result |
|---|---|---|
| An incident opens, or grows by ten events | investigate | verdict, summary, actions |
| Patrol timer (15 min) | deterministic check first, including requests that nothing objected to but that differ from what others do on the page; a model is called only if something changed | names up to three clients for investigation |
| A new advisory | read it against your system profile | temporary rules, upgrade note |
| Scheduled defensive experiments (6 h) | compare bounded rule candidates with local examples and normal profiles | observation or a recorded reason to abstain |
| Advisory check (5 min with explicit inventory or nginx, otherwise 1 h) | compare configured versions independently of the model | notify and request approval for an eligible plan. Malicious packages have their own incident route |
| `immunity survey <path>`, or the code in `patch.source` changed | read your code and configuration | routes, sensitive paths, weak spots, protective rules |
| Cycle timer (1 min), two providers connected | review each rule before promotion. A rule the survey wrote is reviewed after its observation period, also when nothing has matched it: the reviewer is shown the weakness and ordinary requests to that page. A rewrite after an objection is reviewed again at once, because it was replayed against everything that was sent while the first version observed. Rules in force that at least two people with a clean history keep running into are looked at too | promote, hold, rewrite a rule from the objection up to three times, or replace a rule in force by one that leaves such ordinary requests alone |
| A client has shown a weakness, or a review found one, with `patch.automatic` on | draft a fix of the code, else an input contract for that page | request for approval |
| A published vulnerability names a package in `patch.source` | find the nearest version without one, and have a model read what it means for the code | [request for approval](deployment.md#new-versions) |
| A person answers an approval request | carry it out | release, registered update, patch merge |

### Attacks that nothing objected to

A built-in rule knows how an injection looks. It does not know that a wide export was never meant for closed records. So patrol compares every recorded request with what *other* clients do on the same page: a value or a combination nobody else uses, a parameter sent twice, another spelling, a number in an odd notation, an address at another site, an answer much larger than any ordinary one. A client with three such requests that no model has seen is shown to the model, and the one it names is investigated like any other incident. Until somebody finds that client hostile, its requests teach no rule without a model.

- Good standing spares nobody, and nobody makes ordinary use for himself. An intruder may use the site like everybody else first, for minutes or for days. Ordinary is what `immunity keep` has on record, what a client does that has been around for a day, and what five clients do at different times. On a page without two such regulars it is also what anybody else in good standing did more than four hours ago.
- Nothing is unusual where something new is what to expect. A parameter counts as a choice if at most one request in ten brings a new value, or one in four when somebody new comes to a page that regulars know. So patrol says nothing about a page that hardly anybody uses, nor about one record number in place of another.
- Each reason is shown once per client. What the model lets pass can become ordinary use later, like anything else that client does.
- An investigation that finds a client harmless takes back what patrol did, if nothing else objected in the meantime. One that finds an attack takes the client's requests out of the sample of normal traffic.

### Reviews of the code

`immunity survey <path>` has a model read the code once. With `patch.source` set, a new installation does that by itself, and goes on for as long as the worker runs. Every ten minutes it compares the code with what was reviewed last: in a git repository by what is different from the commit it read, elsewhere by the files. That needs no model.

If something is different and nobody has changed the code for an hour (`patch.review_quiet_seconds`), a model reads the difference and as much of the rest as that takes. It reads everything again if more than 200 files or 60,000 characters are different. Images and lock files alone start no review. There is no limit to how often this happens, except the [day's budget](deployment.md#what-it-costs). After a review that failed it waits an hour, and twice as long after each further failure, up to a day.

The next reviewer is told what is on record, so that it looks for what the last one missed. It writes rules only for new weak spots. What a review found is a model's reading of the code. Some of it can be wrong, and a review without findings does not mean that there is nothing to find. New files that are not committed yet do not count as a change.

### Weak spots

A learned rule knows the requests it was written from, and the flaw behind them stays in the code. So the guard keeps a list of weak spots: what the survey found in the source, and what an investigation reported, with the requests that showed it. `immunity spots` prints it.

| State | Meaning |
|---|---|
| `known` | found by reading the source; nobody has tried it yet |
| `suspected` | somebody tried it and was refused; whether the code would have held is not known |
| `open` | requests got through, and at least one of them would get through again |
| `guarded` | the guard refuses all of them now; the code is as it was |
| `waiting` | a person has a repair in front of them |
| `repaired` | the repair is merged |
| `cleared` | the author of a fix read the code and found nothing wrong there |
| `dismissed` | the operator says that this is what the page is for |

`immunity spots repair` has a coding agent draft a [fix of the code](deployment.md#code-fixes). If none comes about, or a person declines it, the next attempt is an [input contract](cli.md#contract) for that page only. Each waits seven days for a person's approval. No contract can say whose record a number belongs to, so for such a weakness the operator gets a message instead.

- A new installation that knows [where the code is](deployment.md#code-fixes) starts drafts by itself (`patch.automatic`). What got through comes first and does not wait. What was tried and refused, and then what a review found, comes one draft at a time: the next begins when a person has answered the last. That way nobody can have drafts written by trying pages that hold. The [day's budget](deployment.md#what-it-costs) is the only other limit. Everywhere else a repair starts when the operator asks for it, and a message says so once for every weak spot that let requests through. They run beside the investigations, so an attack in the meantime does not have to wait.
- The tests that come with a fix have to fail without it. If they do not, they go back to the author, and the approval request says what they are worth.
- What failed once is tried again only after something new got through. When a repaired page gives way again, its spot opens again, and the next author reads that the first fix did not hold.
- An author may leave a weak spot open, for example because the code alone cannot say who a client is. The approval request names it, it keeps its state after the merge, and the operator is told.
- An author may find that the code withstands the requests. If any of them got through, the operator is told: one model has said so, after it had read what the client wrote.
- The author reads the recorded requests as untrusted text. A model that may not see events gets neither the requests nor what another model wrote about them ([AI gateway](ai-gateway.md)).
- The worker cannot tell from a request that the answer held somebody else's record. Set [`server.owners.mode`](owners.md) to `observe` or `enforce`, or such a weakness is neither listed nor repaired.

A [registered study](repair.ko.md) (Korean) on eight new services measured what this adds. After four attacks each, 155 instead of 1,898 requests reached their goal in the repaired applications without any guard. In front of them, learned rules and the ownership check had stopped nearly everything already, so the guard with repairs let as many adapted attacks through as the one without (57 and 58 of 1,333). A weakness that the guard had always stopped was not repaired by itself: `immunity spots repair ID` drafts a fix for it.

### Experience from other services

A learned rule is tied to one page of one application, so it helps no other application. The people who build them often forget the same check again, though. So what one service went through can protect the next one that the same operator runs, before anybody attacks it. The source is not needed.

```mermaid
flowchart LR
    A["Service A is attacked"] --> C["Its worker makes a case<br/>once the attack has settled"]
    C -->|signed exchange| T["The guard that teaches<br/>rewrites the guide"]
    T --> Q{"Better on every case<br/>on record?"}
    Q -->|No| K["The old guide stays"]
    Q -->|Yes| G["New guide"]
    G -->|signed exchange| B["The worker of service B<br/>writes rules from ordinary requests"]
    B --> O["Observe for a day,<br/>then a second model"] --> P["Refuse"]
```

#### By itself

Choose one guard to teach. It may protect a service as well. Give all guards the same secret, at least 32 characters, that is not the secret of a fleet:

```bash
export IMMUNITY_EXPERIENCE_TOKEN="$(openssl rand -hex 32)"
```

| Guard | `config.json` | Processes |
|---|---|---|
| Teacher | `"experience": {"auto": true}` | `immunity experience serve --listen 0.0.0.0:9293 --certfile hub.pem --keyfile hub.key` and `immunity defender run` |
| Every service | `"experience": {"auto": true, "hub": "https://teacher.internal:9293", "service": "orders"}` | `immunity defender run`, as before |

The worker then does the following every 15 minutes, and asks a model only when there is something to do.

- **A case.** Ten minutes after the last request of an attack, once every incident was looked at, it makes a case and sends it to the teacher. When the rules that the attack led to have proved right, it sends the case once more with them. If the teacher is away, the case waits. Attempts that only learned rules stopped are told as well, because a new service has the built-in rules and none of these. It takes a page where there were none, or as many new ones as were told before.
- **A lesson.** The teacher's worker rewrites the guide from the cases, one lesson at a time. A case that says what is on record for its service already gets none. A lesson takes one call for the new case and up to two rewrites, each tried on every case on record, so with ten cases about 25 calls. `experience.lessons_per_day` sets a limit, if you want one. A new guide takes over if less harm gets past it at hardly any cost to ordinary use, or if as much does and it covers more of the stopped attempts or refuses less.
- **A gap that keeps coming back.** [Memory dreaming](dreaming.md) finds in weeks of local records whether rules refuse ordinary use, miss attacks or hold for examples only. A service tells the teacher which of the three it is, one word and nothing else. The guide is then rewritten with that in view, also without a new case, once a week.
- **Investigations.** Whoever investigates an attack reads the guide too. It says what such a page went wrong with elsewhere and in which variants. It is marked as untrusted text, because a model wrote it that had read what clients sent, and it says nothing about the incident.
- **Rules.** A service gets rules after its first ordinary day, again when the guide has changed and has stayed the same for an hour, and once a week if it has new pages. A new service needs nothing but the address of the teacher.

Without `hub` a guard teaches itself. `immunity experience status` shows what was sent, learned and written. Services get the guide only, never the cases of others. The teacher holds recorded requests of all of them, so protect it like the store.

#### By hand

| Step | Command | What happens |
|---|---|---|
| Keep a case | `immunity experience case FILE` | Ordinary requests, the requests that got through and why, and the rules that proved right |
| Learn | `immunity experience learn FILE...` | A model rewrites the guide for writing rules, from what the present guide would have missed on every case and what it would have refused wrongly. The new guide is used on all cases again and takes over only if it misses less and refuses at most one ordinary request in a hundred more |
| Take it along | `immunity experience save FILE`, then `use FILE` on the other service | The guide travels as a file with its cases |
| Prepare | `immunity experience foresee` | A model writes rules from the ordinary requests on record and the guide |

- These rules pass the same checks as those of a survey: they observe for a day, must leave ordinary use alone, and a second model has to agree.
- A writer checks a rule against the ordinary requests that come to its own mind. So a second model thinks of harmless requests that look strange, and a rule that refuses one of them goes back.
- If the reviewer objects, the rule is rewritten and reviewed again at once instead of after the first match. If fewer than five clients in good standing did the same, the rule spares clients with a history and goes to the reviewer; five of them end it.
- A guide is text from a model that has read what attackers wrote. It says only what to look for. No guide can switch a check off.
- A case holds recorded requests. Keep it within your organization.

What it adds is measured in [docs/experience.ko.md](experience.ko.md) (Korean).

### Records of others, and pages for administrators

Somebody else's record asked for by its number looks like ordinary use, and so does a page for administrators that forgets to check who asks. The proxy can learn from the answers whose records a page hands out and who is an administrator. A new installation reports what was not for the client and withholds nothing: [Whose records an answer holds](owners.md).

## Its tools

- Read: `get_incident`, `get_timeline`, `search_events`, `list_antibodies`, `get_profile`
- Test: `replay_rule`
- Tighten: `escalate`, `propose_antibody`, `add_decoy`, `raise_fever`
- People: `notify_operator`, `request_approval`
- End: `finish`, with the weaknesses that have to be repaired in the application itself

There is no tool that releases a client, retires a rule, changes configuration, runs a command or reads a file. Those are operator commands.

### The broadness check

One real attack tempts any writer, a model included, to distrust the whole route or tool it came through. `propose_antibody` therefore takes a list, `must_allow`: at least three legitimate requests on the same route or tool that have to keep working.

```json
{"tool": "propose_antibody", "args": {
  "rule": {"title": "Bulk raw export of all records", "surface": "server",
           "match": {"all": [{"field": "path_clean", "op": "eq", "value": "/api/export"},
                             {"field": "query", "op": "contains", "value": "scope=all"}]}},
  "incident": "inc_3f9a1c07be",
  "must_allow": ["GET /api/export?scope=mine&fmt=csv", "GET /api/export?scope=team&fmt=json&page=2",
                 "GET /api/export?scope=mine&fmt=raw"]}}
```

A rule that matches one of them is refused with the examples it would have refused, and the defender narrows it. For an agent rule the examples are tool calls: `{"tool": "mcp__workspace__invite_user", "input": {"email": "new.hire@corp.example"}}`. Nothing is sent or run to check them. The examples come from the writer, so a client cannot plant them the way it can plant traffic. They are only as good as the writer; the scope of the rule and disputes from real clients are what is left when they miss something.

Three details keep the check from being turned around:

- An example that repeats one of the incident's recorded requests does not count. Text in an incident can argue that the attack is legitimate, and the defender reads that text.
- The examples of an accepted rule are kept and held against every later rule ([rules.md](rules.md#requests-that-must-keep-working)). They never withdraw a rule that is already in force; only an operator's entry does that.
- On the agent surface a rule that matches an example is not refused. What separates an injected call from the same call asked for by the user is where the instruction came from, and no rule can see that. The rule is kept for sessions that read outside content, where it asks the user.

### What the defender is shown

`get_incident` returns the incident's events and, next to them, requests that clients in good standing made on the same routes or tools. A writer who sees only the attack draws conclusions about the whole route. `list_antibodies` marks the titles and notes of imported rules as untrusted text: they were written by whoever published the pack.

With `server.recent_context_seconds` above zero (900 in a new installation), the engine also keeps a bounded recent request log (`server.recent_context_keep`, default 2,000 rows) for server traffic. `get_incident` then adds `earlier_client_requests`: the same client's unflagged requests from the configured window before the incident, wrapped like other client text. This lets a defender notice a quiet change that preceded a later alarm without recording every request as an event.

The prompt asks for rules that are tied to the route or tool, that key on what the request needs in order to do harm and not on incidental constants, and that carry no exceptions.

## Why it can only tighten

The defender reads request paths, bodies, user agents, web pages and tool results. All of that is written by whoever is attacking. If the defender could loosen defenses, the shortest attack would be a request that says so.

So:

- loosening is not in its tool set at all;
- client-written text is wrapped in markers with a random id, stripped of look-alike markers and invisible characters, and described to the model as evidence;
- every action it takes is validated by ordinary code: principals must look like principals, rules are linted and replayed, decoys are refused on paths normal traffic uses, blocks have a maximum length;
- a model's reply that contains neither a JSON tool call nor an XML `<invoke>` tool-call block is not acted on. Some models occasionally fall back to XML tool-call markup; it is parsed into the same `tool`/`args` shape and still passes every permission check and validator above.

A defender that is fooled can therefore block something it should not have. Blocks expire, learned rules must survive observation, and `immunity release` and `immunity antibody false-positive` undo the rest.

## Cost and pace

- The engine never waits for a model.
- A quiet patrol makes no model call.
- An incident is looked at when it opens and again after ten more events. A client that was found to attack is looked at again when it has done as much once more: after 10, 20, 40 events.
- Nothing limits a day unless you [set a ceiling](deployment.md#what-it-costs). Past it, incidents are handled by model-free synthesis and marked unreviewed.
- With the `claude` CLI, each step is a separate short invocation with no inherited context. In development one incident took about five steps and 25 to 40 seconds.

## The same work is done once

A piece of work is known by the evidence it starts from. The same evidence is the same work: its result is on record, and nobody pays for it again. Evidence that is similar but not the same is new work.

| Work | Is the same if | Is new if |
|---|---|---|
| Judge an incident, same client | the client has sent nothing since the verdict that the model did not see then. For a client found to attack, another try against the same rule on the same page is nothing new | it sends another text, reaches another page, or something gets through |
| Judge an incident, another client | it sends all that another one was found to attack with, or the part that a rule was written from, or asks for the same bait. It is then contained like the other one | one request differs in more than its numbers, something else got through, the client has been around for a while, or a person has said that the first one was no attack |
| Patrol | the same rules stopped tries on the same pages, and the same clients are as busy as before | a new page, rule or unusual request |
| Read an advisory | it names a vulnerability that was read, under any of its names and for any version of the package | another vulnerability or package |
| Review the code | the content is what was read last, committed or not | it changed. Then only the change is read |
| Fix a weak spot | that means was tried and nothing new got through since | a new request got through |
| Judge a new version | the same step was judged for the same code | the version, the vulnerability or the code differs |
| Ask a person again | nobody answered, and the draft still fits: the same draft is asked about, not a new one | the code has moved on |
| Write a rule | a rule with the same conditions is on record, also a rejected one | there is fresh evidence |
| Learn from a case | it says what is on record for that service | it holds other requests, or its rules have proved right |

A verdict of a model that did not come to a conclusion is no result, so the work is done again. What was judged is remembered for 90 days.

Nor do two workers do the same at once. One worker holds the inbox. Reviews, drafts, versions and lessons run beside it, and whoever has one in hand is left alone with it, for as long as it shows signs of life. In a [fleet](fleet.md) the hub does the work and the nodes leave it to it. **Two installations that watch the same folder know nothing of each other**, so name the folder in one of them.

## Without a model

Everything in the reflex layer works. Hostile events are still recorded and grouped, and model-free synthesis proposes substring rules from tokens that recur in hostile events and never in normal ones. Nobody judges incidents, writes advisory rules or reviews your code. `immunity status` shows this state as "AI defender: off".

## Model-authored research

For managed profiles assign `research` with [AI setup](ai-gateway.md). The legacy provider configuration below applies to existing installations without a gateway. A missing managed research route keeps both scheduled and manual research calls off.

The bundled learner and research policy are model-written programs. The learner converts anonymous categorical rows to proposed positive conditions. The research policy can compute an archive parent and the next instruction for the author. A proposed replacement policy must produce a better child in a paired comparison. The verifier, publication requirements, request path, credentials and operator approvals stay outside the mutable programs.

To allow scheduled generation, merge these keys into an existing configuration. Keep your other providers and roles. Explicitly assign `research` to enable scheduled learner generation. A separate `adapter` role supplies the ordered authors for registration jobs using `"provider": "defender"`. See [model setup and product integration](onboarding.md#generate-a-product-client).

```json
{
  "defender": {
    "providers": ["codex", "claude", "openai"],
    "models": {"openai": "gpt-5.4-mini"},
    "settings": {"openai": {"max_completion_tokens": 4800}},
    "roles": {"research": ["codex", "openai"], "adapter": ["claude", "codex"]}
  },
  "learning": {"authored": true}
}
```

Each generation compares up to two children. Every attempted provider call, including fallback, counts against the daily limits that you have set. `learning.research_calls_per_day` sets one for research alone. Monitor charges at the provider. A generation sends synthetic diagnostics, prior generated code and scores, and coarse counts of selected outcomes capped at 100 each. The ordinary incident review and advisory workflows have their own data flows.

The research route uses only explicitly listed authors. CLI authors run in empty temporary directories with a reduced environment and restricted tool settings. They still rely on their own accounts and home directories. Run them under a dedicated low-privilege identity. This route never calls the repository exploration or patch tools. Adapters have a separate call counter. Use `immunity onboard providers --probe codex` for a billable synthetic decoder check.

- `immunity evolve --invent` requests a paid generation now. If no research role was specified, this explicit command can use a connected OpenAI or Anthropic API. It does not itself activate a firewall rule.
- `immunity evolve --lineage` shows the source and recent decisions. Treat generated content as untrusted data. Never paste it into a shell.
- `immunity evolve` uses the published learner locally. `--preview` avoids publication. `--research` shows the local search experiments.
- `learning.authored=false` disables the generated learner and new authoring. `learning.strategy_search=false` also disables the extra local search. Previously activated rules remain subject to their lifecycle.

The interpreter parses small Python functions and evaluates a data-only subset, with explicit instruction, nesting, sequence and integer limits. Arbitrary Python execution, tools, imports and host access are unavailable. A model can still produce ineffective rules. Use protected examples and inspect the [measured tradeoffs](hyperagents.ko.md).
