# The edge

An approved [web profile](../benchmarks/external/WEB.md) requires matching versions of Python and the Rust binary. Update both before enabling it. A profile changes the policy format from 1 to 2. The full native engine evaluates the model locally. The prefilter forwards every decision to the full engine while the profile is active. Validate on the same request fields that the deployed endpoint can inspect. Header-only authorization cannot evaluate a missing body.

A program in Rust that stands where requests arrive. It is optional: the Python engine works without it, and stays what writes and checks rules. The edge can do one of three things.

| | `immunity-edge check` | `immunity-edge proxy` | `immunity-edge serve` |
|---|---|---|---|
| Who judges a request | the edge | the edge | the Python engine, for every request the edge cannot settle |
| Where it stands | behind nginx, Traefik or Envoy, which ask it | it is the proxy in front of the application | behind nginx, in front of `immunity authz` |
| Sees request bodies and response codes | no | yes | no |
| Python in the path of a request | no | no | yes |

`check` and `proxy` are the engine itself, moved to Rust: its reader, its rules, its decisions and what it records, on every core of the machine. `serve` is the older, more careful arrangement: it decides nothing a rule has a say in and asks the Python engine.

In all three the Python side is the control plane. The AI defender, the life of a rule from candidate to active, the command line and the dashboard are Python, and so is the reference: what a request means and what a rule matches is defined by the Python code, and the edge is held to it.

## The edge that judges

```
client -> nginx -> immunity-edge check                 client -> immunity-edge proxy -> application
                        |                                              |
                   immunity.db, alerts.jsonl  <->  immunity defender run (Python): rules, learning, people
                        ^
                   edge/policy.json   written by Python whenever rules change
```

### Running it

On Windows, rebuild the Rust binary when upgrading the supervising Python command. The CLI starts its listener with a private pipe. Closing the writer, including on forced parent termination, stops the listener. Standalone listeners retain their own lifetimes. The [Windows Edge workflow](../.github/workflows/windows-edge.yml) tests the release executable, both supervised listener modes and SQLite cleanup.

Build it once, and the two commands that start a guard for a server use it:

```bash
cargo build --release --manifest-path edge/Cargo.toml       # needs a Rust toolchain
immunity authz --listen 127.0.0.1:9191 --dashboard 9190     # behind nginx: immunity-edge check
immunity proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080 --dashboard 9190     # or as the proxy: immunity-edge proxy
```

Each command writes `edge/policy.json`, starts the edge on the port it was given, and stays beside it: the defender runs there, the policy is rewritten when rules change, the requests the edge wrote down are read again, and the dashboard shows the edge's counters. When the command is stopped the edge stops with it. The program is looked for where `IMMUNITY_EDGE` says, at `edge.binary` in the configuration, on `PATH`, and in `edge/target/release` of a checkout. If it is not there, the command does the work itself, as it always did. `--engine python` has it do so although the edge is there, `--engine edge` fails if it is not. Both work on the same store, so going back is that one option.

By hand, for a process manager that should own the edge itself:

```bash
immunity edge policy --write               # once: writes edge/policy.json; from then on it follows the rules
./edge/target/release/immunity-edge check --home /path/to/.immunity --listen 127.0.0.1:9191
immunity defender run                      # beside it: learning, and what a person is asked
```

`check` speaks the protocol of the Python endpoint, so the nginx configuration of `immunity authz --print-nginx` is used unchanged. Select one [proxy contract](deployment.md#behind-nginx-envoy-or-traefik) per listener. Rebuild the binary before activating the setting. The prefilter compares the media type in lowercase and refuses oversized check headers.

`GET /immunity/edge` on the port of `check` returns its counters. `immunity-edge view`, `match` and `replay` read requests, rules and scripts of traffic from standard input and print what the reader, the rules and the engine make of them; the comparisons below are built on them.

### The proxy

```
client -> immunity-edge proxy -> application
```

`immunity-edge proxy --home DIR --listen ADDR:PORT --upstream http://HOST:PORT` does what `immunity proxy` does in Python. A request is read whole, its body included, judged, and only then sent on. A refused request is answered 403 with a reference, a decoy path with its bait, a slowed client is slowed, and the application's answer is reported back to the engine, so probing shows in the 404s.

- **A request is taken in one way only.** A proxy and the application behind it each take a request apart, and where they differ a part of one request is another request to one of them, which nobody judged. So what could be read in two ways is answered 400 and the connection closed: a length and chunks, several lengths or one that is not digits, a transfer coding that is not exactly `chunked`, a header line without a colon or continued from the line before, a header name that is no token, a control character in a value, lines that do not end in CR LF, chunk sizes and framing in any spelling but the standard's, a request line that is not three words, a version other than 1.0 and 1.1, a second `Host` or `Content-Type`, a target that is not a path.
- **What reaches the application is written anew** from what was parsed, with one `Content-Length` and no `Transfer-Encoding`. A header that came more than once is one line, for the guard and for the application.
- **Bytes pass unread only for a WebSocket**, and only once the application has answered 101. Any other protocol switch is not passed on: after it the connection would carry requests nobody reads.
- **The application's answer is read strictly too.** One that cannot be read in one way is 502, and one that is cut short closes the client's connection.
- **Answers are read for owners and administrators** if [`server.owners.mode`](owners.md) is on, on the same tables of the store as in Python. What was found goes to `edge/crossings.jsonl`, and the Python side keeps the list of weak spots from it. The mode is read when the edge starts.
- **Connections to the application are kept** and used again (`--idle-upstream`, 64).
- **A request over 8 MB is answered 413.** The proxy reads a request whole before it judges it. `server.max_inspect_bytes` (1 MB) of the body are handed to the reader.
- **The counters** are asked for with a target that is no path, from the same machine: `curl --request-target immunity:edge http://127.0.0.1:8080`. Every path belongs to the application, and the port is the one clients reach.
- **Plain HTTP on both sides.** Put whatever ends TLS in front (and set `server.trust_forwarded_for`), and name an `http://` upstream. With `--cert` and `--key`, or an `https://` upstream, `immunity proxy` is the proxy itself, in Python.

Both proxies were sent the same 504 requests, bodies and chunked uploads among them, and some fifty that read in two ways: the same answers, the same requests at the application, the same stores afterwards ([`tests/test_edge_proxy.py`](../tests/test_edge_proxy.py)). The cases of [`tests/test_proxy_strict.py`](../tests/test_proxy_strict.py), each of which was a way past the Python proxy before 0.0.2, run against both. The edge was sent 120,000 malformed and random requests at a time, some of them stalling in the middle, in front of an application that answers with some forty kinds of broken response: none was left hanging, and there was no panic. A second reader went over the proxy and the endpoint looking for requests that reach the application unjudged; what it found (the endpoint read only the last line of a header that came twice, and a request could take as long as its sender liked) is fixed, and its cases are [`tests/test_edge_proxy_review.py`](../tests/test_edge_proxy_review.py).

What the proxy allows:

| | Limit | Beyond it |
|---|---|---|
| Connections at a time | `--max-connections` (2048) | a new one is closed at once |
| The head of a request | 64 KB, 100 header lines | 431 |
| A body | 8 MB (or `server.max_inspect_bytes` if that is more); the first `server.max_inspect_bytes` (1 MB) are judged | 413 |
| The head, from its first byte to the empty line | 15 seconds | 408 |
| The body | 30 seconds, and one more for every 16 KB that has arrived (8 MB: at most 542 seconds) | 408 |
| One read from a client; a connection with no request on it | 30 seconds | 408 in the middle of a request, else closed |
| One write to a client | 10 seconds | closed |
| Connecting to the application | 10 seconds | 502 |
| One read from or write to the application | 60 seconds | 502, or the answer ends there |
| An idle connection to the application | 1 second, at most `--idle-upstream` (64) of them | closed |
| A tunnel nothing passes through | 300 seconds | closed |
| Slowing a client down | `tarpit_ms`, at most 5 seconds, 32 clients at a time | the others are not slowed |
| A lock on the store held by another process | what is left of `server.max_wait_ms` (50 ms) | the request is decided and not recorded |

Where the Python proxy still differs: it speaks TLS and reaches an `https://` upstream; it opens a connection to the application for every request; it knows ten methods and answers 501 to others, where the edge passes any method that is a token; it limits each read to 30 seconds and has no limit for a request as a whole; its own answers are the HTML of the standard library where the edge's are JSON.

### How it is kept the same as the Python engine

A second implementation differs from the first somewhere unless something stops it. What stops it here:

**The three parts were each compared with Python on everything that could be generated.** On Python 3.14, with no difference left:

| Part | Compared | How much |
|---|---|---|
| Reader (`reader.rs`, `py/`) | every Python function it stands for, on every code point and on random texts; whole requests through both readers, as text | 11 million lines; 3 million requests in each round |
| Rules (`exact.rs`, `pyregex.rs`) | Python's `re` on generated patterns and texts; rule trees on views; the index of rules | 6.4 million pattern and text pairs; 2.4 million rule and view pairs |
| Engine and store (`engine.rs`, `store.rs`) | scripted traffic through both engines, each decision compared, and afterwards the two stores row for row and the alerts line for line | 820,000 steps |

The reader does not use Rust's Unicode data or a crate's: its tables are generated from the Python it is compared with. The rules do not hand a pattern to a Rust library: Python's syntax is parsed as Python parses it and its character classes are Python's.

**The engine's own tests.** 151 tests that were written for the Python engine run again with the edge judging ([`tests/test_edge_engine_suite.py`](../tests/test_edge_engine_suite.py)). 144 pass. The other seven are listed there with the reason: three count the Python engine's writes, three block or release a client from the Python process and expect the engine to know at once, and one expects an attack that arrives while the engine is busy to pass, which the edge does not let happen.

**The two endpoints side by side.** The same 9,260 checks are sent to `immunity authz` and to `immunity-edge check`, headers that come twice and `X-Forwarded-For` in several shapes among them: every answer is the same, and so is what the two stores hold afterwards ([`tests/test_edge_check.py`](../tests/test_edge_check.py)). A second pair of installations does the same with two proxies in front (`server.forwarded_hops`). [`tests/test_nginx.py`](../tests/test_nginx.py) puts both behind a real nginx.

**On the requests that really arrive.** Tests compare the two on requests somebody thought of. In production the edge writes down one judged request in a thousand (`--shadow`): what was sent, a digest of the view it read, the rules that matched. The defender's worker reads the same request with the Python reader, tries the same rules, and raises an `edge-diverged` alert with the request in it if the two differ. A request with a body or with a credential in its query is never written down, and a header that carries a credential is written as the digest the store keeps of it.

**On every Python.** CI runs all of this on Python 3.10 to 3.14. The edge follows Python 3.14, which means Unicode 16. An older Python reads the characters that were added to Unicode since its own version differently (5,185 of them between 3.13 and 3.14), and the tests leave those out there. Before Python 3.12 the sum of dangers that are not whole numbers can differ in the last digit.

This is strong evidence, and it is evidence. What would turn a difference into a way past the guard is that nobody notices it; the comparison on real requests is there so that somebody does.

### Where it differs from the Python engine on purpose

- **Under load.** The Python engine judges one request at a time, and a request that would wait longer than `server.max_wait_ms` is not judged. A lock that another process holds on the store counts as load too: the edge waits for it no longer than that. The edge judges about twice as many at a time as there are processors, the others wait at the door for at most that time, and a request there is no time for is still asked of the rules, which are in memory: one that a rule refuses is refused, with nothing recorded. If the store has no time, what was decided stands and only the record is left out (`not_recorded` in the counters, a `guard-overload` alert).
- **What another process decides.** A block or a release by the defender, an operator or another machine of a [fleet](fleet.md) reaches the edge through the store: at the client's next request that is judged in full, or within two seconds. Between two Python processes it is the same.
- **Errors.** Where the Python engine raises, the edge rolls back what it was writing and answers what `server.overload` says, with a `guard-failure` alert. A client known to be blocked is refused all the same.
- **A rule it cannot evaluate.** `rule-not-portable` is raised once per rule and policy. An unsupported rule detected during loading remains excluded. An unresolved regex resource limit in an active protective rule refuses the affected request. Observation and tag rules cannot trigger that refusal. The check every rule passes before it is loaded now refuses what only Python's matcher can decide (backreferences, conditional groups, atomic groups, possessive quantifiers, `\N{...}`), so no rule that Python loads should be one.

### What it reads and writes

- `edge/policy.json`: besides what `serve` reads (below), `config` (the part of the configuration a request is judged with), `engine.rules` (every rule that applies to a server, whole, in the engine's order), `engine.decoy_paths`, `engine.sensitive`, `engine.token_forms`, and `rules_version`. What a rule is, and whether it may be loaded, is decided in Python. When the edge narrows a disputed rule itself, it writes that to the store as the Python engine would, and the defender's worker rewrites the policy.
- `immunity.db`: the store, as the Python engine reads and writes it. The edge does not create or change its layout; Python does, when it opens it.
- `alerts.jsonl`: appended to, as by the Python engine.
- `edge/shadow.jsonl`: the requests written down for comparison.
- `edge/crossings.jsonl`: answers that were not for whoever asked (`server.owners`).

### Limits of the edge that judges

- **Measured on one machine, macOS.** It builds and its tests are meant to run on Linux in CI; that has not happened yet. It has not been tried on Windows.
- **One store, one machine.** The store is a file. Several edges on several machines are a [fleet](fleet.md), each with its own store.
- **What it writes goes through one connection.** Requests that have to be written down (a new address, an attack) are judged at some tens of thousands a second; beyond that they are judged and not recorded. [performance.md](performance.md) has the numbers.
- **It notices what other processes wrote by reading the head of the store's write-ahead log.** That is how it can keep clients' records in memory. Until it has seen its own writes appear there, it reads every record from the store; on a file system where that never happens it stays that way, slower and correct.
- **No TLS.** `check` listens for the front proxy on the same machine; `proxy` stands behind whatever ends TLS.
- **`proxy` has not stood behind a real front proxy** in a test, and was not run under many large bodies at once (a body is held in memory, up to 8 MB a connection). How many connections one client may hold is for whatever stands in front to limit. `check` and `serve` limit each read to 30 seconds and have no limit for a request as a whole; they listen to a front proxy, not to clients.
- **What no reader here decodes**: a body in another character set than UTF-8, a compressed body. Of a body the first 64 KB are read and the first 16,384 characters looked into; of the parameters the first 200.

## The edge that asks

```
client -> nginx -> immunity-edge serve -> immunity authz        only for requests the edge cannot settle
                    ^  |
      policy.json --'  '--> passed.jsonl         what it settled by itself, read by the engine afterwards
```

`serve` takes away the requests that need no judgement:

- **A blocked client is refused** from the list the engine publishes.
- **A request the engine would have nothing to say about is passed.** No rule matches it, its sender is not under suspicion, it asks for no decoy and carries no decoy credential.
- **Everything else is handed to the engine**, and the engine's answer is repeated word for word.

It never acts on a rule. A rule that matches, or that it cannot evaluate with certainty, is a reason to ask. It was written before the engine itself was moved, when the only safe thing a second program could do was to decide nothing that needs reading a request the way Python does, and it still reads only requests that need no decoding at all.

### Running it

```bash
immunity authz --listen 127.0.0.1:9191 --edge        # the engine; --edge keeps edge/policy.json current
cd edge && cargo build --release
./target/release/immunity-edge serve --listen 127.0.0.1:9192 --engine 127.0.0.1:9191 --dir /path/to/.immunity/edge
```

Point the nginx `upstream immunity_authz` of `immunity authz --print-nginx` at the edge (`127.0.0.1:9192`) instead of the engine. Nothing else in the nginx configuration changes: the edge speaks the same protocol.

`immunity edge policy` prints the policy once. `GET /immunity/edge` on the edge returns its counters, the age of its policy, and the rules it cannot evaluate. `immunity-edge explain --policy FILE` reads requests as JSON lines and says for each what the edge would do and how it read it; the conformance test is built on it.

### What the edge may decide

For a check request that carries `X-Original-URI`, `X-Original-Method` and `X-Real-IP` (nginx `auth_request`), none of them empty, in this order:

1. The address is in `blocked` and the time there has not passed: **refuse** (403, `X-Immunity-Action: deny`).
2. `refer_all` is not empty, or the address is in `suspect`: **ask the engine**.
3. The address has sent more than `burst.requests` requests in `burst.seconds`: **ask the engine**, and say how many in `X-Immunity-Rate`. The edge counts every request of an address; the engine only sees the ones it is asked about.
4. The request is not *plain* (below): **ask the engine**.
5. A decoy credential occurs in the request, or the path is a decoy path: **ask the engine**.
6. Any rule in `rules` matches, or may match: **ask the engine**.
7. Otherwise **pass** (204, `X-Immunity-Action: allow`).

Any other request (the Traefik and Envoy header sets, `/immunity/decoy`, `/immunity/health`) is handed to the engine as it is.

Asking means sending the engine the request head exactly as it arrived, with `X-Immunity-Rate` added as the first header in case 3, and returning the engine's status and headers. If the engine does not answer (200 ms to connect, 6.5 s to answer), the edge passes the request, as the nginx configuration does when the guard is down. Blocked clients are still refused.

Without a policy, or with one written more than 30 seconds ago, the edge decides nothing and asks about every request. The engine writes the policy at least every ten seconds, so an old one means the part of the engine that knows who is blocked has stopped.

### Reading a request exactly

The edge passes a request only if no rule matches it. That is only worth anything if the edge reads the request the way the engine does. The engine decodes percent-encoding and HTML entities in several rounds, folds Unicode, removes SQL comments and resolves dot segments ([`normalize.py`](../src/dynamic_immunity/normalize.py), [`events.py`](../src/dynamic_immunity/events.py)). A second implementation of all that would differ somewhere, and the difference would be a way past the rules.

So the edge does not implement it. It evaluates rules only on requests for which every one of those steps does nothing, where the engine's reading is the text itself in lower case. Such a request is called *plain*. All others go to the engine. A request is plain when all of this holds:

- The target is at most 8,192 bytes, starts with `/`, and contains only bytes `0x21`–`0x7E`, none of them `%`, `\` or `#`.
- The path has no `//`, no `;`, and no segment that is `.` or `..`.
- Every header line is `name: value` with a name of bytes `0x21`–`0x7E`, and there are at most 96 of them. No header name occurs twice (in any letter case): the engine is given the lines of such a header joined into one value, and any one line is another request. There is no `X-Forwarded-Host` and no `X-Immunity-Rate`.
- Every header value is at most 2,048 bytes, contains only bytes `0x20`–`0x7E`, and does not end in a space.
- The `User-Agent` contains no `%`: it is the one header the engine decodes.
- In the query, after `+` is read as a space: at most 200 parameters, no name longer than 128 or value longer than 200 characters, no name containing `[`.
- No parameter has a name that contains one of `secret_params` (in any letter case, also after runs of spaces in it are collapsed). The engine judges the value of such a parameter and keeps `<redacted>` in its place, so its view has two forms of the query, the target and the parameters (`_kept`); the edge has one.
- *Entities:* in the target as it was sent, in the query as the engine rewrites it (`name=value` joined by `&`, see below) and in the `User-Agent`, no `&` is followed by `#`, and no `&` starts a character reference. The engine uses Python's `html.unescape`: after `&` it takes up to 32 characters that are none of tab, newline, form feed, space, `<`, `&`, `#`, `;`, then an optional `;`. The text is a reference if a `;` follows that run, or if the run or any prefix of it of two or more characters is in `legacy_entities` (`&copy=1` is: `copy`).
- *Comments:* neither the rewritten query nor the `User-Agent` contains `/*`.

Two of these conditions were missing from the first draft of this page, and the implementation found them: a `User-Agent` of `sql%6dap` is `sqlmap` to the engine, and `/a?&percnt;00` has no `&` left in the rewritten query but is a null byte in the target the engine decodes. Both would have passed. That is what the last line of this page means.

For a plain request the fields are:

| Field | Value |
|---|---|
| `method` | `X-Original-Method` in upper case |
| `path`, `path_clean` | the part of the target before the first `?`, in lower case |
| `path_template` | `path_clean` with each segment that is all digits replaced by `{n}` and each segment that is eight or more of `0-9a-f`, or a UUID in lower case, replaced by `{id}` |
| `route` | the same replacement on `path_clean` without trailing slashes (`/` if nothing is left) |
| `query` | the parameters in order, each as `name=value` (`name=` without a value), joined by `&`. Empty parameters are dropped, `+` is a space. Then: runs of spaces become one, leading and trailing spaces go, lower case |
| `target` | `path`, and `?` and `query` if the query is not empty |
| `param_names` | the names in lower case, each once, sorted |
| `args` | for each parameter `name=value`, each once, sorted: the name with runs of spaces collapsed, trimmed, in lower case (a parameter whose name is then empty is left out); the value likewise |
| `ua` | `User-Agent` with runs of spaces collapsed, trimmed, in lower case; empty if there is none |
| `host`, `content_type` | the `Host` and `Content-Type` values as sent; empty if there is none |
| `headers.<name>` | the value as sent, by name in lower case. The headers in `secret_headers` are not known to the edge |
| `body`, `length`, `has_null` | empty, `0`, false: the check request carries no body |
| `ip` | `X-Real-IP` |

Any other field is absent, as it is in the engine's view of a request.

*Decoys.* The request asks for a decoy if `path_clean` without trailing slashes (`/` if nothing is left) is in `decoys`. It carries a decoy credential if one of `tokens` occurs in the lower-cased raw query, in `target`, or in the lower-cased value of one of the `secret_headers`.

*Rules.* A rule is evaluated as in [`rules.py`](../src/dynamic_immunity/rules.py), with a third answer, *unknown*. A test is unknown when the edge cannot be sure it would get the engine's answer: the field is one it does not know (`headers`, a secret header, `_secrets`), the operator is `glob`, a comparison is not of `length` with a number, an expected value is a number with a fraction, or a regular expression is outside the common part of Python's `re` and the edge's own syntax. That common part excludes look-around, back-references, possessive quantifiers and atomic groups, counts that are not exactly `{m}`, `{m,}` or `{m,n}`, inline flags other than `i` and `s` at the start, `\Z`, `\<`, `\>`, octal escapes, and inside a character class `[`, `&&`, `--`, `~~`, `\b` and a `-` right after a leading `]`. A pattern with `\B` is unknown on an empty text, where Python versions differ. `all` is false if one part is false and unknown if none is false but one is unknown; `any` and `not` accordingly. A rule that is true *or unknown* sends the request to the engine. Because unknown is settled the usual way, a rule that names a route and contains a test the edge cannot evaluate only costs the requests to that route.

### The policy file

`immunity authz --edge` writes `edge/policy.json` in the data directory whenever its content changes, and at least every ten seconds. It replaces the file in one step.

```json
{
  "format": 1,
  "generated": 1797009031.2,
  "refer_all": [],
  "blocked": {"203.0.113.7": 1797012631.0},
  "suspect": ["198.51.100.4"],
  "decoys": ["/.env", "/backup.sql"],
  "tokens": ["…"],
  "burst": {"requests": 60, "seconds": 10.0},
  "rules": [{"id": "innate.srv.sqli", "match": {"any": [{"field": "target", "op": "regex", "value": "…"}]}}],
  "legacy_entities": ["AElig", "AMP", "…"],
  "secret_headers": ["authorization", "cookie", "…"],
  "secret_params": ["password", "token", "…"]
}
```

- `refer_all`: reasons why the edge may pass nothing (observe mode; an escalated client fingerprint, which the edge does not work out). Blocked clients are refused all the same.
- `blocked`: address and the time until which it is blocked. `suspect`: addresses under watch or in quarantine, and the blocked ones as well, because a client is still under suspicion when its block runs out.
- `rules`: every rule that applies to servers, whatever its origin, state and action, in the engine's order.
- `tokens`: the decoy credentials in the spellings the engine recognises, in lower case. The file is private for that reason (mode 0600).

The edge reads the file again when it changes. A client blocked by the engine is refused by the edge a second or two later; until then its plain requests that no rule matches still pass. That is the same order of delay as `server.blocked_recheck_seconds`.

### What the edge passed

The edge appends to `edge/passed.jsonl`, and the engine reads it about once a second.

```json
{"t": 1797009031.2, "ip": "203.0.113.7", "n": 14}
{"t": 1797009031.4, "ip": "203.0.113.7", "method": "GET", "target": "/products/42?tab=reviews", "headers": {"host": "shop.example", "user-agent": "…", "cookie": ""}}
```

- A line with `n` says how many requests of an address were passed since the last such line. They become part of the client's history, which is what its standing rests on.
- A line with `target` is one passed request in full, one in fifty by default, with the values of the `secret_headers` emptied and without the headers the front proxy added. The engine judges it again with its own reading and its own rules. If a rule matches, the request is handled as if it had just arrived and an `edge-missed` alert is recorded: the edge and the engine disagree, or the edge worked from an old policy. If its sender has come under suspicion in the meantime it is recorded like everything else that client sends. Otherwise the request is a candidate for the sample of normal traffic.

The edge starts the file again when it passes 64 MB. The engine reads a line once: one it cannot use is skipped, and a line is never counted twice.

### Limits of the edge that asks

- Requests the edge passes are not seen by the engine as they happen. What the engine learns about ordinary traffic comes from the counts and the one-in-fifty sample.
- The response status is not seen, as in every authz deployment, so probing is not noticed from 404s.
- Only the nginx `auth_request` header set is decided at the edge. Traefik and Envoy checks are handed through.
- Writing `suspect` and `blocked` reads through the stored clients. With very many of them the policy is written less often than once a second.
- Python and the edge's regular expression library are two implementations. The list of what both read alike was made by reading both and by comparing them on some two million pattern and text pairs. The library's version is pinned in `edge/Cargo.lock`; compare again before raising it.
- The check that the two read requests alike is a test suite (`tests/test_edge_conformance.py`: some 9,000 requests and 600 random rules, run in CI) and the re-judged sample. It is evidence, not proof.
