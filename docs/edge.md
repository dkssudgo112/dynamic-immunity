# The edge

An optional program in front of the engine, for sites with more traffic than one Python process should be asked about.

```
client -> nginx -> edge -> immunity authz        only for requests the edge cannot settle
                    ^  |
      policy.json --'  '--> passed.jsonl         what it settled by itself, read by the engine afterwards
```

The engine judges a request in well under a tenth of a millisecond ([performance.md](performance.md)). What limits it is that it is one process, and that every request reaches it through an HTTP server written in Python. The edge takes away the requests that need no judgement:

- **A blocked client is refused** from the list the engine publishes.
- **A request the engine would have nothing to say about is passed.** No rule matches it, its sender is not under suspicion, it asks for no decoy and carries no decoy credential.
- **Everything else is handed to the engine**, and the engine's answer is repeated word for word.

The edge never acts on a rule. A rule that matches, or that it cannot evaluate with certainty, is a reason to ask. What a match means (refuse, tag, observe, spare a client in good standing) stays with the engine, and so does everything the engine learns from it.

This is experimental. The engine works without it, and nothing else in this project depends on it.

## Running it

```bash
immunity authz --listen 127.0.0.1:9191 --edge        # the engine; --edge keeps edge/policy.json current
cd edge && cargo build --release
./target/release/immunity-edge serve --listen 127.0.0.1:9192 --engine 127.0.0.1:9191 --dir /path/to/.immunity/edge
```

Point the nginx `upstream immunity_authz` of `immunity authz --print-nginx` at the edge (`127.0.0.1:9192`) instead of the engine. Nothing else in the nginx configuration changes: the edge speaks the same protocol.

`immunity edge policy` prints the policy once. `GET /immunity/edge` on the edge returns its counters, the age of its policy, and the rules it cannot evaluate. `immunity-edge explain --policy FILE` reads requests as JSON lines and says for each what the edge would do and how it read it; the conformance test is built on it.

## What the edge may decide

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

## Reading a request exactly

The edge passes a request only if no rule matches it. That is only worth anything if the edge reads the request the way the engine does. The engine decodes percent-encoding and HTML entities in several rounds, folds Unicode, removes SQL comments and resolves dot segments ([`normalize.py`](../src/dynamic_immunity/normalize.py), [`events.py`](../src/dynamic_immunity/events.py)). A second implementation of all that would differ somewhere, and the difference would be a way past the rules.

So the edge does not implement it. It evaluates rules only on requests for which every one of those steps does nothing, where the engine's reading is the text itself in lower case. Such a request is called *plain*. All others go to the engine. A request is plain when all of this holds:

- The target is at most 8,192 bytes, starts with `/`, and contains only bytes `0x21`–`0x7E`, none of them `%`, `\` or `#`.
- The path has no `//`, no `;`, and no segment that is `.` or `..`.
- Every header line is `name: value` with a name of bytes `0x21`–`0x7E`, and there are at most 96 of them. No header name occurs twice (in any letter case). There is no `X-Forwarded-Host` and no `X-Immunity-Rate`.
- Every header value is at most 2,048 bytes, contains only bytes `0x20`–`0x7E`, and does not end in a space.
- The `User-Agent` contains no `%`: it is the one header the engine decodes.
- In the query, after `+` is read as a space: at most 200 parameters, no name longer than 128 or value longer than 200 characters, no name containing `[`.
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
| `query` | the parameters in order, each as `name=value` (`name=` without a value), joined by `&`. Empty parameters are dropped, `+` is a space, a value whose name contains one of `secret_params` (in any letter case) is `<redacted>`. Then: runs of spaces become one, leading and trailing spaces go, lower case |
| `target` | `path`, and `?` and `query` if the query is not empty |
| `param_names` | the names in lower case, each once, sorted |
| `args` | for each parameter `name=value`, each once, sorted: the name with runs of spaces collapsed, trimmed, in lower case (a parameter whose name is then empty is left out); the value likewise, or `<redacted>` if the name contains one of `secret_params` |
| `ua` | `User-Agent` with runs of spaces collapsed, trimmed, in lower case; empty if there is none |
| `host`, `content_type` | the `Host` and `Content-Type` values as sent; empty if there is none |
| `headers.<name>` | the value as sent, by name in lower case. The headers in `secret_headers` are not known to the edge |
| `body`, `length`, `has_null` | empty, `0`, false: the check request carries no body |
| `ip` | `X-Real-IP` |

Any other field is absent, as it is in the engine's view of a request.

*Decoys.* The request asks for a decoy if `path_clean` without trailing slashes (`/` if nothing is left) is in `decoys`. It carries a decoy credential if one of `tokens` occurs in the lower-cased raw query, in `target`, or in the lower-cased value of one of the `secret_headers`.

*Rules.* A rule is evaluated as in [`rules.py`](../src/dynamic_immunity/rules.py), with a third answer, *unknown*. A test is unknown when the edge cannot be sure it would get the engine's answer: the field is one it does not know (`headers`, a secret header, `_secrets`), the operator is `glob`, a comparison is not of `length` with a number, an expected value is a number with a fraction, or a regular expression is outside the common part of Python's `re` and the edge's own syntax. That common part excludes look-around, back-references, possessive quantifiers and atomic groups, counts that are not exactly `{m}`, `{m,}` or `{m,n}`, inline flags other than `i` and `s` at the start, `\Z`, `\<`, `\>`, octal escapes, and inside a character class `[`, `&&`, `--`, `~~`, `\b` and a `-` right after a leading `]`. A pattern with `\B` is unknown on an empty text, where Python versions differ. `all` is false if one part is false and unknown if none is false but one is unknown; `any` and `not` accordingly. A rule that is true *or unknown* sends the request to the engine. Because unknown is settled the usual way, a rule that names a route and contains a test the edge cannot evaluate only costs the requests to that route.

## The policy file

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

## What the edge passed

The edge appends to `edge/passed.jsonl`, and the engine reads it about once a second.

```json
{"t": 1797009031.2, "ip": "203.0.113.7", "n": 14}
{"t": 1797009031.4, "ip": "203.0.113.7", "method": "GET", "target": "/products/42?tab=reviews", "headers": {"host": "shop.example", "user-agent": "…", "cookie": ""}}
```

- A line with `n` says how many requests of an address were passed since the last such line. They become part of the client's history, which is what its standing rests on.
- A line with `target` is one passed request in full, one in fifty by default, with the values of the `secret_headers` emptied and without the headers the front proxy added. The engine judges it again with its own reading and its own rules. If a rule matches, the request is handled as if it had just arrived and an `edge-missed` alert is recorded: the edge and the engine disagree, or the edge worked from an old policy. If its sender has come under suspicion in the meantime it is recorded like everything else that client sends. Otherwise the request is a candidate for the sample of normal traffic.

The edge starts the file again when it passes 64 MB. The engine reads a line once: one it cannot use is skipped, and a line is never counted twice.

## Limits

- Requests the edge passes are not seen by the engine as they happen. What the engine learns about ordinary traffic comes from the counts and the one-in-fifty sample.
- The response status is not seen, as in every authz deployment, so probing is not noticed from 404s.
- Only the nginx `auth_request` header set is decided at the edge. Traefik and Envoy checks are handed through.
- Writing `suspect` and `blocked` reads through the stored clients. With very many of them the policy is written less often than once a second.
- Python and the edge's regular expression library are two implementations. The list of what both read alike was made by reading both and by comparing them on some two million pattern and text pairs. The library's version is pinned in `edge/Cargo.lock`; compare again before raising it.
- The check that the two read requests alike is a test suite (`tests/test_edge_conformance.py`: some 9,000 requests and 600 random rules, run in CI) and the re-judged sample. It is evidence, not proof.
