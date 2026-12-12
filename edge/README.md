# immunity-edge

A pre-filter that stands between the front proxy (nginx `auth_request`) and the Dynamic Immunity engine (`immunity authz`).

It answers three kinds of check request by itself:

- a client the engine has blocked is refused;
- a request the engine would have nothing to say about is passed;
- everything else is sent to the engine as it arrived, and the engine's answer is returned as it was given.

The contract is [`../docs/edge.md`](../docs/edge.md): the decision order, what a *plain* request is, the policy file the engine writes and the file of passed requests the edge writes. This README only says how to build, run and test the program.

The edge does not act on rules and does not normalise requests. It evaluates the engine's rules only on requests that the engine reads as the text itself (lower-cased, spaces collapsed). A request it is not sure about, a rule it cannot evaluate with certainty, or an error of its own all end the same way: the engine is asked.

## Build

Rust stable. The dependencies are `regex` and `serde_json`.

```bash
cargo build --release        # target/release/immunity-edge
```

## Run

```bash
immunity authz --listen 127.0.0.1:9191 --edge
./target/release/immunity-edge serve --listen 127.0.0.1:9192 --engine 127.0.0.1:9191 --dir /path/to/.immunity/edge
```

Then point the nginx `upstream immunity_authz` at `127.0.0.1:9192`.

| Option | Meaning |
|---|---|
| `--listen ADDR:PORT` | where the front proxy connects |
| `--engine ADDR:PORT` | the engine's authz endpoint |
| `--dir DIR` | the engine's `edge` directory: `policy.json` is read from it, `passed.jsonl` is appended to it |
| `--sample N` | write one passed request in N to `passed.jsonl` in full (default 50, 0 for none) |
| `--max-connections N` | connections served at a time (default 512); further ones are closed at once |

`policy.json` is read again within a quarter of a second of a change. Until one has been read, and when the one in force was written more than 30 seconds ago, every request is sent to the engine. If the engine cannot be reached (200 ms to connect, 6.5 s to answer) the request is allowed with `X-Immunity-Edge: engine-unreachable`; blocked clients are still refused.

`GET /immunity/edge` on the edge returns its counters, the age of its policy, and the ids of the rules it cannot evaluate. A rule listed there sends to the engine every request that its other tests do not rule out.

```bash
curl -s http://127.0.0.1:9192/immunity/edge
```

## See what it would do

`explain` reads requests from standard input, one JSON object per line, and prints for each the decision, the reason, and the edge's reading of the request. It uses the same decision function as `serve`, without the burst count.

```bash
immunity edge policy --out policy.json
echo '{"method":"GET","target":"/x?y=1","headers":[["Host","a"],["User-Agent","b"]],"ip":"203.0.113.7"}' \
  | ./target/release/immunity-edge explain --policy policy.json
```

```json
{"decision":"pass","plain":true,"rules":[],"view":{"args":["y=1"],"content_type":"","host":"a","ip":"203.0.113.7","method":"GET","param_names":["y"],"path":"/x","path_clean":"/x","path_template":"/x","query":"y=1","route":"/x","target":"/x?y=1","ua":"b"},"why":"clear"}
```

`decision` is `pass`, `ask` or `refuse`. `view` is there when the request is plain, and holds the fields as the engine's `http_event(...).view` has them. `rules` lists every rule that is true or cannot be evaluated. This mode exists so that the edge can be compared with the engine on a corpus of requests.

## Test

```bash
cargo test
```

The unit tests cover the test for plain requests, the field table, the three-valued rule logic, the check that decides which regular expressions both engines read alike, and the HTTP parsing. `tests/serve.rs` runs the built program between a client and a stand-in for the engine.

## Layout

| File | What it holds |
|---|---|
| `src/plain.rs` | which requests are plain, and their fields |
| `src/rules.rs` | rule evaluation with *unknown*, and the regular-expression check |
| `src/policy.rs` | the policy file, the decision order, following the file as it changes |
| `src/server.rs` | the HTTP server, the connection to the engine, the burst count |
| `src/spool.rs` | writing `passed.jsonl` |
| `src/main.rs` | the command line and `explain` |
