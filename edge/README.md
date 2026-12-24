# immunity-edge

The request path of Dynamic Immunity in Rust: the reader, the rules, the engine and its store, in one program that works on the same home directory as the Python package. The Python side stays what writes and checks rules, and what this program is held to.

| Subcommand | What it is |
|---|---|
| `check` | The authorization endpoint for a front proxy (nginx `auth_request`), judged here. `immunity authz` starts it when the program is there. |
| `proxy` | The reverse proxy in front of an application, judged here, bodies included. `immunity proxy` starts it when the program is there and neither side speaks TLS. |
| `serve` | The earlier arrangement: a pre-filter between the front proxy and the Python endpoint that settles what needs no judgement and asks Python about the rest. |
| `view`, `match`, `replay`, `explain` | What the reader, the rules, the engine and the pre-filter make of requests read from standard input. The comparisons with Python are built on them. |

The contract is [`../docs/edge.md`](../docs/edge.md). This README is about building, running and checking the program.

## Build

Rust stable. No `unsafe`. The crates are `regex` and its parts, `serde_json`, and `rusqlite` with SQLite built in.

```bash
cargo build --release        # target/release/immunity-edge
```

`immunity authz` and `immunity proxy` find the program where `IMMUNITY_EDGE` says, at `edge.binary` in the configuration, on `PATH`, or here in `target/release`.

## Run

The short way is the Python command, which writes the policy, starts the program and stays beside it:

```bash
immunity authz --listen 127.0.0.1:9191        # immunity-edge check
immunity proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080        # immunity-edge proxy
```

By hand:

```bash
immunity edge policy --write
./target/release/immunity-edge check --home /path/to/.immunity --listen 127.0.0.1:9191
./target/release/immunity-edge proxy --home /path/to/.immunity --listen 0.0.0.0:8080 --upstream http://127.0.0.1:8000
immunity defender run        # beside either: rules, learning, people
```

| Option | Meaning |
|---|---|
| `--home DIR` | the home of the installation: `immunity.db`, `alerts.jsonl`, `edge/policy.json` |
| `--listen ADDR:PORT` | where the front proxy (`check`) or the clients (`proxy`) connect |
| `--upstream http://HOST:PORT` | `proxy`: the application |
| `--shadow N` | one judged request in N is written to `edge/shadow.jsonl` for the Python reader to check (1000; 0 for none) |
| `--max-connections N` | connections served at a time (2048) |
| `--idle-upstream N` | `proxy`: idle connections to the application kept for the next request (64; 0 for a new one each time) |

`check` and `proxy` end with a message that says what to do if the store or the policy is not there.

Counters: `curl -s http://127.0.0.1:9191/immunity/edge` for `check`; for `proxy`, whose paths all belong to the application, `curl --request-target immunity:edge http://127.0.0.1:8080`, from the same machine only.

### The pre-filter

```bash
immunity authz --listen 127.0.0.1:9191 --edge --engine python
./target/release/immunity-edge serve --listen 127.0.0.1:9192 --engine 127.0.0.1:9191 --dir /path/to/.immunity/edge
```

Then point the nginx `upstream immunity_authz` at `127.0.0.1:9192`.

| Option | Meaning |
|---|---|
| `--listen ADDR:PORT` | where the front proxy connects |
| `--engine ADDR:PORT` | the Python authz endpoint |
| `--dir DIR` | the engine's `edge` directory: `policy.json` is read from it, `passed.jsonl` is appended to it |
| `--sample N` | write one passed request in N to `passed.jsonl` in full (default 50, 0 for none) |
| `--max-connections N` | connections served at a time (default 512); further ones are closed at once |

`policy.json` is read again within a quarter of a second of a change. Until one has been read, and when the one in force was written more than 30 seconds ago, every request is sent to the engine. `GET /immunity/edge` returns its counters, the age of its policy, and the ids of the rules it cannot evaluate.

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
cargo test --release                                   # unit tests, and the built program on the wire (tests/serve.rs, tests/proxy.rs)
cargo clippy --release --all-targets -- -D warnings
PYTHONPATH=../src python3 -m unittest discover -s ../tests -p "test_edge*.py"      # against the Python engine
IMMUNITY_NGINX=/path/to/nginx PYTHONPATH=../src python3 -m unittest ../tests/test_nginx.py      # behind a real nginx
```

The Python tests are where the two implementations meet:

| Test | What it compares |
|---|---|
| `test_edge_reader.py` | the two readers, on 20,000 generated requests |
| `test_edge_rules.py` | the two rule evaluators, regular expressions included |
| `test_edge_engine.py` | the two engines step by step on scripted traffic, and their stores row for row |
| `test_edge_engine_suite.py` | the Python engine's own tests, with the edge judging |
| `test_edge_check.py` | `immunity authz` and `immunity-edge check`, on the same checks |
| `test_edge_proxy.py` | `immunity proxy` and `immunity-edge proxy`, on the same requests |
| `test_edge_commands.py` | the commands that start the edge; the cases of `test_proxy_strict.py` against the edge |
| `test_edge_conformance.py`, `test_edge.py` | the pre-filter: that it passes nothing the engine would refuse |

Longer runs: `IMMUNITY_ENGINE_SEEDS=101,102,103,104 IMMUNITY_ENGINE_OPS=30000 IMMUNITY_ENGINE_LONG=1` for `test_edge_engine.py`; `tools/fuzz_reader.py`, `tools/fuzz_regex.py`, `tools/fuzz_rules.py` and `tools/fuzz_proxy.py` for as many cases as there is time for.

One comparison is with a framework, not with the Python engine: `python3 tools/diff_werkzeug.py 200000 7` (from the repository's top, with Werkzeug installed) writes multipart forms in many spellings, has Werkzeug and the reader take each apart, and prints every form in which Werkzeug gives the application a field whose value the reader did not read. It should print none.

The unit tests cover the test for plain requests, the field table, the three-valued rule logic, the check that decides which regular expressions both engines read alike, and the HTTP parsing. `tests/serve.rs` runs the built program between a client and a stand-in for the engine.

## Layout

The engine and what stands in front of it:

| File | What it holds |
|---|---|
| `src/engine.rs` | `Engine.evaluate` and `feedback` of `engine.py`: stages, danger, reflexes, incidents, the sample of normal traffic; what happens when there is no time |
| `src/store.rs` | the store, as `store.py` reads and writes it; one writer, readers beside it |
| `src/published.rs` | `edge/policy.json` as the engine reads it: rules, configuration, decoys |
| `src/decoy.rs`, `src/pyjson.rs` | decoy answers; JSON written as Python writes it |
| `src/locks.rs`, `src/world.rs` | the locks of clients and records; the clock and the files, real or scripted |
| `src/front.rs` | `check`: the authorization endpoint, and the requests written down for comparison |
| `src/proxy.rs` | `proxy`: the reverse proxy |
| `src/replay.rs`, `src/trials.rs` | `replay`: scripted traffic for the comparison with Python; the engine's own tests |

The pre-filter:

| File | What it holds |
|---|---|
| `src/plain.rs` | which requests are plain, and their fields |
| `src/rules.rs` | rule evaluation with *unknown*, and the regular-expression check |
| `src/policy.rs` | the policy file, the decision order, following the file as it changes |
| `src/server.rs` | the HTTP server, the connection to the engine, the burst count |
| `src/spool.rs` | writing `passed.jsonl` |
| `src/main.rs` | the command line and `explain` |

## The engine's reader (`view`)

`src/reader.rs` is `http_event` of `src/dynamic_immunity/events.py`, with the normalization of `normalize.py`, and gives for every request the same principals, the same view and the same list of parameters sent in another spelling as the Python code, character for character. `serve` does not use it yet; it still decides only about plain requests.

`view` reads requests from standard input, one JSON object per line (as for `explain`, with `body_b64` for a body in standard base64), and prints for each what Python prints for `json.dumps({"principals": event.principals, "view": event.view}, ensure_ascii=False)`. A line it cannot use is answered with `{"error": "..."}`.

```bash
echo '{"method":"post","target":"/Shop/42?Tab=%27","headers":[["Content-Type","application/json"]],"body_b64":"eyJhIjogMS41fQ==","ip":"203.0.113.7"}' \
  | ./target/release/immunity-edge view
```

```json
{"principals": ["ip:203.0.113.7", "fp:36b287624a4a"], "view": {"method": "POST", "path": "/shop/42", "path_clean": "/shop/42", "path_template": "/shop/{n}", "query": "tab='", "target": "/shop/42?tab='", "body": "{\"a\": 1.5}", "headers": {"content-type": "application/json"}, "ua": "", "host": "", "content_type": "application/json", "param_names": ["tab"], "args": ["a=1.5", "tab='"], "route": "/shop/{n}", "length": 10, "has_null": false, "ip": "203.0.113.7", "_secrets": "      Tab=%27"}}
```

The reference is CPython 3.14 with Unicode 16.0.0. What the reader needs of Python is in `src/py/`, one module for each Python module it stands for (`str` methods, `unicodedata`, `urllib.parse`, `html`, `posixpath`, `json`, `hashlib`), and none of it uses Rust's own Unicode data. The tables in `src/py/tables.rs` are written by `tools/gen_tables.py`, which asks the interpreter for every value:

```bash
python3.14 tools/gen_tables.py            # write src/py/tables.rs
python3.14 tools/gen_tables.py --check    # exit 1 if the committed file is not what it would write
```

Besides the view, `src/reader.rs` has `redact_body`, which the engine uses for what it keeps of a body (`events.redact_body`), and the pieces of the reader under the names they have in Python (`norm_text`, `cap_marks`, `boundary_of`, `multipart_form`, ...).

Three sets of checks compare the reader with the interpreter. The first two need `python3.14` on the path (or named in `IMMUNITY_PYTHON`):

```bash
cargo test --release -- --ignored --nocapture reference    # every function of src/py and the normalization, under a minute
python3.14 tools/fuzz_reader.py --requests 2000000           # whole requests through both readers
PYTHONPATH=../src python3 -m unittest discover -s ../tests -p "test_edge_reader.py"    # the same on a fixed 20,000
```

The `reference` tests cover every code point (lower and upper case, NFKC, white space, digits, combining class, whether it is one of the engine's combining marks, and the normalization of the code point in a text, a path and a parameter name), every numeric character reference, every byte sequence of up to three bytes, and more than seven million random texts, bodies and targets spread over the functions. `tools/reference.py` prints what Python answers; `tools/reader_corpus.py` makes the requests.

| File | What it holds |
|---|---|
| `src/reader.rs` | `http_view`: the reader; `redact_body`; the `view` command |
| `src/py/text.rs` | `str.lower`, `str.upper`, `isspace`, `isdigit`, slicing by code point, UTF-8 decoding with replacement, the `bytes` methods a multipart body is read with |
| `src/py/unicodedata.rs` | NFKC |
| `src/py/urllib.rs` | `unquote`, `parse_qsl`, `urlsplit` |
| `src/py/html.rs` | `html.unescape` |
| `src/py/posixpath.rs` | `normpath` |
| `src/py/json.rs` | `json.dumps`, `repr` of a float, `json.loads` of an object |
| `src/py/hashlib.rs` | SHA-1 and SHA-256 |
| `src/py/tables.rs` | generated: the Unicode properties, the HTML5 names, the engine's list of combining marks |
| `src/py/reference.rs` | the tests against the interpreter |
## The exact rule evaluator

`src/exact.rs` evaluates a rule's match tree on a view exactly as `rules.py` does. Unlike `src/rules.rs` it has no "unknown": `Matcher::matches` returns what `rules._eval` returns, or `Unportable` with the reason (Python raises there; a regular expression uses a backreference, a conditional group or `\N{name}`; a text cannot be known from a JSON value, see `src/pyrepr.rs`). `Index` is `rules.RuleIndex`.

It adds two dependencies, `regex-automata` and `regex-syntax`, which are the crates `regex` is made of, and turns on serde_json's `float_roundtrip`, without which a float of 16 or 17 digits can be read one unit in the last place off.

Everything that depends on Python is taken from Python: `src/rule_tables.rs` is written by `tools/gen_rule_tables.py` from the interpreter itself (`\w`, `\d`, `\s`, the case tables of `re`, `str.isprintable`, the digits `float()` reads). The file in the repository is the one for Python 3.14 (Unicode 16.0.0); the evaluator answers as that version does.

```bash
echo '{"match": {"field": "target", "op": "regex", "value": "\\bunion\\s+select\\b"}, "view": {"target": "/q?a=1 union select 2"}}' \
  | ./target/release/immunity-edge match
```

```json
{"result":true}
```

`match` reads one JSON object a line (the forms are listed at the top of `src/exact_lines.rs`) and exists so that the evaluator can be compared with Python:

```bash
PYTHONPATH=../src python3.14 -m unittest ../tests/test_edge_rules.py              # a fixed set of cases, a few seconds
PYTHONPATH=../src python3.14 tools/fuzz_regex.py --comparisons 5000000              # regular expressions; --focus atomic|case|boundary|prefix
PYTHONPATH=../src python3.14 tools/fuzz_rules.py --part trees --comparisons 2000000 # match trees; --part index|dicts|str|float|glob
python3.14 tools/repo_regexes.py                                                    # every pattern a rule in this repository uses
PYTHONPATH=../src python3.14 tools/bench_rules.py                                   # the time for the shipped server rules
```

| File | What it holds |
|---|---|
| `src/exact.rs` | match trees on JSON views (`Matcher`), the rules that can match a view (`Index`) |
| `src/pyregex.rs` | `re.search` for a str pattern: which way a text is evaluated, the automata, the framing of texts |
| `src/pyre_parse.rs` | Python's `re` syntax (a port of `re/_parser.py`) and what the flags make of it |
| `src/pyre_vm.rs` | the slow evaluator, for look-arounds and the texts the automata have no exact form for |
| `src/pyre_set.rs` | sets of code points, and Python's classes and case mappings |
| `src/pyglob.rs` | `fnmatch.fnmatchcase` |
| `src/pyrepr.rs` | `str()`, `repr()`, `float()` and `bool()` of a JSON value |
| `src/rule_tables.rs` | generated: what Python says about every code point |
| `src/exact_lines.rs` | the `match` subcommand |
