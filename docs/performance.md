# Performance

What the reflex layer costs a request, how much traffic one process can judge, what happens beyond that, and what the same engine in Rust does with the same load.

The numbers are from [`benchmarks/latency.py`](../benchmarks/latency.py) on one machine: an Apple M4 with 10 cores, macOS, Python 3.14.2, SQLite 3.53.4 on the internal SSD. The traffic is made up: 2,000 visitors of a shop sending 200 requests a second between them. In-process cases run on a simulated clock, endpoint cases over loopback. Read them as orders of magnitude and as a way to compare versions. They are not a forecast for your site; the script runs anywhere the package does.

Latency is in microseconds (1,000 µs are 1 ms), as p50 / p95 / p99. The full output is in [`benchmarks/results/latency-after.md`](../benchmarks/results/latency-after.md).

The tables for the Python engine are from that run, which was taken before the reader was changed for 0.0.2 (it reads more of a request now: every header line, the query twice, a form part by part). A run on 0.0.2 is in [`benchmarks/results/latency-0.0.2.md`](../benchmarks/results/latency-0.0.2.md): a request from a visitor the guard knows costs 70 µs where the table below says 64, one thread judges 12,400 requests a second where it says 14,200, and the other rows moved by about as much. What the tables show holds; read each figure as a tenth worse.

## One request

| One request | Event | Decision | Feedback | Total | Requests a second, one thread |
|---|---|---|---|---|---|
| Visitors the guard knows | 16.8 / 34.1 / 35.8 | 42.8 / 56.2 / 61.9 | 2.1 / 2.5 / 94.5 | 63.5 / 91 / 158.7 | 14,202 |
| Addresses never seen before | 16.7 / 33.5 / 35.8 | 52.3 / 62.4 / 73.3 | 2.2 / 89.2 / 99 | 74 / 162.8 / 192.8 | 10,851 |
| The rules alone, nothing recorded | 14.2 / 31.4 / 32.6 | 20.3 / 26.7 / 28.2 | 0 / 0.1 / 0.1 | 34.6 / 57.6 / 59.8 | 25,447 |

*Event* is building the normalized view of the request, *decision* is `Engine.evaluate`, *feedback* is the report after the response.

A request costs about 0.06 ms, and 0.16 ms one time in a hundred. About 26% of that is decoding and normalizing the request, 32% is the rules, and most of the rest is reading the records of the client and of its fingerprint. A visitor the guard knows costs less than a new address because nothing about it has to be written. The slow one in a hundred is a request that was drawn for the sample of normal traffic.

## Learned rules

| Learned rules in force | Kind | Decision | Requests a second, one thread |
|---|---|---|---|
| 0 | name a route | 45.9 / 58.3 / 63.2 | 13,302 |
| 100 | name a route | 46.8 / 60.6 / 64.6 | 13,225 |
| 500 | name a route | 46 / 59.5 / 64.2 | 13,557 |
| 2,000 | name a route | 46.5 / 59.3 / 63.8 | 13,157 |
| 100 | can match anywhere | 113.7 / 134.8 / 141.2 | 6,960 |
| 500 | can match anywhere | 377.5 / 424 / 436.6 | 2,427 |
| 2,000 | can match anywhere | 1373.1 / 1529.9 / 1571.9 | 708 |

A rule that names a route or a tool costs nothing on other routes: it is kept under the value it names and only looked at when a request has that value. Every rule the built-in synthesizer writes is of this kind, and a rule that is not tied to a route never gets the full scope ([rules.md](rules.md)).

A rule that can match anywhere is tried on every request, about 0.7 µs for each (two regular expressions in this measurement). `learning.max_antibodies` is 500, so the worst case is a decision of 0.38 ms. If you write operator rules, tie them to a route where you can.

## One process

| Threads on one engine | Answered a second | Judged a second | Total | Not judged |
|---|---|---|---|---|
| 1 | 13,758 | 13,758 | 65.2 / 95.1 / 159.6 | 0 of 27,517 |
| 8 | 12,923 | 12,923 | 86.4 / 1592.4 / 1708.8 | 0 of 25,854 |
| 64 | 11,981 | 11,981 | 5211.1 / 5926 / 8741.4 | 0 of 24,038 |
| 256 | 10,688 | 10,680 | 22741.3 / 30129 / 40967.8 | 15 of 21,555 |
| 1,024 | 16,325 | 1,908 | 58269 / 63730.7 / 108711 | 29,669 of 33,595 |

Every thread sends its next request the moment the last one is answered, for two seconds. One engine judges one request at a time, and this is Python: more threads add no throughput, and the time a request takes is the time it waits for the others. With 64 that is 5.21 ms.

A request waits at most `server.max_wait_ms` (50). With 256 threads the wait is 22.74 ms and nearly everything is still judged. With 1,024 it would be over the limit: 88% of the requests were not judged, a request took 58.27 ms at the median, and the engine judged 1,908 a second where it judges 11,981 when it is merely busy. The limit keeps the guard from adding delay. It does not make the process faster: a request that is not judged was still received and answered by it, and that work takes the processor from the judging. What an unjudged request gets, and what to put in front for traffic like this, is in [deployment.md](deployment.md#when-there-is-more-traffic-than-the-guard-can-judge).

| Over loopback | Connections | Reused | Requests a second | Round trip |
|---|---|---|---|---|
| The authz endpoint | 1 | yes | 5,444 | 177 / 210.5 / 281 |
| The authz endpoint | 8 | yes | 6,553 | 1168.2 / 2273 / 2443.4 |
| The authz endpoint | 32 | yes | 6,508 | 4847 / 5155.6 / 7067.2 |
| The authz endpoint | 8 | no | 3,316 | 2248 / 2783.2 / 5935.8 |
| The authz endpoint | 32 | no | 3,240 | 9273.4 / 12329.5 / 14544.2 |
| The same HTTP server, no engine | 1 | yes | 11,028 | 88.5 / 100.9 / 114.2 |
| The same HTTP server, no engine | 8 | yes | 21,834 | 335.5 / 691.2 / 1026 |
| The same HTTP server, no engine | 32 | yes | 22,250 | 760.5 / 3000.5 / 4782.4 |

Through the authz endpoint a check takes 0.18 ms when nothing else is waiting, and one process answers about 6,500 a second. About 50% of that time is Python's HTTP server, not the engine. With a new connection for every check it is about 3,200 a second, which is why the nginx snippet keeps its connections.

## The engine in Rust

Everything above is the Python engine, one request at a time. [`immunity-edge`](edge.md) is the same engine in Rust and judges on every core. [`benchmarks/edge_engine.py`](../benchmarks/edge_engine.py) puts the same load on `immunity-edge check` and on `immunity authz`, each on a store of its own: check requests as nginx's `auth_request` sends them, over connections that stay open, for five seconds each. The load generator ([`benchmarks/loadgen`](../benchmarks/loadgen)) runs on the same machine and takes its share of the ten cores, so these figures are a floor.

| Load | Endpoint | Answered a second | p50 | p99 | Passed | Refused | Not judged | Judged, not recorded |
|---|---|---|---|---|---|---|---|---|
| known clients, 8 connections | `immunity-edge check` | 121,769 | 0.06 ms | 0.1 ms | 609,243 | 0 | 0 | 0 |
| known clients, 8 connections | `immunity authz` | 6,531 | 1.18 ms | 2.5 ms | 32,685 | 0 |  |  |
| known clients, 64 connections | `immunity-edge check` | 147,044 | 0.09 ms | 5.4 ms | 735,680 | 0 | 10 | 313 |
| known clients, 64 connections | `immunity authz` | 6,190 | 10.03 ms | 11.6 ms | 31,022 | 0 |  |  |
| new addresses, 64 connections | `immunity-edge check` | 34,248 | 1.19 ms | 22.9 ms | 171,411 | 0 | 19 | 204 |
| new addresses, 64 connections | `immunity authz` | 5,440 | 11.09 ms | 31.4 ms | 27,264 | 0 |  |  |
| new addresses, 1,024 connections | `immunity-edge check` | 36,175 | 27.15 ms | 207.8 ms | 182,126 | 0 | 34078 | 2042 |
| new addresses, 1,024 connections | `immunity authz` | 5,746 | 78.30 ms | 5962.5 ms | 44,841 | 0 |  |  |
| attacks from new addresses, 64 connections | `immunity-edge check` | 4,945 | 13.32 ms | 19.9 ms | 0 | 24,876 | 0 | 0 |
| attacks from new addresses, 64 connections | `immunity authz` | 2,106 | 30.80 ms | 61.4 ms | 14 | 10,579 |  |  |
| attacks from new addresses, 1,024 connections | `immunity-edge check` | 19,160 | 53.96 ms | 126.0 ms | 0 | 96,903 | 0 | 75863 |
| attacks from new addresses, 1,024 connections | `immunity authz` | 5,923 | 78.30 ms | 5958.7 ms | 45,812 | 317 |  |  |

*Passed* and *refused* are the answers the load generator got. *Not judged* is the edge's own count of requests it had no time for and answered by the rules alone; *judged, not recorded* of those it judged in full and could not write down in time. The Python endpoint does not report either.

- **Clients the engine knows** are what most traffic is: nothing has to be written, and the edge answers about 120,000 to 150,000 checks a second where the Python endpoint answers about 6,500. A check takes 0.06 ms.
- **An address nobody has seen** is a record to write, and one connection writes. That is the edge's limit for such traffic: about 35,000 a second. With 1,024 connections, which is more than are judged at a time, four in five are still judged in full; the others are answered by the rules alone.
- **Attacks from addresses nobody has seen** are the most expensive request there is: an event, an incident and two client records. Recorded in full, the edge takes about 5,000 a second. When more arrive, every one is still refused, because a request there is no time to record is still held against the rules: of 96,903 attacks over 1,024 connections none passed. The Python endpoint in the same situation refused 317 and passed 45,812: what it cannot judge in time it lets pass (`server.overload`), and at that load that is nearly everything. Behind nginx the answer to this was to limit connections in front; with the edge it is not needed for this reason.

As a proxy ([`benchmarks/edge_proxy.py`](../benchmarks/edge_proxy.py)): `immunity-edge proxy` and `immunity proxy` in front of the same small application, requests with and without a body.

| Request | Connections | Proxy | Passed a second | p50 | p99 | Answered | Not 2xx | Failed |
|---|---|---|---|---|---|---|---|---|
| GET | 1 | `immunity-edge proxy` | 20,968 | 0.04 ms | 0.08 ms | 104,949 | 0 | 0 |
| GET | 1 | `immunity-edge proxy --idle-upstream 0` | 9,836 | 0.10 ms | 0.16 ms | 49,230 | 0 | 0 |
| GET | 1 | `immunity proxy` | 4,069 | 0.24 ms | 0.34 ms | 20,367 | 0 | 0 |
| GET | 16 | `immunity-edge proxy` | 90,181 | 0.16 ms | 0.55 ms | 451,380 | 0 | 0 |
| GET | 16 | `immunity-edge proxy --idle-upstream 0` | 31,022 | 0.45 ms | 1.32 ms | 155,196 | 0 | 0 |
| GET | 16 | `immunity proxy` | 3,758 | 4.20 ms | 5.00 ms | 18,816 | 0 | 0 |
| GET | 64 | `immunity-edge proxy` | 88,351 | 0.23 ms | 13.63 ms | 442,280 | 0 | 0 |
| GET | 64 | `immunity-edge proxy --idle-upstream 0` | 21,866 | 1.89 ms | 61.28 ms | 109,777 | 538 | 0 |
| GET | 64 | `immunity proxy` | 3,761 | 16.92 ms | 18.03 ms | 18,868 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity-edge proxy` | 14,662 | 0.07 ms | 0.08 ms | 73,386 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity-edge proxy --idle-upstream 0` | 8,712 | 0.11 ms | 0.13 ms | 43,596 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity proxy` | 1,985 | 0.50 ms | 0.55 ms | 9,937 | 0 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity-edge proxy` | 76,599 | 0.17 ms | 0.78 ms | 383,405 | 0 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity-edge proxy --idle-upstream 0` | 30,119 | 0.47 ms | 0.79 ms | 150,754 | 0 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity proxy` | 2,586 | 6.11 ms | 8.05 ms | 12,946 | 0 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity-edge proxy` | 72,660 | 0.23 ms | 22.77 ms | 363,518 | 0 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity-edge proxy --idle-upstream 0` | 28,708 | 1.93 ms | 8.09 ms | 143,587 | 0 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity proxy` | 2,571 | 24.81 ms | 35.51 ms | 12,917 | 0 | 0 |
| GET, every client new | 64 | `immunity-edge proxy` | 26,257 | 1.51 ms | 28.13 ms | 131,412 | 0 | 0 |
| GET, every client new | 64 | `immunity-edge proxy --idle-upstream 0` | 21,580 | 1.85 ms | 22.67 ms | 108,038 | 0 | 0 |
| GET, every client new | 64 | `immunity proxy` | 3,278 | 18.09 ms | 42.28 ms | 16,484 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity-edge proxy` | 26,031 | 1.61 ms | 24.32 ms | 130,298 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity-edge proxy --idle-upstream 0` | 19,553 | 2.09 ms | 28.35 ms | 97,882 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity proxy` | 2,406 | 25.98 ms | 52.32 ms | 12,080 | 0 | 0 |

Over one connection a request through the edge's proxy takes 0.04 ms (0.07 ms with a 1 KB body), and through the Python proxy 0.24 ms (0.5 ms). With sixteen connections and more the edge passes 70,000 to 90,000 requests a second where the Python proxy passes 2,500 to 4,000: the Python proxy is one process that judges one request at a time, and it opens a connection to the application for each. The edge keeps its connections to the application. Told not to (`--idle-upstream 0`), it passes 20,000 to 30,000; the 538 answers that were not 2xx in one of those runs are this machine with no local port left for one more connection, as the note under the full table says. With a client nobody has seen behind every request, the record to write is the limit, as at the endpoint: about 26,000 a second.

## With the pre-filter in front

| Over loopback | Connections | Reused | Requests a second | Round trip |
|---|---|---|---|---|
| The edge in front of the endpoint | 1 | yes | 19,073 | 48 / 70.2 / 86.6 |
| The edge in front of the endpoint | 8 | yes | 71,347 | 104.9 / 145.9 / 166.6 |
| The edge in front of the endpoint | 32 | yes | 58,237 | 96.1 / 197.8 / 470.6 |
| The edge in front of the endpoint | 32 | no | 30,637 | 264.9 / 839.1 / 2299.7 |

`immunity-edge serve` is the edge's earlier arrangement, a [pre-filter](edge.md#the-edge-that-asks) between nginx and the Python endpoint. It refuses blocked clients, passes the requests no rule can match, and asks the Python engine about the rest. In this measurement it settled 48,860 checks itself and asked the engine about 0: every request of the benchmark's visitors is one it can settle, so this is the best case.

A check takes 0.05 ms instead of 0.18, and 32 connections get 58,200 answers a second instead of 6,500, with a round trip of 0.1 ms instead of 4.85. The load here comes from Python processes on the same machine, and they are what limits the figure: a load generator written in Rust got 160,000 answers a second out of the same edge with 8 connections (p50 0.05 ms, p99 0.08 ms) and 200,000 with 64, against 5,800 from the endpoint alone. That generator is [`benchmarks/loadgen`](../benchmarks/loadgen).

On real traffic the edge asks about more. In the conformance test's ordinary requests, which include parameter names like `&copy=` and `&region=` that the engine reads as HTML entities, and since 0.0.2 none with a parameter named like a credential or a header that comes twice, it settles 87% and asks about 13%. What it asks about is limited by the engine as before, so the share decides what the pair can carry: at 13% asked and 6,500 answers a second from the engine, at most about 50,000 requests a second.

## Under attack

| Under attack | Total | Requests a second, one thread | Bytes stored per request |
|---|---|---|---|
| A new attacking address on every request | 278.1 / 301.4 / 2575.6 | 3,142 | 2,234 |
| Twenty blocked addresses that keep sending | 30.9 / 108.5 / 145.9 | 26,236 | 446 |

The expensive request is the first attack from an address nobody has seen: an event, an incident and two client records are written, 0.28 ms and about 2.2 KB. A thousand new attacking addresses a second is 32% of what one process can do.

A blocked client that keeps sending costs almost nothing after its first thirty requests in a minute. Those are still judged and recorded in full, because the next rule is written from them ([what was changed](#what-was-changed) says how we found out that this matters).

## What was changed

The first run of this benchmark was on commit `bf5ffcc` ([`latency-before-bf5ffcc.md`](../benchmarks/results/latency-before-bf5ffcc.md)). A request cost 0.12 ms, which is small. Three other things were not:

- **Every learned rule was tried on every request.** 500 rules that each name a different route made a decision 5 times as slow.
- **Compiled regular expressions were kept in one cache of 2,048.** An engine with more patterns than that compiled every one of them again on every request: 120 ms per request with 2,000 rules of two patterns each.
- **Nothing limited how long a request waited.** With 256 threads every request took 45 ms in that run, and more with more. In front of nginx that goes on until the 6 s timeout, after which the request is forwarded unchecked. So an attacker who could keep the guard busy also got past it, and made every visitor wait.

| | Before | After |
|---|---|---|
| A request from a visitor the guard knows, p50 / p99 (µs) | 123.2 / 200.4 | 63.5 / 158.7 |
| Requests a second, one thread | 7,407 | 14,202 |
| Decision with 500 learned rules that name a route, p50 (µs) | 389.2 | 46 |
| Decision with 500 learned rules that can match anywhere, p50 (µs) | 761.4 | 377.5 |
| Decision with 2,000 learned rules that can match anywhere, p50 (µs) | 119,620 | 1,373.1 |
| Blocked addresses that keep sending: requests a second, bytes stored per request | 6,918, 1,818 | 26,236, 446 |
| authz endpoint, one connection: round trip p50 (µs) | 239.9 | 177 |
| authz endpoint, 32 reused connections: requests a second | 4,257 | 6,508 |
| authz endpoint, 32 connections, a new one per check: requests a second | 2,290 | 3,240 |
| The same 32 connections with the edge in front: requests a second | | 58,237 |

The thread rows of the two runs are not in this table: the first run gave every thread a fixed number of requests, the second lets them send for two seconds, which is the measurement that showed the mistake described below.

What changed in the code is listed in [internals.md](internals.md#the-request-path): rules are prepared once and looked up by the route they name, a decision is one transaction, a record that does not change is not written, and the engine refuses work it cannot do.

Two of the changes went wrong at first, and a measurement caught each.

Refusing a blocked client from memory meant its requests were no longer recorded, and the built-in synthesizer writes rules from exactly those requests. In the arena's lenient profile (three seeds) the defence stayed at two rules where it had grown to eight, and in the last generation 44 of 47 working attacks got through where none of 43 had. The first thirty requests a minute of a blocked client are therefore still recorded. With that, all four learning benchmarks (`learning_robustness.py`, `arena.py`, `signals.py`, `command_forms.py`) give the same numbers as before the change, figure for figure.

The limit on waiting was first a limit on the number of decisions in progress: beyond 64, a request was turned away at once. A review put 100 connections on the endpoint and found 136 of 117,352 requests judged and every attack among them passed. The threads that were turned away kept running and took the processor from the one thread that was judging. The limit is now on the time a request waits, so that a thread that will be turned away sleeps first. With the same 100 connections every request was judged and every attack refused; the table above shows where that ends.

## What this does not show

- One machine, one run, made-up traffic. No nginx and no TLS in the path; loopback is not a network. The edge's figures were taken with the load generator beside it on the same ten cores.
- macOS on Apple silicon only. Linux, where this would run, was not measured.
- The Python proxy was measured only as far as the table above goes. It is a reference implementation.
- Other Python versions and slower disks. A disk that is slow to write makes new clients and attacks more expensive and leaves known visitors alone.
- Several engine processes on one data directory. Two processes that judge the same client at the same moment can lose one of the two updates, so this is not a supported way to use more cores.
- Memory, and anything that only shows over days.

## Reproduce

```bash
PYTHONPATH=src python benchmarks/latency.py --json out.json --markdown out.md     # about four minutes
PYTHONPATH=src python benchmarks/latency.py --skip-authz                          # opens no sockets
cd edge && cargo build --release && cd ..
PYTHONPATH=src python benchmarks/latency.py --edge edge/target/release/immunity-edge
cargo build --release --manifest-path benchmarks/loadgen/Cargo.toml
PYTHONPATH=src python benchmarks/edge_engine.py --json out.json --markdown out.md  # the two endpoints under the same load
PYTHONPATH=src python benchmarks/edge_proxy.py --json out.json --markdown out.md   # the two proxies
```

To measure an earlier version, check it out in a second working copy and point `PYTHONPATH` at its `src`. The script leaves out what that version does not have.
