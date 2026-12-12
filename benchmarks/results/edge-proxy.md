| Request | Connections | Proxy | Passed a second | p50 | p99 | Answered | Not 2xx | Failed |
|---|---|---|---|---|---|---|---|---|
| GET | 1 | `immunity-edge proxy` | 22,393 | 0.04 ms | 0.06 ms | 112,188 | 0 | 0 |
| GET | 1 | `immunity-edge proxy --idle-upstream 0` | 10,031 | 0.10 ms | 0.13 ms | 50,158 | 0 | 0 |
| GET | 1 | `immunity proxy` | 4,096 | 0.24 ms | 0.30 ms | 20,494 | 0 | 0 |
| GET | 16 | `immunity-edge proxy` | 92,666 | 0.16 ms | 0.39 ms | 464,281 | 0 | 0 |
| GET | 16 | `immunity-edge proxy --idle-upstream 0` | 18,430 | 0.47 ms | 4.96 ms | 92,538 | 412 | 0 |
| GET | 16 | `immunity proxy` | 3,874 | 4.09 ms | 5.94 ms | 19,386 | 0 | 0 |
| GET | 64 | `immunity-edge proxy` | 92,857 | 0.24 ms | 11.10 ms | 465,308 | 0 | 0 |
| GET | 64 | `immunity-edge proxy --idle-upstream 0` | 706 | 83.33 ms | 261.35 ms | 3,570 | 3,221 | 0 |
| GET | 64 | `immunity proxy` | 3,889 | 16.32 ms | 26.59 ms | 19,533 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity-edge proxy` | 15,071 | 0.06 ms | 0.08 ms | 75,420 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity-edge proxy --idle-upstream 0` | 8,535 | 0.12 ms | 0.15 ms | 42,760 | 0 | 0 |
| POST, 1,024 bytes of JSON | 1 | `immunity proxy` | 2,104 | 0.48 ms | 0.51 ms | 10,539 | 0 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity-edge proxy` | 79,847 | 0.17 ms | 0.59 ms | 400,058 | 0 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity-edge proxy --idle-upstream 0` | 8,146 | 0.50 ms | 25.04 ms | 40,892 | 2,179 | 0 |
| POST, 1,024 bytes of JSON | 16 | `immunity proxy` | 2,706 | 5.82 ms | 7.84 ms | 13,563 | 0 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity-edge proxy` | 78,394 | 0.22 ms | 21.59 ms | 392,838 | 0 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity-edge proxy --idle-upstream 0` | 22,147 | 2.17 ms | 9.16 ms | 111,593 | 183 | 0 |
| POST, 1,024 bytes of JSON | 64 | `immunity proxy` | 2,881 | 22.21 ms | 24.03 ms | 14,483 | 0 | 0 |
| GET, every client new | 64 | `immunity-edge proxy` | 28,887 | 1.38 ms | 25.46 ms | 144,541 | 0 | 0 |
| GET, every client new | 64 | `immunity-edge proxy --idle-upstream 0` | 22,238 | 1.71 ms | 28.96 ms | 111,258 | 0 | 0 |
| GET, every client new | 64 | `immunity proxy` | 3,639 | 16.93 ms | 38.54 ms | 18,275 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity-edge proxy` | 26,180 | 1.52 ms | 28.77 ms | 131,220 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity-edge proxy --idle-upstream 0` | 21,087 | 1.91 ms | 27.26 ms | 105,698 | 0 | 0 |
| POST, 1,024 bytes of JSON, every client new | 64 | `immunity proxy` | 2,566 | 24.21 ms | 47.39 ms | 12,889 | 0 | 0 |

Not 2xx: 502 from the proxy where it found no port of this machine free for one more connection to the application. A run with a connection for every request is bounded by that, not by the proxy; see the head of `benchmarks/edge_proxy.py`.
