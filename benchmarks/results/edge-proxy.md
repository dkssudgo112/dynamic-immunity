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

Not 2xx: 502 from the proxy where it found no port of this machine free for one more connection to the application. A run with a connection for every request is bounded by that, not by the proxy; see the head of `benchmarks/edge_proxy.py`.
