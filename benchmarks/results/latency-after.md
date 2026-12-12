Dynamic Immunity 0.0.1, Python 3.14.2, SQLite 3.53.4, Darwin arm64, 10 cores. Microseconds, as p50 / p95 / p99.

| One request | Event | Decision | Feedback | Total | Requests a second, one thread |
|---|---|---|---|---|---|
| Visitors the guard knows | 16.8 / 34.1 / 35.8 | 42.8 / 56.2 / 61.9 | 2.1 / 2.5 / 94.5 | 63.5 / 91 / 158.7 | 14,202 |
| Addresses never seen before | 16.7 / 33.5 / 35.8 | 52.3 / 62.4 / 73.3 | 2.2 / 89.2 / 99 | 74 / 162.8 / 192.8 | 10,851 |
| The rules alone, nothing recorded | 14.2 / 31.4 / 32.6 | 20.3 / 26.7 / 28.2 | 0 / 0.1 / 0.1 | 34.6 / 57.6 / 59.8 | 25,447 |

| Learned rules in force | Kind | Decision | Requests a second, one thread |
|---|---|---|---|
| 0 | name a route | 45.9 / 58.3 / 63.2 | 13,302 |
| 100 | name a route | 46.8 / 60.6 / 64.6 | 13,225 |
| 500 | name a route | 46 / 59.5 / 64.2 | 13,557 |
| 2,000 | name a route | 46.5 / 59.3 / 63.8 | 13,157 |
| 100 | can match anywhere | 113.7 / 134.8 / 141.2 | 6,960 |
| 500 | can match anywhere | 377.5 / 424 / 436.6 | 2,427 |
| 2,000 | can match anywhere | 1373.1 / 1529.9 / 1571.9 | 708 |

| Threads on one engine | Answered a second | Judged a second | Total | Not judged |
|---|---|---|---|---|
| 1 | 13,758 | 13,758 | 65.2 / 95.1 / 159.6 | 0 of 27,517 |
| 8 | 12,923 | 12,923 | 86.4 / 1592.4 / 1708.8 | 0 of 25,854 |
| 64 | 11,981 | 11,981 | 5211.1 / 5926 / 8741.4 | 0 of 24,038 |
| 256 | 10,688 | 10,680 | 22741.3 / 30129 / 40967.8 | 15 of 21,555 |
| 1,024 | 16,325 | 1,908 | 58269 / 63730.7 / 108711 | 29,669 of 33,595 |

| Under attack | Total | Requests a second, one thread | Bytes stored per request |
|---|---|---|---|
| A new attacking address on every request | 278.1 / 301.4 / 2575.6 | 3,142 | 2,234 |
| Twenty blocked addresses that keep sending | 30.9 / 108.5 / 145.9 | 26,236 | 446 |

| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |
|---|---|---|---|---|---|
| The authz endpoint | 1 | yes | 5,444 | 177 / 210.5 / 281 | 0 |
| The authz endpoint | 8 | yes | 6,553 | 1168.2 / 2273 / 2443.4 | 0 |
| The authz endpoint | 32 | yes | 6,508 | 4847 / 5155.6 / 7067.2 | 0 |
| The authz endpoint | 8 | no | 3,316 | 2248 / 2783.2 / 5935.8 | 0 |
| The authz endpoint | 32 | no | 3,240 | 9273.4 / 12329.5 / 14544.2 | 0 |
| The same HTTP server, no engine | 1 | yes | 11,028 | 88.5 / 100.9 / 114.2 | 0 |
| The same HTTP server, no engine | 8 | yes | 21,834 | 335.5 / 691.2 / 1026 | 0 |
| The same HTTP server, no engine | 32 | yes | 22,250 | 760.5 / 3000.5 / 4782.4 | 0 |

With the edge in front: it settled 48,860 checks itself and asked the engine about 0.

| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |
|---|---|---|---|---|---|
| The edge in front of the endpoint | 1 | yes | 19,073 | 48 / 70.2 / 86.6 | 0 |
| The edge in front of the endpoint | 8 | yes | 71,347 | 104.9 / 145.9 / 166.6 | 0 |
| The edge in front of the endpoint | 32 | yes | 58,237 | 96.1 / 197.8 / 470.6 | 0 |
| The edge in front of the endpoint | 32 | no | 30,637 | 264.9 / 839.1 / 2299.7 | 0 |
