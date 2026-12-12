Dynamic Immunity 0.0.2, Python 3.14.2, SQLite 3.53.4, Darwin arm64, 10 cores. Microseconds, as p50 / p95 / p99.

| One request | Event | Decision | Feedback | Total | Requests a second, one thread |
|---|---|---|---|---|---|
| Visitors the guard knows | 19.8 / 47.1 / 53.6 | 45.3 / 60.6 / 83 | 2.3 / 2.7 / 99.1 | 69.7 / 111.8 / 187.9 | 12,364 |
| Addresses never seen before | 20.6 / 49 / 62 | 56.9 / 73.7 / 146.5 | 2.4 / 97.5 / 122.3 | 83.1 / 189.7 / 284.8 | 9,531 |
| The rules alone, nothing recorded | 16.8 / 44.5 / 47 | 20.9 / 27.8 / 29.6 | 0 / 0.1 / 0.1 | 37.8 / 72.1 / 76 | 22,010 |

| Learned rules in force | Kind | Decision | Requests a second, one thread |
|---|---|---|---|
| 0 | name a route | 48.6 / 63.5 / 75.3 | 11,921 |
| 100 | name a route | 52.2 / 75.8 / 194.3 | 10,482 |
| 500 | name a route | 49.2 / 64.4 / 72.3 | 11,424 |
| 2,000 | name a route | 50.7 / 65.2 / 87.3 | 10,911 |
| 100 | can match anywhere | 119 / 141.8 / 354 | 6,047 |
| 500 | can match anywhere | 395.2 / 455.3 / 830.6 | 2,192 |
| 2,000 | can match anywhere | 1426.4 / 1689.1 / 2777.8 | 652 |

| Threads on one engine | Answered a second | Judged a second | Total | Not judged |
|---|---|---|---|---|
| 1 | 12,243 | 12,243 | 70.6 / 110.1 / 169.8 | 0 of 24,487 |
| 8 | 10,638 | 10,638 | 776 / 1543.6 / 2041.1 | 0 of 21,282 |
| 64 | 10,768 | 10,768 | 5720.4 / 6710.2 / 12138.8 | 0 of 21,591 |
| 256 | 9,460 | 9,417 | 25397.1 / 33316.7 / 47263.9 | 87 of 19,084 |
| 1,024 | 14,304 | 150 | 60175.2 / 92244.2 / 140978 | 29,160 of 29,468 |

| Under attack | Total | Requests a second, one thread | Bytes stored per request |
|---|---|---|---|
| A new attacking address on every request | 298.5 / 330.4 / 2798.3 | 2,897 | 2,234 |
| Twenty blocked addresses that keep sending | 38.5 / 123.2 / 162.2 | 22,025 | 445 |

| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |
|---|---|---|---|---|---|
| The authz endpoint | 1 | yes | 5,259 | 182.2 / 227.5 / 288.4 | 0 |
| The authz endpoint | 8 | yes | 6,252 | 1216 / 2389.6 / 2593.5 | 0 |
| The authz endpoint | 32 | yes | 6,195 | 5080.9 / 5474.2 / 7193.2 | 0 |
| The authz endpoint | 8 | no | 3,143 | 2396.8 / 2955.9 / 5937.3 | 0 |
| The authz endpoint | 32 | no | 2,982 | 10143.4 / 13362.3 / 14292.2 | 0 |
| The same HTTP server, no engine | 1 | yes | 10,537 | 90.5 / 102.2 / 107.8 | 0 |
| The same HTTP server, no engine | 8 | yes | 23,485 | 312.4 / 640.3 / 979 | 0 |
| The same HTTP server, no engine | 32 | yes | 23,272 | 778.2 / 3116.2 / 4905.5 | 0 |
