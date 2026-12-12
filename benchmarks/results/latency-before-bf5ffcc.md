Dynamic Immunity 0.0.1, Python 3.14.2, SQLite 3.53.4, Darwin arm64, 10 cores. Microseconds, as p50 / p95 / p99.

| One request | Event | Decision | Feedback | Total | Requests a second, one thread |
|---|---|---|---|---|---|
| Visitors the guard knows | 17.5 / 34.7 / 37 | 74.5 / 85.6 / 90.5 | 28.7 / 32.6 / 95 | 123.2 / 153.5 / 200.4 | 7,407 |
| Addresses never seen before | 17.4 / 34.6 / 36.7 | 76 / 88 / 97.7 | 28.9 / 90.8 / 101.8 | 126 / 188.5 / 219.3 | 6,897 |
| The rules alone, nothing recorded | 14 / 31.4 / 32.5 | 35.2 / 41.8 / 43.8 | 0 / 0.1 / 0.1 | 49.6 / 72.9 / 75.2 | 18,592 |

| Learned rules in force | Kind | Decision | Requests a second, one thread |
|---|---|---|---|
| 0 | name a route | 76.4 / 86.5 / 90.4 | 7,280 |
| 100 | name a route | 140 / 152.3 / 157 | 4,890 |
| 500 | name a route | 389.2 / 403.2 / 415.8 | 2,214 |
| 2,000 | name a route | 1331.5 / 1369.1 / 1383 | 716 |
| 100 | can match anywhere | 215.1 / 240 / 287.8 | 3,539 |
| 500 | can match anywhere | 761.4 / 808.5 / 822.5 | 1,204 |
| 2,000 | can match anywhere | 119620 / 122111 / 140600 | 8 |

| Threads on one engine | Requests a second | Total | Not judged |
|---|---|---|---|
| 1 | 7,265 | 126.9 / 155 / 197.7 | 0 of 20,000 |
| 8 | 6,035 | 1269.9 / 1562.8 / 3036.2 | 0 of 20,000 |
| 32 | 5,991 | 5150.2 / 7367 / 7689.6 | 0 of 20,000 |
| 64 | 5,979 | 10257.5 / 12692.9 / 13077.4 | 0 of 19,968 |
| 256 | 5,601 | 45408.3 / 46812 / 62733.8 | 0 of 19,968 |

| Under attack | Total | Requests a second, one thread | Bytes stored per request |
|---|---|---|---|
| A new attacking address on every request | 308.2 / 335.7 / 2537.5 | 2,883 | 2,229 |
| Twenty blocked addresses that keep sending | 119.2 / 134.3 / 212.4 | 6,918 | 1,818 |

| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |
|---|---|---|---|---|---|
| The authz endpoint | 1 | yes | 3,945 | 239.9 / 281 / 332.5 | 0 |
| The authz endpoint | 8 | yes | 4,255 | 1813.8 / 2029.6 / 4411.3 | 0 |
| The authz endpoint | 32 | yes | 4,257 | 7315.4 / 9679.1 / 10116.7 | 0 |
| The authz endpoint | 8 | no | 2,410 | 3062.2 / 4289.1 / 6738.6 | 0 |
| The authz endpoint | 32 | no | 2,290 | 12922.5 / 17886.7 / 28913.3 | 0 |
| The same HTTP server, no engine | 1 | yes | 10,738 | 91.5 / 102.4 / 110.2 | 0 |
| The same HTTP server, no engine | 8 | yes | 22,664 | 338.4 / 602.6 / 841.9 | 0 |
| The same HTTP server, no engine | 32 | yes | 22,367 | 804.7 / 3296.2 / 4941.4 | 0 |
