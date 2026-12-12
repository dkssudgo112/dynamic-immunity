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
