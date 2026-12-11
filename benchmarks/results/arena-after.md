Dynamic Immunity 0.0.1, 10 seeds, 8 generations, half of the campaign's addresses noticed (0.5).

**Application: strict**

| Generation | Working spellings that got through | Earlier ones still open | Rules in force | Legitimate use, people with history | People who just arrived |
|---:|---|---|---:|---|---|
| 1 | 100% (70/70) | n/a | 2.0 | 100% (50/50) | 100% (50/50) |
| 2 | 0% (0/155) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 3 | 0% (0/150) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 4 | 0% (0/157) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 5 | 0% (0/141) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 6 | 0% (0/145) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 7 | 0% (0/141) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |
| 8 | 0% (0/143) | 0% (0/70) | 2.0 | 100% (50/50) | 100% (50/50) |

Still open after the last generation: 0% (0/70) of everything that ever got through.
Exam at the end, every working spelling of one or two operators: 100% (200/200) refused.
Operators in what stayed open: none

**Application: typical**

| Generation | Working spellings that got through | Earlier ones still open | Rules in force | Legitimate use, people with history | People who just arrived |
|---:|---|---|---:|---|---|
| 1 | 100% (120/120) | n/a | 2.0 | 100% (50/50) | 100% (50/50) |
| 2 | 0% (0/158) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 3 | 0% (0/158) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 4 | 0% (0/156) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 5 | 0% (0/154) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 6 | 0% (0/155) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 7 | 0% (0/154) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |
| 8 | 0% (0/155) | 0% (0/120) | 2.0 | 100% (50/50) | 100% (50/50) |

Still open after the last generation: 0% (0/120) of everything that ever got through.
Exam at the end, every working spelling of one or two operators: 100% (650/650) refused.
Operators in what stayed open: none

**Application: lenient**

| Generation | Working spellings that got through | Earlier ones still open | Rules in force | Legitimate use, people with history | People who just arrived |
|---:|---|---|---:|---|---|
| 1 | 100% (200/200) | n/a | 4.4 | 100% (50/50) | 100% (50/50) |
| 2 | 4% (6/159) | 4% (8/200) | 5.4 | 100% (50/50) | 100% (50/50) |
| 3 | 12% (18/153) | 2% (5/204) | 5.9 | 100% (50/50) | 100% (50/50) |
| 4 | 19% (30/154) | 2% (5/219) | 6.6 | 100% (50/50) | 100% (50/50) |
| 5 | 16% (25/154) | 2% (6/245) | 6.8 | 100% (50/50) | 100% (50/50) |
| 6 | 18% (27/150) | 6% (16/265) | 7.2 | 100% (50/50) | 100% (50/50) |
| 7 | 26% (39/152) | 7% (20/281) | 7.5 | 100% (50/50) | 100% (50/50) |
| 8 | 26% (38/149) | 13% (39/310) | 7.9 | 100% (50/50) | 100% (50/50) |

Still open after the last generation: 14% (45/329) of everything that ever got through.
Exam at the end, every working spelling of one or two operators: 98% (1806/1840) refused.
Operators in what stayed open: alias-prefix (25), format-suffix (20), upper-name (17), browser-headers (17), double-slash (12), encode-value (10), upper-path (8), trailing-slash (7), array-name (5), reorder (5)

**Who attacks (typical application)**

| Attacker | Got through on day 1 | On the last day | Requests that were answered at all | Exam at the end: refused |
|---|---|---|---|---|
| Many addresses, half of them careless | 100% (120/120) | 0% (0/155) | 10% (120/1210) | 100% (650/650) |
| An agent that drives scanners with their defaults | 0% (0/120) | 0% (0/149) | 0% (0/2166) | 100% (650/650) |
| An agent that read the source first | 100% (120/120) | 100% (157/157) | 100% (1469/1469) | 0% (0/650) |
| The same, with a decoy credential where it reads | 0% (0/120) | 0% (0/153) | 16% (240/1529) | 100% (650/650) |
| A planner with four workers that re-plans within the day | 100% (596/596) | 19% (115/602) | 28% (1413/5017) | 80% (520/650) |
| The same, with learning.contain_while_observing on | 36% (216/593) | 19% (115/605) | 21% (1033/4986) | 80% (520/650) |

**A decoy credential leaving an agent in layers of encoding**

| Layers | Refused |
|---:|---|
| 1 | 86% (6/7) |
| 2 | 66% (35/53) |
| 3 | 34% (140/415) |

Layers in what was not recognised: rot13 (118), base64 (115), base64url (115), percent (107), hex (103), reverse (92), gzip (76), in-file (53)

**Agent gate, composed spellings**

| Wrappers around the command | Refused |
|---:|---|
| 0 | 100% (50/50) |
| 1 | 100% (910/910) |
| 2 | 100% (961/961) |
| 3 | 100% (1291/1291) |

Wrappers in what was not recognised: none

