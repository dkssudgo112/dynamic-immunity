# Whose records an answer holds

`GET /orders/show?id=4` looks the same whether order 4 is the client's own or somebody else's. No rule about requests can tell them apart, however well it is written. The answers can. The Python proxy can read them and withhold the records of others, without access to the source.

## How it works

1. **Learning.** For every signed-in client the proxy notes which value each field of a JSON answer had, by page. In ordinary work alice always gets `"office": "north"` and chen always gets `"office": "south"`.
2. **Naming the owner.** A field names the owner of a page's records if at least three clients got one value each in 80% of the answers, not all of them the same, and at least one question asked in the same words got different people different values. The last condition separates `office` from fields such as `state`, whose value goes by what was asked.
3. **Judging.** An answer that carries the value of other people is withheld from a client whose own value is another. How the request was spelled makes no difference.
4. **New clients.** When a client without a history gets such an answer, the proxy asks the application one question in that client's name, one that several others asked in the same words and that got each of them their own value. The answer tells where the client belongs and is shown to nobody.

People who get records of several owners in more than 30% of their answers on a page, such as administrators, are left alone there. A page where everybody looks at everybody's records is not judged.

## Turning it on

```json
{"server": {"owners": {"mode": "observe"}}}
```

| Mode | Behavior |
|---|---|
| `off` | Default. No answer is read |
| `observe` | Learn, and report an answer with somebody else's records. It is passed on |
| `enforce` | Withhold such an answer with status 403 |

Start with `observe` for a few ordinary days. `immunity owners` lists the pages and fields that were learned. Then set `enforce` and restart the proxy. Every crossing puts the page on the list of [weak spots](defender.md#weak-spots), so a repair of the code can be drafted for it.

## What to know before turning it on

- Only `immunity proxy` reads answers. The Rust edge, nginx `authz` and the WSGI and ASGI adapters do not.
- Only answers with status 200 and a JSON content type of up to 256 KiB are read. To be able to read them, the proxy asks the application for uncompressed, complete answers. Until such an answer is complete, none of it is passed on.
- A page whose answers do not name the owner cannot be judged. Neither can a client without an `Authorization`, `Cookie` or `X-API-Key` header.
- A request that changes something has already done so when its answer is withheld.
- An administrator who is new to the guard belongs to one office at first, so records of others are withheld from him until his history says otherwise. Use `observe` while such a person starts.
- Values and clients are kept as keyed digests for 30 days, answers are not kept. The questions used to introduce new clients are kept as they were sent.

What it adds on services that nobody attacked before is measured in [docs/experience.ko.md](experience.ko.md) (Korean). To check ownership against the application's own records, connect [object access](object-access.md).
