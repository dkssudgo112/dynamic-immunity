# Whose records an answer holds

`GET /orders/show?id=4` looks the same whether order 4 is the client's own or somebody else's. No rule about requests can tell them apart, however well it is written. The answers can. Both proxies can read them and withhold the records of others, without access to the source.

## How it works

1. **Learning.** For every signed-in client the proxy notes which value each field of a JSON answer had, by page. In ordinary work alice always gets `"office": "north"` and chen always gets `"office": "south"`.
2. **Naming the owner.** A field names the owner of a page's records if at least three clients got one value each in 80% of the answers, not all of them the same, and at least one question asked in the same words got different people different values. The last condition separates `office` from fields such as `state`, whose value goes by what was asked. Where an application has no such question, habit counts as well: at least ten different questions that did not name the value, by at least three clients, and at least 95% of them got each client the same value as always. Names that rarely mean an owner need twice as many.
3. **Judging.** An answer that carries the value of other people is withheld from a client whose own value is another. How the request was spelled makes no difference.
4. **New clients.** When a client without a history gets such an answer, the proxy asks the application one question in that client's name, one that several others asked in the same words and that got each of them their own value. The answer tells where the client belongs and is shown to nobody. An answer without any value, where everybody else finds their own, means that the client belongs to none of them.
5. **Trying a question.** People may always name their office, as in `/list?office=north`. Then the proxy tries the question without that part, once for each of a few regulars and right after one of their own requests. If it gets every one of them their own office, it can introduce new clients from then on.

## Records that only have a number

`{"id": 4, "patient": "Sven Holt"}` names a record and not its owner. The proxy can learn whose number 4 is from a question that everybody asks in the same words. `/cases/list` got alice and bora the cases 1 to 4, and chen and dana 5 to 8. So the numbers go by who asks. From then on nobody from another office gets case 4 from any page under `/cases`, and an administrator does.

- In at least two offices several people have to have got the same numbers. A question such as `/tickets/latest`, which gets everybody another number, shows nothing.
- What people choose to look at shows nothing either. If alice always asks `/bikes/list?harbour=north`, the bikes of the south may be open to her all the same.
- If a page such as `/cases/search` ordinarily shows people the numbers of others, nothing is made of the numbers under `/cases`.
- A field counts as a number if a word of its name is `id`, `no`, `number`, `ref`, `key`, `uuid` or the like, up to 50 different ones in an answer.

## Pages for administrators

Most applications tell a signed-in client its role somewhere, for example in the answer to `/me`. The proxy uses that the same way as an owner: it knows the role of regulars from their answers and asks the application about a new client. A client whose role is known and is not `admin`, `administrator`, `superuser` or the like is kept out of the following. An administrator who is new here passes at once.

| What | Example | When |
|---|---|---|
| A page for administrators | `GET /admin/memo` answers everybody although it should not | Its path has a word such as `admin` or `backoffice`, and the application ordinarily serves it to nobody else. A page that the staff uses is open to the staff whatever its name, and closed to strangers |
| An answer that others were refused | The staff gets 403, a guest gets the page | The application turned at least two others like the client away there and served none |
| An answer that says whom it is for | `"audience": "admin"`, or a field called `admin_note` | Nobody else ordinarily gets it there |
| A value that only administrators get | A list of notices holds one more with `"audience": "admin"` | Administrators got it and at least two others did not, from a question in the same words |

A header that says who the client is, such as `X-Role: admin`, is refused for everybody if no ordinary client sends it. If a gateway in front adds such a header to every request, the proxy learns that it is ordinary here. It starts to judge headers after 30 ordinary answers.

A stranger was not here on an earlier day and belongs to no office of those who were. An application may never say who is an administrator. Then only strangers are kept out of pages and answers that are for administrators by their name or by their own words. Where nothing shows who belongs together, every new client is one, a new administrator included, until the next day.

Not covered: a page for administrators whose name does not say so, whose answer does not either, and that nobody ordinarily uses.

## Limits of a regular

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

Start with `observe` for a few ordinary days. `immunity owners` lists the pages and fields that name an owner. Then set `enforce` and restart the proxy. Every crossing puts the page on the list of [weak spots](defender.md#weak-spots), so a repair of the code can be drafted for it.

## What to know before turning it on

- Only `immunity proxy` reads answers, in Python and as `immunity-edge proxy`. Both keep what they learned in the same tables and go on where the other stopped. nginx `authz`, `immunity-edge check` and the WSGI and ASGI adapters do not see answers.
- The proxy asks the application questions of its own, with the credentials of the client at hand: one to introduce a new client, and one for each regular and question that it tries. They are `GET` requests to pages that people use, and nobody sees the answers.
- Only answers with status 200 and a JSON content type of up to 256 KiB are read. To be able to read them, the proxy asks the application for uncompressed, complete answers. Until such an answer is complete, none of it is passed on.
- A page whose answers name neither the owner nor the record cannot be judged, nor one about a kind of record that no list shows to each office its own. Neither can a client without an `Authorization`, `Cookie` or `X-API-Key` header.
- A page may be open to everybody without anybody having looked at the records of others while the proxy learned. It is then taken for one that shows each office its own, and people of another office are refused there.
- Known problem: "a value that only administrators get" is compared without regard to offices. If the only administrators belong to the south, a record of the south can be taken for one that is for administrators.
- In the [third study](autonomy.ko.md) (Korean) such cases cost 1.7% of the requests of new people and 1.1% of those of visitors on services that a model wrote. That is why `observe` comes first.
- A request that changes something has already done so when its answer is withheld.
- An administrator who is new to the guard belongs to one office at first when it comes to records, so records of others are withheld from that person until the history says otherwise. Use `observe` while such a person starts.
- Values and clients are kept as keyed digests for 30 days, answers are not kept. The questions used to introduce new clients are kept as they were sent.

What it adds on services that nobody attacked before is measured in [docs/experience.ko.md](experience.ko.md) (Korean). To check ownership against the application's own records, connect [object access](object-access.md).
