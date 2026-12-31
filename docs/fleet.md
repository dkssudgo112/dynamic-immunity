# Several machines, one defence

For consent-based sharing of supplemental alert suggestions without ordinary Fleet log or policy exchange, use the separate [knowledge channel](knowledge.md#exchange-and-withdrawal) with dedicated credentials.

A fleet is several machines of **one service**. To let one service learn from attacks on another, use [experience from other services](defender.md#experience-from-other-services). It uses the same signed exchange with a secret of its own.

One installation is one machine: an engine, its store, the AI defender. A site that runs on several machines behind a load balancer needs three things to hold across them. A client blocked on one machine should be blocked on all. A rule should be written once, from the attacks all of them saw. And the defender should see an attack wherever it arrived.

`immunity fleet` does that. Every machine keeps judging by itself, from its own store, with nothing on the network between a request and its answer. What the machines share travels beside the traffic, a few seconds behind it.

```
node A ──┐                      verdicts about clients     every machine -> every machine
node B ──┼──  hub (defender)    rules                      hub -> nodes
node C ──┘                      evidence and counts        nodes -> hub
```

## Setting it up

Choose one machine as the hub. It is the one that runs the defender (`immunity defender run`); it may serve traffic as well. Give every machine the same secret, at least 32 characters, in the environment or in `config.json`:

```bash
export IMMUNITY_FLEET_TOKEN="$(openssl rand -hex 32)"     # the same value on every machine
```

```bash
# on the hub
immunity fleet serve --listen 0.0.0.0:9292 --certfile hub.pem --keyfile hub.key

# on every other machine
immunity fleet join https://hub.internal:9292 --cafile ca.pem
```

A node calls the hub, never the other way round, so only the hub needs an address the others can reach. `immunity fleet status` on any machine shows what it has sent and taken.

Run the defender on the hub only. A node holds a copy of the hub's rules and does not write its own; a defender on a node would work from one machine's share of the evidence. If one runs there all the same, it leaves incidents, patrols and the source code to the hub for as long as a defender with a model works there. After five minutes without a sign of the hub it works by itself again.

Each machine has a name, which it puts on what it sends: its host name, or `"fleet": {"node": "..."}` in `config.json`. Two machines must not share one.

## What is shared

**Verdicts.** When a machine blocks, quarantines or releases a client, by itself or because the defender or an operator said so, the others do the same within two exchanges (ten seconds with the default interval). A block arrives with the time it has left. A machine that joins later is told who is blocked now. What a machine did because the fleet told it to is recorded with `by: fleet` and is not sent on, so a verdict does not travel in circles.

**Rules.** The hub's active and observing learned rules are copied to every node whenever they change, with their state and scope, under the same ids. A rule the hub retires is retired on the nodes. A node checks that a rule is well formed before taking it (the same check that every rule passes when it is loaded), and leaves alone the rules that are its own: rules in its `rules/` directory, and learned rules it had before it joined.

**Evidence.** A node sends what it recorded: requests that were flagged, the incidents they belong to, its sample of normal traffic, and for each of the hub's rules how often it matched there and which clients in good standing disputed it. On the hub this becomes what it would be had the hub seen the traffic itself: the defender investigates incidents from every machine, a rule is checked against what is normal on every machine, and two clients in good standing disputing a rule on two different machines narrow it just as two on one machine would.

Not shared: the history of clients that nothing is held against (how long an address has been visiting is known per machine), and the configuration. Give every machine the same `config.json` apart from the node name.

## What the exchange looks like

One request and its answer, every `fleet.interval_seconds` (5):

```
POST /fleet/sync
X-Immunity-Node: a
X-Immunity-Time: 1797009031.2
X-Immunity-Signature: HMAC-SHA256(secret, time + "\n" + node + "\n" + body)

{"node": "a", "seq": 17,
 "have": {"verdicts": 120, "rules": 1797009031.2},
 "push": {"verdicts": [...], "events": [...], "incidents": [...], "samples": [...], "counts": {...}}}
```

```
{"ok": true, "seq": 17,
 "verdicts": {"serial": 134, "items": [...]},
 "rules": {"version": ..., "antibodies": [...]}}        # null when the node's rules are current
```

A node keeps a batch until the hub has acknowledged it, and sends the same batch again after a failure. Batches are numbered per node and the hub takes each number in once, so a count is never added twice. An event is sent once it is five seconds old, so that the outcome of the request is in it; an incident is not sent before its events.

The hub answers only a request that is signed with the secret and whose time is within `fleet.max_clock_skew_seconds` (300) of its own. Keep the machines' clocks in step.

## What to know before relying on it

- **The secret is the fleet.** Whoever holds it can tell every machine to block an address and can hand the hub invented evidence. Treat it as you treat a deploy key. There is one secret for all machines, not one per node.
- **Use TLS or a private network.** The signature stops a request from being forged or changed; it does not hide it. What a node sends contains recorded requests (with credentials in headers already replaced by digests, as in the store).
- **The hub is one machine.** While it is away the nodes keep judging with the rules and verdicts they have, keep what they recorded, and send it when the hub is back. Nothing new is learned and no verdict travels in the meantime. There is no second hub to take over.
- **A few seconds.** A client blocked on one machine can still reach another for up to two intervals. A load balancer that keeps a client on one machine makes this matter less.
- **Tested with three machines in one process and with two processes on one machine.** Not yet with machines apart, a real network between them, or more than a handful of nodes.
