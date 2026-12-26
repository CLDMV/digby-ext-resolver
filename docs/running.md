# When the resolver runs

One set of all the parts is made (`src/lib/graph.mjs`), and `src/lib/resolver.mjs` says which set is in use. Nothing is sent in the running service yet: there is no way to send a packet, so the resolver says "network" and every question is `unready`.

## What it needs

A set is made as soon as all of these are there, in whatever order they come. While one is missing there is no set, nothing is sent, every question is `unready`, and `status` names the first that is missing.

| Missing | Meaning |
|---|---|
| `stopped` | the resolver was stopped |
| `network` | there is no way to send |
| `listeners` | the server hasn't said what it listens on |
| `addresses` | the machine's addresses were never read; once they were, the last good list stays |
| `policy` | there is no policy that can be used. The defaults are never put in place of a policy that can't be used: the root would be asked the names meant for a forwarder |

A list of forwarders that can't be used, for one because an address in it has become Digby's own, leaves the set standing but every question `unready` (`forward`). Nothing goes to the root or to a forwarder then. A missing or damaged list of private ranges leaves the resolver running with the ranges that always count.

## What a change does

A new policy, other private ranges or another network of the machine make a whole new set; none is changed in place. Its memory is empty, so the first name below each top-level domain takes a few questions again. Questions that run finish with the old set, for at most 10 seconds, after which it is stopped; a second change stops an older set at once. A change that changes nothing does nothing, and a new address inside the same networks, or new listeners, only tell the running sets which addresses are Digby's own. `flush` makes a new set too; the time learnt from the root's signatures and what is stored about it stay. So do the results of a forwarder's test, for their ten minutes.

Stopping ends everything at once: running questions get `unready`, nothing is sent any more and the memory is gone. A later start makes a new set.

## A second set while the forwarders are down

While every forwarder is down and Digby may look names up itself, a second set that walks from the root stands beside the first, with a memory and entries of its own, so nothing learnt one way is used the other way. The first goes on checking the forwarders. When one is back the second gets no new question and is stopped when its questions have ended, after 10 seconds at the latest. A new policy, `flush`, another network and a jump of Digby's time make both anew, so during an outage it takes some 10 seconds again until names resolve.

## How a set starts

A resolver that walks from the root asks for the root's servers and tries the address families, then fetches the root's keys. With forwarders nothing is asked of the root, no family is tried, the keys come from the forwarders, and each forwarder is asked a made-up name once, so one that asks Digby back is known before the first question would go round in a circle. No question waits for that. With checking off the keys aren't fetched.

A stored value that isn't read within 2 seconds counts as not there.

## What the policy sets

`mode`, `forward.to`, `validation`, `minimise`, `ipv6`, `timeout` (the longest wait for one server), `reachable` (addresses at which Digby is reached from outside), `limit.total` (the most questions out at once) and `limit.memory` (of which one eighth holds proofs that names don't exist).

With `ipv6` off nothing is sent to an IPv6 address, Digby's own questions included: the look at the address families, the root's servers and keys, and the test names for forwarders. `timeout` counts for clients' questions and everything asked on their behalf. Digby's own questions keep their own waits, 1.5 seconds at most for one try over UDP.
