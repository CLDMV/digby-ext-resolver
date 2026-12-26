# The resolver's memory

The resolver is meant to keep what it needs to find and check the next answer: which servers hold a zone, their addresses, keys, and short notes about what failed. It keeps no answers for clients. Those are the business of the DNS engine's cache.

So far this is the memory itself (`src/lib/store.mjs` and `src/lib/origin.mjs`). Nothing in the resolver fills it yet.

## What is kept, and for how long

For what comes from DNS records the time is their own TTL, held between the limits below. Notes about failures and servers have no TTL; for them the resolver chooses a time up to the limit.

| What | At least | At most |
|---|---|---|
| the servers of a zone | 1 minute | 1 day |
| the delegation signer (DS) of a zone, or the proof that it has none | | 1 day |
| the addresses of a name server | 1 minute | 1 day, or 1 hour when it has none |
| the checked keys of a zone | | 1 day |
| that there is no zone cut at a name | | 1 hour |
| that a zone's keys failed the check | | 5 minutes |
| that a server doesn't answer for a zone it should | | 1 minute |
| that asking a zone failed | | 2 minutes |
| how a server behaves (timings and the like) | | 15 minutes, starting again at each use |

The root's servers and keys are kept once, beside all this and for both sides below, and are never pushed out.

## Two sides

Clients inside your network and clients outside each have a memory of their own. Apart from the root's servers and keys, nothing in one is read on the other side, and neither side can push the other's entries out. The outside gets a quarter of the size, the inside the rest.

Within a side, each entry records where it was learnt: from the public DNS, or from the servers of one route. It is used only for a question that may use that source. Anything that depends on one of your own servers in any other way isn't kept.

## When it is full

The entries that haven't been used for the longest go first. The servers, DS and keys of the root and of top-level names such as `com.` go last, as long as they take no more than half of that side.

## Proofs that a name doesn't exist

A signed zone that uses NSEC records says which names lie between two names that it holds, and that says more than the question asked for. The resolver keeps those records after they have passed the check, and answers a later question for a name in the same gap without asking anybody: that the name doesn't exist, or that it has no records of that type. The code is `src/lib/proof.mjs`; like the rest of the memory, nothing in the running service uses it yet.

What is kept: the NSEC records, the zone's SOA and their signatures, at most 64 records for each zone. A record that was learnt last is never the one that goes; of the others, those that end first go. When two records say different things, the one whose signature began later stays.

What is never kept: anything from NSEC3 zones; records that a wildcard made, or that a server made up for one question; anything learnt or asked by way of the route of one of your own servers; and anything from a question that asked for no check, or from an isolated lookup. A proof is never used for a name that is yours or hidden, because the resolver looks at that first. It is used only for the whole name that is asked, once at each zone on the way down. With forwarders that take every name there are no zones on the way down, so only the proofs of the root are used. With validation set to permissive proofs are kept and none is used: a forwarder's own name, like `nas.lan.`, must still be answered though the root's proof says it doesn't exist.

How long: the shortest of the record's own time, the SOA's time, the time the SOA gives for a name that doesn't exist, the end of the signature, and 3 hours. Asking doesn't make it longer.

The proofs have a size of their own, an eighth of the whole memory, so that they can't push out the servers and keys. The two sides are separate here too.

When they go: a zone's proofs go when its keys are thrown away. They have to go as well when the whole memory is emptied or part of it is cleared: whatever does that has to call `flush()` or `clear()` on the proofs too, and `resize()` when the size changes. Nothing calls those yet.

## Restart

The memory lives only in the running process. A restart empties it, and nothing of it is written to disk.
