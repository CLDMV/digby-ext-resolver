# The resolver's memory

The resolver is meant to keep what it needs to find and check the next answer: which servers hold a zone, their addresses, keys, and short notes about what failed. It keeps no answers for clients. Those are the business of the DNS engine's cache.

So far this is the memory itself (`src/lib/store.mjs` and `src/lib/origin.mjs`). Nothing in the resolver fills it yet.

## What is kept, and for how long

The time comes from the record's own TTL, held between the limits below.

| What | At least | At most |
|---|---|---|
| the servers of a zone | 1 minute | 1 day |
| the delegation signer (DS) of a zone, or the proof that it has none | | 1 day |
| the addresses of a name server | 1 minute | 1 day, or 1 hour when it has none |
| the checked keys of a zone | | 1 day |
| that there is no zone cut at a name | | 1 hour |
| that a zone's keys failed the check | | 5 minutes |
| that a server doesn't answer for a zone it should | | 1 minute |
| that asking a zone failed | | 5 minutes |
| how a server behaves (timings and the like) | | 15 minutes, starting again at each use |

The root's servers and keys are kept beside all this and are never pushed out.

## Two sides

Clients inside your network and clients outside each have a memory of their own. Nothing learnt for one side is read on the other, and neither side can push the other's entries out. The outside gets a quarter of the size, the inside the rest.

Within a side, each entry records where it was learnt: from the public DNS, or from the servers of one route. It is used only for a question that may use that source. Anything that depends on one of your own servers in any other way isn't kept.

## When it is full

The entries that haven't been used for the longest go first. The servers, DS and keys of the root and of top-level names such as `com.` go only when nothing else is left.

## Restart

The memory lives only in the running process. A restart empties it, and nothing of it is written to disk.
