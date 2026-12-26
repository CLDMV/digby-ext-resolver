# What the resolver answers

The DNS engine is meant to hand the resolver a question it has no answer of its own for, and to get back one finished answer. This page says what is in that answer, how a chain of aliases is followed and where it ends, and what each failure means.

This is the answering itself (`src/lib/answer.mjs`). With checking on, an answer that the signatures prove is marked as checked. How the parts are started and what a changed setting does is in [running](running.md). The engine doesn't call the resolver yet, and nothing is sent in the running service.

## What an answer holds

- A response code: the name exists (`NOERROR`), or it doesn't (`NXDOMAIN`).
- The records: the aliases in order from the name that was asked, then the records at the name where the chain ends. Each record appears once, and all records of one set have the lowest TTL among them.
- For a name that has no such records, the zone's SOA, which says how long that may be remembered.
- DNSSEC records only for a client that asked for them, or when they are the type that was asked for.

For a signed zone, the resolver may also answer that a name doesn't exist, or has no records of a type, from proofs it has kept (see [the memory](memory.md#proofs-that-a-name-doesnt-exist)). Such an answer is marked as checked and nobody is asked for it; nothing uses this in the running service yet.

## How a chain is followed

A name can be an alias of another (`CNAME`), and a whole branch of the tree can be moved elsewhere (`DNAME`). The resolver follows these until it reaches a name that has what was asked, or doesn't.

A name server is believed only about its own zone. A reply may carry records for other names; those outside the zone of the server that sent it are dropped, and the name is asked about where it belongs. Where a reply contradicts itself about the name that was asked, it is set aside and another server is asked: two different aliases at that name, two different `DNAME`s above it, or a `CNAME` that doesn't agree with the `DNAME` above it. Where it contradicts itself about a name further down the chain, that name is asked about by itself. A reply with more than 2,048 records is set aside too.

Below a `DNAME` nothing exists. If a reply has records there all the same, they are ignored and the `DNAME` is followed.

A question for the `CNAME` itself, or for all records of a name (`ANY`), is answered from that name alone. Nothing is followed.

## Where a chain ends

- At a name that has records of the type asked, or that has none, or that doesn't exist.
- At a name the DNS engine answers itself, such as one of your own zones or a blocked name. The resolver asks about each name before it goes there, hands back the chain up to that name, and leaves the rest to the engine.
- At a name that may not be asked about at all. The question then fails. Nothing decides which names those are yet.
- After 16 links, or when the chain leads back to a name it has had. The question then fails.

## When a question fails

| Failure | What it means |
|---|---|
| `timeout` | No answer came in the time there was, or the question was given up. The servers of the name may be down, or the connection to them slow. |
| `unreachable` | The servers couldn't be reached. Look at the network connection and at any firewall on the way out. |
| `bogus` | The DNSSEC check failed: the answer may have been tampered with, or the zone is set up wrongly. |
| `read-only` | This installation may not send anything out at the moment. |
| `limit` | The question needed more work than one question gets: a chain that is too long or goes in a circle, too many steps or too many exchanges. |
| `busy` | Too many questions are being worked on at once. It is worth trying again. |
| `unready` | The resolver can't ask the public DNS yet, or something else answers in place of the root servers. |
| `address` | The answer led to an address or a name that may not be asked. |
| `loop` | The question came back to the resolver by way of another server. Nothing notices this yet. |
| `failed` | Anything else: the servers gave no reply that could be used, or something went wrong in Digby itself. |
