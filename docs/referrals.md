# What a name server may tell Digby about others

To find a name, a resolver asks a server near the root, is told which servers know more, and asks those. Such a reply is a referral. Whoever sends it chooses what is in it, so Digby takes from it only what that server has any say over.

So far this is the reading and keeping itself (`src/lib/referral.mjs`, `cut.mjs`, `ranges.mjs`). Nothing in the resolver asks a server with it yet, and no setting reaches it.

## What counts as a referral

A reply without an error whose name server records all belong to one name, below the zone of the server that answered and at or above the name that was asked. A reply that points upwards, sideways, back at the same zone or at two places at once teaches nothing.

## What is kept

- The names of the new zone's name servers, at most 13 of them.
- Their addresses ("glue"), only for a server whose name lies below the zone that was answering. A server for `com.` may say where `ns1.example.com.` is, not where `ns1.example.net.` is. At most 4 addresses of each kind for a name.
- The DNSSEC records of the delegation, if there are no more than 32. With more, none are kept. Nothing has checked them at this point.

Glue is kept as part of the referral, for reaching that zone. It is never remembered as the address of that host, so it can't answer a later question about the host.

## Which addresses are followed

Some addresses are never asked: `0.0.0.0/8`, multicast, broadcast, the reserved class E, and IPv6 addresses outside the public range that are neither private nor stand for an IPv4 address.

A server on the internet can't send Digby to:

- a private address (the usual private, loopback, link-local and shared ranges, also when written inside an IPv6 address);
- an address on the list of refused ranges in the settings;
- for a question from outside the home, an address in one of the machine's own networks, or within the same IPv6 /56.

A server that is itself at a private address may name these, except loopback and link-local addresses: those mean the machine or the link of whoever says them, so only a server at such an address may name one. That means a public domain with a name server at a private address is not followed. The settings list and the machine's networks only ever refuse an address. They never make a server trusted.

## Who sees what

What was learnt is kept apart for clients inside the home and clients outside it, and apart for each configured route. It is found again only by the same side asking the same way. A cut that depends on one of our own name entries is used only while that entry is not there.
