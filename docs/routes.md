# Where a name goes

Digby can look a name up in the public DNS, or ask servers that were set up for it: a forward zone, a stub zone, or a delegation in a zone Digby hosts. The set of servers a question has to go to is its route. This page says which servers are asked, and which names never leave the home.

## A question with a route

The walk starts at the route's servers and stays with them for every name at or below the route's zone. A delegation's name server that has no address yet is looked up first: over the route when its name lies in the zone, never in the public DNS.

A CNAME or DNAME may lead out of the zone. The new name is then looked up like any other, but nothing about that walk is remembered, and nothing is noted about the servers it asked.

Of a route's servers, a client inside is offered all of them. For a client outside only the public ones are asked when there are any, wherever they stand in the list and whether their address was entered or had to be looked up. When a route has none, its private ones are asked, since the zone was made visible outside on purpose. If one of a route's name servers can't be looked up, or an entry of its list can't be read, that server may be a public one, so the private ones aren't asked for a client outside then.

## Names that never leave

A zone of ours can be hidden from clients outside. For such a client a name in or below a hidden zone is asked of no server: not of the public DNS, not of a route, not of a forwarder. That holds for the question itself, for the target of a CNAME or DNAME, and for the host name of a name server. No record with such a name is handed to that client either.

If something can't be decided, nothing is sent.

## What a client outside gets for a private name

The question fails, and the client sees SERVFAIL. This has a price:

- A domain that is private here and also public elsewhere doesn't resolve for clients outside.
- A public domain whose name servers have their names in such a domain isn't reached through those servers. If it has no other server, it fails as well. Making the zone visible helps, and so does another resolver for these clients.
- With a hidden zone above a reserved name, the public proof for that name isn't fetched for clients outside.
- SERVFAIL where the public DNS has an answer shows that a hidden zone may exist there.

## Digby's own addresses

Digby never asks itself. A route that points at one of its own addresses and ports fails as a loop. Until it knows its own addresses, it asks nobody.

## Reachable from outside

A server counts as public by its address. An address in a private range, in the list of refused ranges in the settings, or in one of the machine's own networks is not one a public server may send Digby to, and for a client outside it is asked only when the route itself names it and has no public server.
