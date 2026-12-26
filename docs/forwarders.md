# Forwarders

A forwarder is a DNS server that looks names up for Digby. There are two kinds.

- **A zone's forwarder** gets the names of one zone and nothing else.
- **A global forwarder** gets every name that has no route of its own, in place of the walk from the root. The administrator lists them.

A list of global forwarders is refused when it is empty, too long, has something that is no IP address or port, names the same one twice or names Digby itself. Encrypted forwarders aren't built yet. With a list that can't be used, questions fail. Digby doesn't ask the internet in their place.

A delegation you set up, and a referral from a stub zone's server, still send their names to the name servers they name. When the address of such a name server has to be looked up in the public DNS, the forwarders are asked for it.

## Order

The first of the list is asked. The next is asked when one stays silent, can't be reached, says SERVFAIL or REFUSED or sends something that can't be read, and only for that question. The next question starts at the first again. Speed and address family don't change the order.

## Clients outside

A forwarder at a private address isn't asked for a client outside, unless it is marked for that. With no other forwarder such a client gets nothing for names that have to be forwarded. A marked one may tell people outside every name it knows, the devices at home included. Digby still keeps its own hidden names back.

## Down and away

Digby checks a global forwarder by asking it a made-up name below `com.`, which it has to look up each time.

- **Down:** it is silent to the checks. It is passed over while another is there. With no other it is asked once, with 200 ms.
- **Away:** it answers, but its checks fail: its internet is gone, most likely. It keeps its place, so names it knows itself still work. When the checks stayed silent it is waited for 200 ms. When it says no at once nothing changes.

A check is sent when a question stays silent, when three names in a row are refused, and now and then while the forwarder is in use. A forwarder that never answers such a check isn't called down or away for that, and neither is one whose checks have failed for a whole day while it answered other questions. One that is taken off the list isn't checked any more. A forwarder that asks Digby back counts as down.

## Not there yet

Encrypted forwarders, checking signatures behind a forwarder, testing a forwarder before it is saved, its status, and going on without forwarders when all are down.
