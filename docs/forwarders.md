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

A zone set to check with the public parent (`above: "public"`) needs that parent's answer to be asked for. With only private forwarders nobody may be asked for a client outside, so the zone's names fail for one. A public forwarder helps, or `outside: true` on a private one.

## Checking

With checking on, Digby checks what a forwarder says as it checks what it would have fetched itself, and takes the root's keys from the global forwarders. A forwarder that leaves the signatures out can't be used by itself with checking on: no name would pass, and status says so. With a second one that keeps them, what is missing is asked of that one.

What a zone's forwarder says about names outside its zone isn't checked, except for a DNAME above the zone, which would rewrite the zone's own names. A client inside gets it as the forwarder gave it, without the mark that says it was checked. A client outside gets those names looked up the ordinary way.

A name that only the forwarder knows, like `nas.lan.`, has no signature, and the public DNS says there is no such name. With checking on it isn't handed out: the question fails as bogus, or gets "no such name" without anybody being asked once a proof of the root that covers it is kept (see [the memory](memory.md#proofs-that-a-name-doesnt-exist)). It is answered with validation set to permissive, or when its zone has a route of its own that isn't checked.

Of what a global forwarder says only what has been proven is remembered, not the addresses of name servers.

## Testing one before it is saved

The test sends each server two made-up names to see that it doesn't ask Digby back, then asks for the root's keys over UDP and TCP. A server counts as reached when it answers the made-up name below `com.`, also with "no such name". One that refuses it, or says nothing, would resolve nothing, whatever it gives of the root's keys. A list can be saved when every server was tested in the last ten minutes, was reached, doesn't ask Digby back and, with checking on, gave the signatures. With checking off a router that refuses the question for the root's keys is fine.

## Down and away

Digby checks a global forwarder by asking it a made-up name below `com.`, which it has to look up each time.

- **Down:** it is silent to the checks. It is passed over while another is there. With no other it is asked once, with 200 ms.
- **Away:** it answers, but its checks fail: its internet is gone, most likely. It keeps its place, so names it knows itself still work. When the checks stayed silent it is waited for 200 ms. When it says no at once nothing changes.

A check is sent when a question stays silent, when three names in a row are refused, and now and then while the forwarder is in use. A forwarder that never answers such a check isn't called down or away for that, and neither is one whose checks have failed for a whole day while it answered other questions. The exception is one that says SERVFAIL to the checks and to three different names in a row: it can look nothing up and is away, also when it has said nothing else since Digby started, and for as long as it lasts. A good check ends that, and for one that never answered a check so does the first check after a name it answered. One that says REFUSED instead isn't taken for that, since a filter may say so. Such a forwarder is down when it has answered nothing at all while at least five different names were asked of it over at least ten seconds. Any reply ends that, and while it is down it is asked for the root's SOA. One that has lost its internet and still knows that SOA is therefore down for a few seconds at a time, again and again. With your own line gone every such forwarder ends up down; they are all still asked, briefly, and one reply brings one back. One that is taken off the list isn't checked any more. A forwarder that asks Digby back counts as down.

A router that says it can't answer while names it knows itself are asked in between may not show as away. It keeps being asked first, and the next one answers each question it refuses.

## When all of them are down

With unencrypted forwarders, and each of them down or away (one that asks Digby back counts as down), Digby looks names up itself, from the root, until one of them is back. Encrypted ones are not replaced unless the setting `forward.fallback` says so: then nothing new resolves and status says why. While no root server answers either, Digby waits. Nothing has to be switched back by hand. If Digby has no root keys from the forwarders when one is back, it asks for them at once.

A filter in the forwarder doesn't filter meanwhile.

A client outside gets nothing more than before: where it may be sent to none of the forwarders, all of them down changes nothing for it, also for an alias in a zone with a route. One that may be sent to a public forwarder is refused the house's names meanwhile, so it can tell that a name it guesses is one of them.

The test of own keys keeps to the forwarders and routes. A name without a route can't be tested over the internet until one of them is back.

While Digby looks up itself, every question without a route of its own still goes to the forwarders first, with a wait of 200 ms. When one of them says something, records or that there is nothing, that is the end of it. A zone's forwarder, a stub zone and a delegation are used as ever and never replaced.

These names stay in the house: hidden ones, the names of a zone with a route of its own, a name of one label asked for an address, and the names only a forwarder in the home knew: those it answered with a private address, and everything below a domain with two of them. That list is learnt, so somebody with several domains and a page opened in the house can push names out; they then go to public DNS while all forwarders are down. Whoever wants certainty should give the house's domain its own forward zone; that isn't learnt. A name of the house that none of this covers goes to public DNS, for one a name nobody has asked since Digby and the forwarder both restarted. The reverse lookup of a private address doesn't come this far: the DNS server answers it itself.

## Not there yet

Encrypted forwarders.
