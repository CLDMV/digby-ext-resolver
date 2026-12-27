# The root's servers

To look a name up by itself, a resolver has to start at the root of the DNS. This page says where the root's servers come from, how old that knowledge may get, and what "this network redirects DNS questions" means. **The resolver does not use this part yet:** nothing starts it, and looking names up from the root, forwarding and the settings page are still to be built.

## Where the list comes from

The package carries the 13 root server names with their 26 addresses, copied from [named.root](https://www.internic.net/domain/named.root) of December 22, 2026 (zone 2026122201). This list is only used to get started. The resolver asks one of the addresses for the root's own name servers, and the reply replaces the built-in list whole. An old built-in list therefore still works as long as one of its addresses is still a root server.

## How old it may get

- The list is asked for again when three quarters of its time to live have passed. A time to live under an hour counts as an hour, one over a week as a week.
- If that fails, the list in hand stays in use, for as long as it takes. The resolver tries again after a minute, then after two, four and so on up to an hour. From the second try on it asks the built-in addresses as well, so a list whose servers are all gone is replaced.
- With no list yet (for instance when the machine starts before the router is up) it tries every 5 seconds.
- While there is no list, whoever asks for it waits up to its own time limit and is then told it is not ready.

## "This network redirects DNS questions"

Some networks send DNS questions to a resolver of their own, wherever they were addressed. The replies look like answers from the root, but come from somebody else. The resolver notices three signs in a reply from a root address: it offers recursion without being the authority, it carries data the root doesn't have, such as an address for a name in somebody's house, or it answers the question for the root's own name servers with authority and names none.

This is judged for IPv4 and for IPv6 separately, since a network often redirects only one of them.

- Signs from two different root addresses of one kind start a check: the root is asked for its own name servers over that kind of address. Meanwhile nothing else is sent to any server on the internet over it. Lookups wait for the check, at most two seconds, and don't fail because of it.
- A real reply from the root ends it, and everything goes on as before. So a router that answers only for a name of its own delays other lookups for a moment and stops none.
- If somebody else answers the check too, or nobody does, that kind of address is not used on the internet any more. Lookups go over the other one, which is checked as well. A name whose servers only have addresses of the redirected kind can't be found.
- It is checked again a minute later, and every minute after that. While neither kind has been seen to be redirected, which mostly means that the line is down, it is checked every 5 seconds.
- A reply from a top-level domain's server that offers recursion without being the authority starts a check too, at most once a minute, and nobody waits for that one.

With neither kind left, the network counts as intercepting. The root's list is then handed to nobody, so that no lookup can start from the root. This protects the names in the house too, since whoever answers instead may know them.

Names that go to servers of your own are not affected by any of this, unless their zone has to be checked: its DS comes from the public DNS (`trust.md`).

The fix is on the network: turn off the router's or the provider's DNS redirection.

A router that answers "no such name" in place of the root, without any of these signs, is not noticed this way.

## For the code that calls this

`createRoot({ ask, clock, random, store, cuts, hints, ipv6 })`, with `cuts` from `createCuts`, needs `createServers({ probe: (family) => root.probe(family) })` and `createAsk({ notice: (info, call) => root.notice(info, call), gate: { shut: (family) => root.family.shut(family), held: (family) => root.family.held(family), settled: (family, options) => root.family.settled(family, options), unsent: (family) => root.family.unsent(family) } })`. `start()` asks at once and then by the clock, `stop()` ends what runs and keeps the list. After a `stop`, whoever starts it again also has to call `servers.families.addresses(…)`, since the probes answered "no" meanwhile. That call has to come later than the `stop`, not in the same run of code: a probe that was stopped has to have ended first, or no new one is sent for its address family. `ready({ deadline, signal })` gives the list or rejects with code `unready`, `cut()` gives it or `null`, `status()` gives `{ ready, intercepted, since, redirected }`. `redirected` lists the address families, 4 and 6, in which somebody else was seen to answer.

The list is kept in the store's root entry beside whatever else is there, so it is one for clients inside and outside.
