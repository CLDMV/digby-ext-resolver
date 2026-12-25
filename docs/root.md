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

Some networks send every DNS question to a resolver of their own, wherever it was addressed. The replies look like answers from the root, but come from somebody else. The resolver notices two signs in a reply from a root address: it offers recursion without being the authority, or it carries data the root doesn't have, such as an address for a name in somebody's house.

Signs from two different root addresses mean the network redirects. While that is so:

- The root's list is handed to nobody, so that no lookup can start from the root. This is meant to protect the names in the house too, since whoever answers instead may know them.
- It asks for the root's own name servers at once, and then every minute. The first real reply from the root ends the state. So a router that answers only for a few names of its own interrupts lookups for a moment, not for a minute.
- A network that redirects IPv4 but not IPv6 doesn't stay in this state, because the root's reply over IPv6 ends it.

The fix is on the network: turn off the router's or the provider's DNS redirection.

A router that answers "no such name" in place of the root, without either sign, is not noticed this way.

## For the code that calls this

`createRoot({ ask, clock, random, store, hints, ipv6 })` needs `createServers({ probe: (family) => root.probe(family) })` and `createAsk({ notice: (info, call) => root.notice(info, call) })`. `start()` asks at once and then by the clock, `stop()` ends what runs and keeps the list. After a `stop`, whoever starts it again also has to call `servers.families.addresses(…)`, since the probes answered "no" meanwhile. That call has to come later than the `stop`, not in the same run of code: a probe that was stopped has to have ended first, or no new one is sent for its address family. `ready({ deadline, signal })` gives the list or rejects with code `unready`, `cut()` gives it or `null`, `status()` gives `{ ready, intercepted, since }`.

The list is kept in the store's root entry beside whatever else is there, so it is one for clients inside and outside.
