# Asking name servers

The resolver is meant to ask the servers of a zone one at a time until one gives a reply it can use. This page says how it picks the server, what it remembers about it, and what an administrator can expect when a server is down.

One rule stands over the rest: what one question shows counts against that question only. A note about a server or a zone needs evidence about the server or the zone itself, so that one broken domain can't take a home's only forwarder out of use.

## Which server is asked

Forwarders are asked in the administrator's order. The next one is asked when one doesn't answer, refuses or fails, for that question only; the next question starts at the top again.

For the servers of a zone:

- Servers that haven't been asked for this question come first.
- IPv4 and IPv6 are watched separately, by the replies of servers on the internet only. The one that works is used; while neither is known, IPv4 goes first.
- A server that stayed silent during this lookup, that is down, or that said it can't serve the zone comes last (one you entered that is down is passed over, see below). It is still asked when the others fail.
- Among the rest, 95 times in 100 one of those within 100 ms of the fastest is taken, otherwise one of the slower ones, so that each gets measured again now and then. A server never measured counts as 200 ms.

Lookups that want the same thing from the same server at the same moment share one packet and its reply, if they are for clients on the same side and nothing about the question differs; each keeps its own limits and its own time, and one that waited less than it would have alone holds nothing against the server and doesn't count that as one of its tries. Lookups that may leave no trace, and the resolver's own checks of a server, those of the root servers included, always ask for themselves. Its questions about the root's keys may share like any other. A shared reply is checked once for signs that somebody else made it, and one that has them counts for none of the lookups. Questions about different zones don't share.

When a reply turns out not to hold (see `trust.md`), the question is asked once more. A server that is down isn't chosen for that: where no other is left, the server that was asked before is asked again over TCP. A reply that doesn't hold never makes a server down.

## How long a server is waited for

A forwarder always gets the `timeout` setting (1.5 seconds): the time it takes depends on the name it is asked for. Any other server is waited for by its earlier replies: 800 ms for one never asked, otherwise between 200 ms and the setting. The wait doubles for each time it stays silent during the same lookup. Silence to a shortened name doesn't count towards that. Over TCP the wait is twice as long, again at most the setting, since a connection takes a round trip of its own.

A lookup has a time limit of its own. When less of it is left than the server would be waited for, and nothing comes, that counts against nobody. The lookup still ends as timed out. A server that answers, refuses or closes the connection in that time is taken at its word.

## Checks against forged replies

Every question goes out from a new port with a new number. Questions to name servers also have the letters of the name in random case, and a reply has to repeat them. A server that can't do that is asked over TCP, or in lower case, and then left in lower case for up to an hour while it is in use. A server that has answered a mixed question before is not left in lower case because one lower-case question worked. Forwarders and the servers of forward and stub zones are asked without this. Case is compared only where it was mixed: a reply that differs in case from a question sent as it came is taken.

## What happens when a server is down

Servers on the internet are judged by what clients' questions show. The servers you entered, for forward zones, stub zones and delegations, are not: whether one is down is found by Digby's own check alone, so a domain that can't be resolved never takes your only forwarder out of use.

### A server on the internet

| What the resolver sees | What it does |
|---|---|
| no answer to three different names in a row (address or reverse lookups) | the server is asked last for 1 minute, then tried once; if it is still silent the time doubles, up to 5 minutes |
| the port is closed or there is no route | the next server is asked; this never marks a server as down, because it can be forged |
| the server refuses, fails or doesn't serve the zone | the next server is asked; it is asked last for that zone for 1 minute |
| every server of a zone stays silent, for two different names (address or reverse lookups) | questions that need the zone fail at once for 5 seconds, doubling up to 1 minute (the root: always 5 seconds). Then one lookup tries again. Any reply from the zone ends this |

A server that answers is never left out, whatever it answers.

After an outage of more than 10 seconds, the first good reply from a server on the internet clears what was noted about public servers during it.

### A server you entered

A client's question that stays silent counts against nothing by itself: it only makes the check run. When a server counts as down, and how soon, is told in `routes.md`. While it is down:

- it is passed over while another server of the same list isn't down;
- when all are down, each is asked once and waited for 200 milliseconds;
- once a minute a client's question also goes to it, and nobody waits for that reply;
- the first packet from it, for whomever, brings it up again.

Such a server is never put aside for refusing or failing, and its zone never fails at once for what its servers did. A zone that failed its check does rest (`trust.md`).

## What is remembered

Response times, silences and the notes above are kept in the resolver's memory (see `memory.md`), separately for clients inside and outside and for each source. A server's record is dropped 15 minutes after it was last used, so a note about it can be gone sooner than the hour. What the checks of your own servers showed is held apart, for both sides together. What went unused for a day is dropped when another of your servers is first checked. When a server's address was learnt through your own servers in a way that does not belong to one route, nothing about it is kept. A restart empties it all.

A lookup that may leave no trace reads this and changes nothing.

## A network that turns out to redirect DNS while a question is on its way

Once an address family is found redirected (`root.md`), no question is written to a server of the internet of that family any more, a connection that was being set up before included. The lookup goes on as if that server weren't there: it is not asked, nothing is noted about it, and the attempt isn't counted. If the family is open again by the time the exchange says so, the question is asked anew. A question that was already written stays as it is, and so does its reply. A check that merely holds a family takes nothing back.

### What the exchange has to do

`exchange.udp(options)` and `exchange.tcp(options)` may be given `options.unsent`, an `AbortSignal`, beside `signal`. The resolver can't see whether an exchange has written yet, so this part belongs to whatever does the writing:

- "Written" means handed to the operating system, to a socket that can send at once. Node's `socket.write()` before `connect` and `socket.send()` before `listening` only put the message in a queue that can't be taken back: wait for the event first, then write.
- If `unsent` is raised before the first byte of the message is written, close what the exchange has opened (the TCP connection or the attempt to make it, the UDP socket), stop its timer and reject with `code: "held"`.
- Look at `unsent.aborted` once more in the same step as the write, with nothing awaited between the two. It may have been raised before the exchange was called for, or while the message was on its way to the process that writes it.
- Once the first byte is written, ignore `unsent`, also when only part of the message or of its length went out: the exchange goes on to its reply, its timeout or `closed`. The rest of the message is still written, on that connection only. The message is never written again on a second one.
- `held` is a promise that nothing was written. If another process writes, only that process can give it: pass the signal on and wait for its word. If the two cross and the message is out, the exchange goes on as written. Until its word is there the exchange isn't over.
- Reject with `held` for no other reason. Without a raised `unsent` it counts as a fault of this machine.
- `signal` ends the exchange at any time, written or not. When both are raised either code will do. An exchange ends once: whatever comes after its end is ignored.
- UDP is the same: setting up a socket, or handing the packet to another process, is time in which the family can be shut.
- Take the listener off `unsent` when the exchange ends. The signal lives as long as its family stays open.

An exchange that doesn't look at `unsent` works as before: the question goes out once the connection stands. Such a signal is only given for a server of the internet, and never for the root's own question, which is how a shut family is found open again.

## For the code that calls this

`ask.begin()` starts a lookup, `ask.end(call)` ends it. The caller has to call `end` in a `finally`: a lookup that tries a zone after a rest holds that try until then, and other lookups for the zone's addresses fail meanwhile. Calling it twice, or for a lookup that holds no try, does nothing, and it gives back only what this lookup holds. A try that is never given back is free again at the lookup's deadline.
