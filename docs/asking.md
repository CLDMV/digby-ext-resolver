# Asking name servers

The resolver is meant to ask the servers of a zone one at a time until one gives a reply it can use. This page says how it picks the server, what it remembers about it, and what an administrator can expect when a server is down.

## Which server is asked

- Servers that haven't been asked for this question come first.
- IPv4 and IPv6 are watched separately. The one that works is used; while neither is known, IPv4 goes first.
- A server that stayed silent for this question, or that is down, comes last.
- Among the rest, 95 times in 100 one of those within 100 ms of the fastest is taken, otherwise one of the slower ones, so that each gets measured again now and then. A server never measured counts as 200 ms.

How long a server is waited for follows from its earlier replies: 800 ms for one never asked, otherwise between 200 ms and 1.5 seconds.

A lookup has a time limit of its own. When less of it is left than the server would be waited for, and nothing comes, that counts against nobody: the server is not taken as silent, and the servers of its zone are not taken as failed. The lookup still ends as timed out. A server that answers, refuses or closes the connection in that time is taken at its word.

## Checks against forged replies

Every question goes out from a new port with a new number. Questions to name servers also have the letters of the name in random case, and a reply has to repeat them. A server that can't do that is asked over TCP, or in lower case, and then left in lower case for up to an hour while it is in use. Forwarders and the servers of a forward zone are asked without this.

## What happens when a server is down

| What the resolver sees | What it does |
|---|---|
| three questions in a row get no answer | the server is asked last for 1 minute, then tried once; if it is still silent the time doubles, up to 5 minutes |
| the port is closed or there is no route | the next server is asked; this never marks a server as down, because it can be forged |
| the server refuses or doesn't serve the zone | it is left out for that zone for 1 minute |
| no server of a zone gives a usable reply, each after a fair chance | questions that need the zone fail at once for 5 seconds, doubling up to 5 minutes (the root: always 5 seconds) |

After an outage of more than 10 seconds, the first good reply from a public server clears what was noted about public servers during it.

## What is remembered

Response times, silences and the notes above are kept in the resolver's memory (see `memory.md`), separately for clients inside and outside and for each source. A server's record is dropped 15 minutes after it was last used, so a note about it can be gone sooner than the hour. When a server's address was learnt through your own servers in a way that does not belong to one route, nothing about it is kept. A restart empties it all.

A lookup that may leave no trace reads this and changes nothing.
