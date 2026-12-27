# How a name is found from the root

Names are arranged as a tree. The root's servers know who serves `net.`, those servers know who serves `example.net.`, and so on down. To find a name, a resolver starts as far down as it already knows the way and follows each referral until a server answers for the name itself.

So far this is the walk itself (`src/lib/iterate.mjs`). Nothing in the resolver starts one yet, and nothing in it reads the answer, follows an alias or checks a signature.

## Why most servers see only part of the name

A server near the root doesn't need the whole name to say who is next. It is asked for the next one or two labels only (`net.`, then `example.net.`), as an ordinary address question. The server at the end gets the real name and type. So does a server that says a part of the tree above the name has been moved (`DNAME`).

The first four such questions add one label each. Longer names add several at a time, so that no name takes more than ten. Labels that begin with an underscore, as in `_25._tcp.mail.example.net.`, are added together.

Some servers answer these partial questions wrongly. If one says the name doesn't exist, fails, or stays silent, the full name is asked of the same servers at once. After a failure that the full name gets past, those servers are sent full names for as long as they are remembered. The servers of the root and of top-level domains are the exception: they are made for short names, so they keep being asked for those. A forwarder is always sent the full name, and so is everybody when minimising is switched off.

## Which addresses a name server has

For each name server of a zone, in this order: what the resolver's own entries say about the name, the addresses that came with the referral, the remembered addresses, and last a lookup of the name. Lookups are made only when no server with a known address gives a usable reply. While one is waited for, a server that has been asked once and has not replied is asked a second time beside it, so that one lost packet doesn't wait for a lookup that hangs. Whichever brings a reply first is used. That holds for a shortened name too, which is otherwise asked once. There is one such second question for each name asked, and none to a server that the lost packet marks as down: that one comes last, after the lookup.

An address that came from the public DNS is never followed into a private network, and is never treated as if one of our own servers had said it.

## What makes a name fail

- No server of a zone can be reached, all stay silent, or none gives a usable reply.
- No name server of a zone has an address that may be asked. This includes two zones whose name servers can only be found through each other.
- A limit is reached. One lookup has at most 80 exchanges and about 4 seconds. In one call there are at most 12 lookups of name servers, for at most 4 different name servers of one zone, and 4 deep.
- Somebody else answers in place of the root servers ([The root's servers](root.md)). This is judged for IPv4 and IPv6 separately: a name whose servers only have addresses of the redirected kind can't be found. If neither is left, nothing below the root can be trusted to be what it says, and no further name is sent out, also where the way was already known. Names that go to servers of your own are still found.
