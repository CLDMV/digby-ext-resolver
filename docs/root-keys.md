# The root's keys

DNSSEC signatures are checked from the top down, starting at the keys of the DNS root. The resolver has to know which keys those are before it can trust anything the network says, so their fingerprints (DS records) are built in.

## What is built in

The two records in [root-anchors.xml](https://data.iana.org/root-anchors/root-anchors.xml), the file in which IANA publishes the root's keys:

- key tag 20326, in use since February 2, 2017;
- key tag 38696, published as valid from July 18, 2024.

A match with either one is enough.

## How the keys are fetched and checked

At its start the resolver asks a root server for the root's keys, over TCP, and over UDP if nothing comes over TCP. The reply is used when one of its keys matches a trusted record (a built-in one, or a key learnt since, see below), that key's signature over the whole set is good, and the signature is in date.

While a set is in date it stays in use, even if fetching a new one fails. It is fetched again after half of the shorter of two times: how long the set may be kept, and how long its signature still lasts. That is at least an hour and at most 15 days. After a failure it is tried again after a tenth of that time, at least an hour and at most a day. Without a set in date it is tried again after 5 seconds, then after longer pauses up to a minute.

## How a change of the root's keys is followed

The root changes its key every few years. The new key stands beside the old one for a long time before it is used. The resolver watches the root's key set and follows the change, the way RFC 5011 describes it.

**A new key is trusted after 30 days.** A key that the resolver doesn't know, in a set that a trusted key signed, starts waiting. It becomes trusted when two things are true: it is at least 30 days since the resolver first saw it (or longer, if the set may be kept longer than that), and the signature of the set it is in began at least 30 days after the signature of the set it was first seen in. The second keeps a machine clock that jumps ahead from getting a key trusted early. If a good set comes without the key before then, it starts over. The 30 days count only while the resolver is looking: when the signatures of two good sets that it sees one after the other began more than 15 days apart, a waiting key starts over, because it may have been withdrawn in between. The root signs a new set about every ten days, so a resolver that is off for more than about ten days may have to start over. It also starts over if every key that vouched for it at first sight has been revoked meanwhile. A key that is trusted and then missing from a set stays trusted.

**A revoked key is dropped at once, for good.** A key revokes itself by signing the set with the mark "revoked" on it. Only its own signature does that, whatever else the set holds, even if the set is an old one and whatever the clock says: the dates of that signature don't count, since only the key's owner can make it and a revocation doesn't end. A revoked key is never trusted again, also if it is built in.

**At most 16 keys are followed.** When there is no room for a new one, the key that was revoked longest ago is forgotten, but never one that is built in or still in the root's set. If that makes no room, the new key isn't followed and the status says `full`.

**Built-in keys are trusted without waiting.** The set in hand is used only while a key that signed it is still trusted.

**What is stored** is one value: for each key its short fingerprint, state and the date it took that state, and for a waiting key when and with what it was first seen; and the start of the newest good key set. It is written when a state changes, and otherwise at most once a day. If any part of it doesn't fit, two things in it are still used where they can be read: the revoked keys, since they only take trust away, and when the root was last seen (the start of the newest good set, and the machine's boot and uptime then). Apart from those revocations the built-in keys count, the status says "unreadable", and the next good set writes a new value. A time that can't be true counts as unknown, never as "just now": a start that lies ahead of the resolver's time, or an uptime of this boot that the machine hasn't reached, as after going back to a snapshot. Keys that waited since a start that lies ahead start over. A start from before the first release counts as the release. So a damaged value doesn't make a resolver ask for IANA's file early as long as that start or uptime can still be read. A new key that was only stored isn't trusted any more after that, and one that waited starts over. If the root signs with nothing else by then, the resolver is "lost", but as long as the key's entry can still be read, it asks for IANA's file at once and takes that key alone (see below). If not even the entry can be read, it stays "lost" until 60 days have passed since that last set, unless an administrator enters the key. If reading it fails, the built-in keys count too and the status says the same, but nothing is written over it. Reading is tried again after each round, at least once an hour, and what was learnt meanwhile is joined with what was stored. Until then a revocation that is only stored isn't known. A write that fails is shown in the status and tried again.

## When no trusted key fits

The root changes its keys rarely and announces it long before. If the keys that arrive from two different addresses match no trusted record, the resolver takes it that its own records are out of date (or that something on the way to the root replaces the keys), and hands out no keys. That is what "Digby's root keys are out of date" means. That takes a set that a key of its own signs, so no reply, a reply that isn't signed or one with a wrong signature is never taken for that. The same holds when an old key is still among them and signs no longer. With forwarders that take every name, every one that answers has to say so; one alone is enough where there is one alone. Where nothing in such a set is in date by the machine's clock, the status says to look at the clock first. The resolver goes on asking, and only a set of keys that passes the checks ends this state. If every trusted key has been revoked, it hands out nothing either, until an administrator enters a key that the root signs with now (see below) or Digby is updated with new built-in keys.

A Digby that was switched off while the whole change happened gets the new key from IANA's file (`https://data.iana.org/root-anchors/root-anchors.xml`), by itself. It asks only when more than 60 days have passed since the newest good set of the root's keys: counted by the machine's uptime while it hasn't been restarted, so that moving its clock changes nothing, and otherwise by the machine's clock. Within that time it asks only for a key that was already waiting its 30 days, or that it had stored and can't go by any more (see "What is stored"), and takes only that one. A key of the file counts only when the root's own key set has it and is signed by it. While a request runs, and only then, the one name `data.iana.org` is answered without a check for a client inside, so that the request can find the server; a wrong address ends in a failed certificate. That answer is kept for a minute at most. A request that brings nothing is tried again after 5 minutes, doubling up to a day; a good set of the root's keys starts that over, but there is never less than a minute between two. `resolver.anchors.fetch` asks at once, at most once a minute, and keeps to the 60 days too.

In this one state Digby relies on the certificate authorities of the web: somebody who holds a false certificate and sits on the line of a Digby that has seen no root key set for 60 days could give it a key of his own. That includes a new installation of a version that is older than 60 days, and one on a machine that was restarted with its clock that far ahead. The note that administrators see is what can uncover that.

An administrator can also enter the key (`resolver.anchors.add`), without waiting, as `tag algorithm digest-type digest` or as a whole DS or DNSKEY record, from IANA's page. This works only in this state, and only once the stored keys have been read, since one of them may be a revocation: until then the key is refused and nothing changes. The key counts only when the root's own key set has it and is signed by it: a key that the root doesn't use is refused, and so is a revoked one. A key that the set shows with the mark "revoked" is never taken from that set. If the key signed the set itself, it is revoked for good, as in every round. Without that signature anybody on the way could have put the mark there: that the key has been withdrawn is then said when a second address shows the same, or when no other one gives a set to go by. The dates are judged by the root's own signature, so a machine clock that is far behind doesn't stand in the way; one that is far ahead does, and then nothing is changed. A key that was taken is trusted at once, and the status shows it to administrators until one of them has noted it.

## When the machine's clock is wrong

A signature has a start and an end date, so checking one needs the time. Many small machines have no clock that runs while they are off.

The root signs its SOA record anew all the time, and the resolver asks for it every hour. The start of the newest good signature over it is a time that has certainly passed. The resolver never takes the time to be earlier than that, plus how long the machine has run since. Before it has seen such a signature, it takes December 22, 2026 as the earliest possible date. The machine's own clock is never changed, and where it is right, it is the time used.

This helps with a clock that is behind. A clock that is ahead by more than a signature lasts makes good signatures look ended.
