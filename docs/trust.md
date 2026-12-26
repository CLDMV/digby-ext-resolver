# Is an answer genuine?

`src/lib/trust.mjs` checks answers from the internet with DNSSEC. Answering a client asks it before anything is handed out.

## How keys are found genuine

The root's keys are the ones Digby already trusts (see the root keys work). A zone below is genuine when its parent's signed DS set names one of the zone's keys and that key signs the zone's key set. So the check goes down from the root, one zone at a time. Then a record set is genuine when one of those keys signs it, and a "there is no such name or type" when the zone's signed NSEC or NSEC3 records prove it.

## What the three results mean

- **secure**: every step from the root held.
- **insecure** ("unsigned"): a signed zone further up has *proven* that the chain stops: there is no DS, or only DS records with algorithms or digests Digby can't check. Two proofs count as this although they show less. An NSEC3 record with opt-out may pass over delegations that aren't signed, so a delegation it covers is unsigned. NSEC3 records that ask for more than 50 rounds of hashing (iterations) aren't worked through, and what they were to deny is taken as unsigned (RFC 9276). Silence, an error or an unreadable reply never make a zone unsigned. Below an unsigned zone everything is unsigned, and nothing more is asked about signatures.
- **bogus** ("fails its check"): something that should be signed isn't, or doesn't fit. The reason says what: `key` (no key fits), `signature` (the signature is wrong, too many checks of the lookup have failed, or a set holds too many records), `missing` (a signature or a proof isn't there), `early` or `expired` (dates), `denial` (the proof doesn't prove it).

A question that gets no usable answer ends with the lookup's own error. That is not "bogus".

## Zones of our own

A forward or stub zone of ours is checked from the public DNS down, so its parent there has to be asked for its DS. The route says whether that may happen (`above`, which the engine works out):

- **public**: the zone isn't private. The DS is asked in any case, so an unsigned reply for a zone whose parent has a DS is bogus.
- **signed**: the zone is private, and asking gives its name away. It is asked only when a reply carries a signature of the zone or of one below it. Nothing the answer rests on is kept as public: only the verdict is kept, for that route. While the zone is known to be signed, unsigned replies are judged too, over the route alone, and nothing is asked outside for them (the second look at a time server's name is the exception, see `clock.md`). It is known to be signed while its DS or its keys are kept for the route, and while it rests after it failed. A DS that is only kept from the public DNS does not count. When the zone is judged, an unsigned zone below it stays unsigned and unsigned records of the zone itself are bogus. While it rests, an unsigned record that the zone's own servers answer for is bogus with reason `signature`, one of an unsigned zone below it included; over a forward route that is every record. A record from a lower zone's own servers still passes as unsigned while that zone, or one between, is kept as unsigned. Once the rest has ended and neither the DS nor keys are kept for the route, the zone counts as it did before anything was known.
- **none**, nothing said, or a delegation: nothing is checked and nothing is asked.

A zone of ours exists, whatever the public DNS says. A proof that there is no such name, or no delegation there, makes it unsigned. A client outside gets nothing checked for a zone that lies below a hidden one, because the way to its proof leads through hidden names. Whoever puts the resolver together has to hand `where.hidden` to `createTrust`; without it no zone of ours is checked for a client outside.

One thing stays open for a private signed zone (**signed**): a reply without signatures counts as unsigned as long as nothing shows that the zone signs. That is so for the first question, after a restart, and once the DS has run out. Somebody between Digby and the zone's servers who takes the signatures out from the start isn't noticed.

Whoever stops signing such a zone has to empty the memory, or wait until the DS kept for the route and any keys kept with it have run out. Until then the zone's own names fail. That takes as long as these had left, a day at the most, and a few minutes more if the zone rests just then. Unsigned replies don't make it longer, and neither does a DS that somebody else's question fetched from the public DNS.

A question for the DS of the zone itself, over its route, goes to the zone's own servers. What they say of it is handed on as it came, not checked and not marked authenticated, since it is the parent's to say.

Looking up a name server's address is never checked, also in a zone of ours.

### When a server is down

A missing reply proves nothing. A question for a DS or for keys that gets no answer ends the lookup with that failure, such as a timeout: the zone is not taken as unsigned, it is not bogus, and it doesn't rest.

- **A server of our own zone:** while it is down it is passed over, or, when all of the zone are down, waited for only briefly (`asking.md`). A lookup that needs it fails soon.
- **The public DNS is out of reach:** a zone under **public** needs its DS from outside, so its names can be looked up only while what was fetched is still kept. After that, and after a restart, they fail until the public DNS answers again, also when the zone's own server is in the house. A zone under **signed** goes on as before for an unsigned reply when nothing is known of it, and needs no public server while its keys are kept and hold. A signed reply for which no DS is kept needs it from outside, and the lookup fails when nobody answers.

## An administrator's entries for one domain

An entry changes how one domain and everything below it is checked, by whole labels, and nothing outside it. There are two kinds (the record is described in [settings.md](settings.md#entries-for-one-domain)). Where several entries hold a name, the closest one counts.

**The check is off** for a while, seven days at most. Nothing at or below the name is checked: an answer goes out as it came, is never marked as authenticated, and lists the entries that were used in `unchecked`. Its TTLs are no longer than the entry has left, so that what a client keeps runs out by the end of the entry at the latest. Such a result also has `extend: false`: Digby's cache doesn't lengthen it and doesn't serve it once it has run out. The DS record of the domain belongs to the zone above and stays checked. A call with `strict` is checked as if there were no such entry. Nothing that wasn't checked is remembered.

**Own keys** are the top of the domain's chain. No zone above is asked for its DS and no signature of a zone above counts for anything at or below the name; the root's keys aren't waited for. Behind a route, a name at or below an entry is checked in full for every client, whatever the route says about checking. Own keys don't follow a change of the zone's keys: enter the new key before the old one goes.

An entry holds for the check Digby makes. A client that checks for itself still refuses such a domain.

**Repair.** A check that is off is looked at again an hour after it was switched off, and every hour after that. Digby asks for the name's SOA and address records, and for the addresses of the name that had failed where the entry has one, as lookups from inside that are checked in full and start from nothing: what was learnt before counts for nothing. An alias is followed only to a name below the entry that a client's question went to as well; otherwise its own signature is what counts. So no name goes out that didn't go out before. Two good rounds in a row, an hour apart, take the entry away. An answer that isn't signed counts as good, since the owner may have taken the signing back. An entry is only looked at once a client has asked below it (and for the name that had failed) without a route, and never when one asked over a route: the resolver doesn't know the routes, and a private name mustn't go to the public DNS. Whatever isn't looked at ends by its time. An entry whose time is over counts for nothing at once; it is taken away when the root's signatures show that the time has passed, up to a day later, so a clock that is ahead for a while doesn't cost the entry.

**The test of own keys** (`resolver.trust.test`, for the server) asks whether a zone holds with a given set of key lines, before they are saved. It keeps nothing and answers `key`, `signature`, `expired`, `early` or `missing`, or `silent` when nobody answered or nobody may be asked.

**Following** (`resolver.trust.follow`, for the server): once a change of the entries is in force and the calls under the old rule have ended, the follower is given the names of the entries that came, went or changed. Those calls are ended by the change itself, so this waits for no server. The follower gets `all: true` too when the names don't say enough and nothing it has kept may be used: when checking is `on` again after `off` or `permissive`, and when own keys came, changed or went, since an alias elsewhere may have been answered with or without them. `names` may then be empty.

A follower that gives a second argument is also told, as the second argument of its function, what the answers rest on: one text made of the level of checking and the own keys, which it only stores. When it follows again, after the resolver was started anew, it gives the last one it had (null when it has kept nothing), and is told `all: true` only when that has changed. So a restart by itself costs the server nothing but the answers for which a check was left out.

No proof of absence is kept or used for a name with an entry. When an entry is added, changed, taken away or runs out, what was learnt is forgotten and calls that were under way are ended (`unready`).

A stored entry that can't be read makes things stricter, never looser: one that may have held keys counts as keys with no key in it, so everything below its name fails; one that only switched the check off counts for nothing.

## What is remembered, and for how long

- A zone's keys: as long as the lowest of the set's lifetime, its signature's, and the DS set they rest on.
- A parent's DS set, or its proof that there is none: its own lifetime.
- A zone that failed its check rests as **bad** for 5 seconds, doubling up to 150 seconds each time it fails again. While it rests, nothing is asked or checked for it and the reason is always `signature`, whatever was wrong the first time. So `signature` on a resting zone means "it failed a moment ago". A zone rests only for its own fault, not for one above it, and a name that turns out to be no zone doesn't rest. A private zone (**signed**) doesn't rest either when an unsigned reply failed against something kept that may be old: only a signed reply can have it asked for again.

Something remembered is never enough to call anything bogus. If kept keys or a kept DS don't fit, and they are older than 10 seconds, they are asked for once more first.

What a name server of our own sends (an address one of our own entries gave) is used for that answer and not remembered. What came over a forward or stub route is remembered for that route only.

## Limits

One lookup checks at most 100 signatures, puts at most 5,000 records in order to be signed and does at most 2,000 rounds of hashing for denials. Reaching one of these ends the lookup with the error `limit`. After 16 checks that failed no more are made, and what needed one is bogus: with `signature`, or with `denial` where the check was part of a proof that something isn't there. The same goes for a set of more than 500 records. A zone that sends more than 32 keys fails its check with `key`. Of one reply's denial, 12 proof sets are looked at. A zone that used at least half of a limit that was reached rests as bad, but not for hashing: how much of that a denial takes depends on the name that was asked for. A limit used up by records from a server of our own marks nothing.

## What a client gets

With checking **on**, every record handed out has been checked: each CNAME and DNAME before the name it points at is looked at, the records the name ends in, and for "no such name" or "no such type" the proof and the SOA. An answer is marked authenticated only when all of it is signed and genuine. It isn't when part of it lies in an unsigned zone or was passed over by opt-out, or when a chain stops at a local name after a link that came from a wildcard or a DNAME, because the proof for that link isn't sent along.

A reply that doesn't hold is asked for once more, from another server or, where there is only one, over TCP. If that doesn't hold either, the client gets the error "bogus" with the zone and the reason of the first reply. The times to live are never longer than what the signature allows. Where the proof and the server's reply code disagree about whether a name exists, the proof decides.

A client outside is not given records whose owner is a name hidden from it. Where such a record was part of a proof that a name or type doesn't exist, the answer is still marked authenticated, since Digby has checked the whole proof and what is sent is genuine. A client that validates for itself can't complete such a proof.

With **permissive**, what would be refused is handed out as the first reply had it, not marked authenticated. So is a reply whose check couldn't be finished (a limit, or no reply to a question about keys). With **off**, nothing is checked. A client that sets "checking disabled" gets its answer unchecked in every mode.

A CNAME a server sends beside its DNAME is neither checked nor handed out: the DNAME is what is checked, and the CNAME it gives is made here, without a signature of its own.

With checking on, a question of type ANY for a name with more than 8 types ends with the error `limit`, also in a zone that isn't signed.

The last 20 names that failed their check are listed, the newest first, with the zone, the reason and the time. There is one such list for clients inside and one for clients outside, so a client outside can't push what failed inside out of it. Nothing reads the lists to decide anything.

A referral for a zone higher up that was forged and kept fails the zones below it. Before a zone is blamed, the kept referral its lookup rests on is dropped, with the referrals that came from its servers, and the zone is asked for once more from above it. This happens at most once in each time a zone rests as bad. Where the referrals of two zones above one another were forged, one lookup drops one of them and fails, and a later one gets through once the zone's rest is over: 5 seconds the first time. An isolated lookup changes nothing that is kept, so it doesn't ask again; the next ordinary lookup does.
