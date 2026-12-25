# Is an answer genuine?

`src/lib/trust.mjs` checks answers from the internet with DNSSEC. Nothing uses it yet: looking names up and answering clients don't ask it until a later slice joins them.

## How keys are found genuine

The root's keys are the ones Digby already trusts (see the root keys work). A zone below is genuine when its parent's signed DS set names one of the zone's keys and that key signs the zone's key set. So the check goes down from the root, one zone at a time. Then a record set is genuine when one of those keys signs it, and a "there is no such name or type" when the zone's signed NSEC or NSEC3 records prove it.

## What the three results mean

- **secure**: every step from the root held.
- **insecure** ("unsigned"): a signed zone further up has *proven* that the chain stops: there is no DS, or only DS records with algorithms or digests Digby can't check. Silence, an error or an unreadable reply never make a zone unsigned. Below an unsigned zone everything is unsigned, and nothing more is asked about signatures.
- **bogus** ("fails its check"): something that should be signed isn't, or doesn't fit. The reason says what: `key` (no key fits), `signature` (the signature is wrong, or a limit was reached), `missing` (a signature or a proof isn't there), `early` or `expired` (dates), `denial` (the proof doesn't prove it).

A question that gets no usable answer ends with the lookup's own error. That is not "bogus".

## What is remembered, and for how long

- A zone's keys: as long as the lowest of the set's lifetime, its signature's, and the DS set they rest on.
- A parent's DS set, or its proof that there is none: its own lifetime.
- A zone that failed its check rests as **bad** for 5 seconds, doubling up to 150 seconds each time it fails again. While it rests, nothing is asked or checked for it and the reason is always `signature`, whatever was wrong the first time. So `signature` on a resting zone means "it failed a moment ago".

Something remembered is never enough to call anything bogus. If kept keys or a kept DS don't fit, and they are older than 10 seconds, they are asked for once more first.

What a name server of our own sends (an address one of our own entries gave) is used for that answer and not remembered. What came over a forward or stub route is remembered for that route only.

## Limits

One lookup checks at most 100 signatures, with at most 16 that fail, puts at most 5,000 records in order to be signed, takes at most 500 records in one set and looks at 12 proof sets of one reply. A zone that used at least half of a limit that was reached rests as bad. A limit used up by records from a server of our own marks nothing.
