# Proving that a name doesn't exist

A signed zone can't sign an answer for every name that isn't there. Instead it signs records that each say what lies between two names that are there. From those the resolver works out whether "no such name" or "no such type" is proven. It only looks at records whose signature was already found good.

The answer comes from these records alone. The reply's own status code is not signed, so it is not used.

## The two kinds of record

An NSEC record names the next name in the zone, in DNSSEC's order, and the types that exist at its own name. An NSEC3 record does the same with hashes of the names, so that the zone's names can't simply be read off it.

A missing name is proven by three things: the closest name above it that does exist, proof that the next name down towards the one asked doesn't, and proof that no wildcard there would have answered. A missing type is proven by the record of the name itself, or of the wildcard that answers for it, whose list of types has neither the type asked nor CNAME. A name that has no records of its own, only names below it, is shown by the record that names what comes after it.

Some records prove less than they seem to:

- A record from the parent's side of a zone cut says nothing about the names below the cut, and at the cut only whether there is a DS record.
- A record at a DNAME says nothing about the names below it.
- A record from the child's side says nothing about DS, except at the root.
- No list of types proves anything about NSEC, RRSIG or a question for every type.

## What comes out

| Verdict | Meaning |
|---|---|
| `nxdomain` | the name doesn't exist |
| `nodata` | there is no record of that type: the name exists without it, or a wildcard answers for the name and has none |
| `insecure` | the zone doesn't sign this part, so it can't be checked |
| `bogus` | nothing is proven |

An answer that a wildcard made gets a check of its own: it is `proven` only when nothing closer to the name exists than the wildcard.

## Opt-out

A zone with many unsigned delegations may leave them out of its NSEC3 records, and marks its records as doing so. A marked record proves less: a name that falls under it may be an unsigned delegation after all. Then a question for DS comes out as `insecure`. Any other verdict stands, but is marked as not authenticated.

## Work limits

Nothing in the resolver calls this check yet. These are the limits it keeps.

Hashing names costs time, and a hostile zone can ask for much of it. One lookup may spend 2,000 rounds of hashing; a hash counts one round plus its iterations. More than that ends the lookup with an error. A zone that asks for more than 50 iterations is treated as unsigned, and nothing of it is hashed. After every 8 hashes the resolver lets other work run.
