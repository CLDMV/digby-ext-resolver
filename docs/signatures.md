# Checking a signature

The resolver can answer one question of DNSSEC: is this record set signed by this key? Whether the key is one to trust, and what a missing record means, are not decided by this code.

## Algorithms

| Number | Algorithm |
|---|---|
| 8 | RSA with SHA-256 |
| 10 | RSA with SHA-512 |
| 13 | ECDSA P-256 with SHA-256 |
| 14 | ECDSA P-384 with SHA-384 |
| 15 | Ed25519 |
| 16 | Ed448 |

Every other algorithm is unsupported, among them 5 and 7 (RSA with SHA-1). Each of the six counts as supported only once a published example of it has been checked on the installed Node.

A key, DS record or signature of an unsupported algorithm is treated as if it were not there. A zone whose DS records have only unsupported algorithms or digest types can't be checked, the same as an unsigned zone.

A DNSKEY record is also left out when its protocol is not 3, when it lacks the zone key flag or has the revoke flag, when an RSA modulus is shorter than 1024 bits or longer than 4096, or an RSA exponent longer than 5 octets. DS digests of SHA-256 and SHA-384 are used; SHA-1 only when a set has neither. When DS records name a key that is left out for one of these reasons and no other key fits, the zone fails the check: it does not count as unsigned.

## Dates

A signature is accepted from five minutes before its inception until five minutes after its expiration, by the machine's clock. The two times are 32-bit numbers that wrap in 2106 and are compared as such.

## Sets that can't be checked

The signed form of a record set writes the names inside some old types (MINFO, RP, AFSDB and others) in lower case. These types are held as raw octets, and one that arrives with a compressed name can't be put into the signed form. Such a set is treated like one with a wrong signature: in a signed zone it is an error, not an unsigned answer.
