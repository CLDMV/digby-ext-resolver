# The root's keys

DNSSEC signatures are checked from the top down, starting at the keys of the DNS root. The resolver has to know which keys those are before it can trust anything the network says, so their fingerprints (DS records) are built in.

## What is built in

The two records in [root-anchors.xml](https://data.iana.org/root-anchors/root-anchors.xml), the file in which IANA publishes the root's keys:

- key tag 20326, in use since February 2, 2017;
- key tag 38696, published as valid from July 18, 2024.

A match with either one is enough.

## How the keys are fetched and checked

At its start the resolver asks a root server for the root's keys, over TCP, and over UDP if nothing comes over TCP. The reply is used when one of its keys matches a built-in record, that key's signature over the whole set is good, and the signature is in date.

While a set is in date it stays in use, even if fetching a new one fails. It is fetched again after half of the shorter of two times: how long the set may be kept, and how long its signature still lasts. That is at least an hour and at most 15 days. After a failure it is tried again after a tenth of that time, at least an hour and at most a day. Without a set in date it is tried again after 5 seconds, then after longer pauses up to a minute.

## When the built-in keys don't fit

The root changes its keys rarely and announces it long before. If the keys that arrive from two different addresses match neither built-in record, the resolver takes it that its own records are out of date (or that something on the way to the root replaces the keys), and hands out no keys. That is what "Digby's root keys are out of date" means. No reply, or a reply with a wrong or ended signature, is never taken for that. The resolver goes on asking, and only a set of keys that passes the checks ends this state.

## When the machine's clock is wrong

A signature has a start and an end date, so checking one needs the time. Many small machines have no clock that runs while they are off.

The root signs its SOA record anew all the time, and the resolver asks for it every hour. The start of the newest good signature over it is a time that has certainly passed. The resolver never takes the time to be earlier than that, plus how long the machine has run since. Before it has seen such a signature, it takes December 22, 2026 as the earliest possible date. The machine's own clock is never changed, and where it is right, it is the time used.

This helps with a clock that is behind. A clock that is ahead by more than a signature lasts makes good signatures look ended.
