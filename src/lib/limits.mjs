/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/limits.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Every limit of the resolver, in one place. No other code in this package holds such a number.
 */

/**
 * Freeze an object and everything in it.
 * @param {object} value
 * @returns {object} the same object
 */
function freeze(value) {
	for (const child of Object.values(value)) if (child !== null && typeof child === "object") freeze(child);
	return Object.freeze(value);
}

export const limits = freeze({
	// One call. Counts; `margin` is in milliseconds; `steps` are on top of the name's labels.
	// `time` is what a call without a deadline gets, in milliseconds.
	call: { exchanges: 80, steps: 10, links: 16, repeats: 3, margin: 50, time: 4_000 },
	// Finding a name server's address. Counts; `addresses` are for each family. `listed`: how many entries of a route's list are read
	// to choose the `names` that are used.
	lookup: { depth: 4, together: 2, cut: 4, call: 12, names: 13, addresses: 4, listed: 64 },
	// Counts. Exchanges in flight: `total` in all, `public` to one public address, `route` to one forward or stub address.
	// `mismatched`: replies turned down in one exchange.
	exchange: { total: 1500, public: 50, route: 400, mismatched: 3 },
	// Octets.
	edns: { size: 1232, large: 1452 },
	// Milliseconds.
	// `most` is the setting `timeout` where a call names none. `tcp`: TCP needs two round trips where UDP needs one, so the wait over
	// TCP is that many times as long.
	wait: { first: 800, least: 200, most: 1_500, tcp: 2 },
	// Counts. `down`: different names in a row, unanswered, that put a server last. `names`: different names, unanswered by every
	// server of a cut, that rest the cut. `family`: failures in a row, from different servers, after which an address family is
	// checked. `lower`: servers of a cut that are asked once more in lower case before the question to them is given up.
	health: { down: 3, names: 2, family: 5, lower: 2 },
	// Choosing a server. `spread` and `unknown` are in milliseconds, `other` is a percentage.
	choice: { spread: 100, unknown: 200, other: 5 },
	// How long something is left alone. Milliseconds.
	rest: {
		server: { first: 60_000, most: 300_000 },
		lame: 60_000,
		cut: { first: 5_000, most: 60_000 },
		root: 5_000,
		keys: { first: 5_000, most: 300_000 },
		note: 3_600_000,
		family: { first: 300_000, most: 3_600_000 },
		gap: 10_000
	},
	// How long something is kept. Seconds, like a TTL.
	keep: { least: 60, most: 86_400, negative: 3_600, health: 900, proof: 10_800 },
	// Priming the root. Milliseconds: `empty` between rounds while there is no set, and between checks of a shut family while no
	// family is seen to be redirected; `pause` after a failed round with a set, and `pause.first` is also the minute between checks of
	// a shut family and between checks started by a reply of a top-level domain's server; `check` is the time of one check of a
	// family. `renew` is a percentage of the NS TTL, which counts as at least `life.least` and at most `life.most` seconds. Counts:
	// `probes` addresses of one family a probe asks; `signs` addresses with a sign that start the check of a family, also the number
	// of addresses a check asks at once, and of foreign replies that shut a family or take it out of one question.
	prime: {
		empty: 5_000,
		pause: { first: 60_000, most: 3_600_000 },
		renew: 75,
		life: { least: 3_600, most: 604_800 },
		probes: 2,
		signs: 2,
		check: 2_000
	},
	// QNAME minimisation. Counts of labels and steps.
	minimise: { single: 4, most: 10 },
	// Kept proofs that names don't exist: the memory of their own is one part in `part` of the whole, and `records` are the NSEC
	// records of one zone. Counts.
	proofs: { part: 8, records: 64 },
	// The names that failed their check, kept for whoever looks. A count.
	bogus: { list: 20 },
	// DNSSEC checking. Counts; `tolerance` is in seconds. `covers`: NSEC records looked at that cover the same name.
	// `records` in one set, `prepared` records put into signed octets in one call, `proofs` sets of one reply's denial looked at,
	// `young` milliseconds: what was learnt less long ago isn't asked for again when it fails.
	check: {
		signatures: 100,
		failed: 16,
		together: 2,
		set: 8,
		tag: 4,
		keys: 32,
		parents: 8,
		rounds: 2_000,
		iterations: 50,
		pause: 8,
		tolerance: 300,
		covers: 4,
		records: 500,
		prepared: 5_000,
		proofs: 12,
		young: 10_000
	},
	// RSA keys. `bits` are bits of the modulus, `exponent` is in octets. 5, because BIND's old "large exponent"
	// 4294967297 has 5 octets, and a zone whose DS records name only such a key would fail its check. A longer one is
	// still refused: a large exponent makes every check with the key expensive.
	rsa: { bits: { least: 1024, most: 4096 }, exponent: 5 },
	// Entries in a lookup's trace.
	trace: { steps: 200 },
	// The memory. `outside` is the percentage of its size that the outside may hold, `top` the percentage of a side up to which the
	// entries of top-level names are pushed out last, `entry` the most one entry may count in
	// octets, `questions` the most `address` questions one entry may depend on, `depth` how deeply a value may be nested.
	// `read`: how long a stored value of the clock is waited for, in milliseconds.
	memory: { outside: 25, top: 50, entry: 262_144, questions: 64, depth: 8, read: 2_000 },
	// What the memory counts, in octets: `entry` for each entry, `letter` for each character of a string or a key, `string`,
	// `list`, `object` and `key` (a KeyObject) for each of those, `item` and `field` for each place in a list or an object,
	// `bytes` for a byte array, `large` in place of `small` above `edge` octets of its own.
	cost: {
		entry: 900,
		letter: 2,
		string: 40,
		list: 200,
		item: 16,
		object: 40,
		field: 16,
		bytes: { small: 256, large: 384, edge: 64 },
		key: 2048
	},
	// The most records of answer and authority a reply may have to be read. A count.
	reply: { records: 2048 },
	// A referral. The most DS, NSEC, NSEC3 and RRSIG records kept with a cut, together.
	referral: { records: 32 },
	// The root's keys. `tries`: root addresses one question of a round goes to. `empty`: milliseconds between rounds while there is no
	// set in date. `renew` after a good round and `retry` after a failed one with a set in hand are seconds, and `share` is what the TTL
	// and the time left on the signature are divided by for each (RFC 5011 2.3). `hold`: seconds a new key is in the set before it is
	// trusted (RFC 5011 2.4.1); `gap`: the most seconds between the starts of two sets that count for that, so that none was missed;
	// `held`: keys kept in all, a count.
	anchors: {
		tries: 4,
		empty: { first: 5_000, most: 60_000 },
		renew: { least: 3_600, most: 1_296_000 },
		retry: { least: 3_600, most: 86_400 },
		share: { good: 2, failed: 10 },
		hold: 2_592_000,
		gap: 1_296_000,
		held: 16
	},
	// IANA's file of the root's keys (takeover.mjs). `after`: seconds without a good root set before it is asked for; `size`: the
	// most octets taken; `wait` for one request and `least` between one and the next by the button, milliseconds; `retry`: the pause
	// after a request, doubling, milliseconds.
	takeover: { after: 5_184_000, size: 65_536, wait: 20_000, least: 60_000, retry: { first: 300_000, most: 86_400_000 } },
	// Digby's time, seconds. `root`: between two looks at the root's SOA. `store`: the newest one is
	// written when it began that much later than the one stored. A time server's difference (difference.mjs): a `jump` of the machine's
	// clock ends it; a correction forward of more than `free` needs a root signature within `confirm`; `near` is how far after the root
	// line one server is enough, half a day between publications and two hours, and takes the place of `free` in forward mode; what an
	// administrator said covers `drift` more for each day. A time server's name answered while the clock is wrong (rescue.mjs) has no
	// TTL above `ttl`, and the last `rescued` of those names are listed. The dates taken for it end `reach` after the root line at the
	// latest, ten years: a signature's dates have 32 bits, and a far end further off would read as before the line.
	time: { root: 3_600, store: 86_400, jump: 1, free: 10_800, near: 50_400, confirm: 86_400, drift: 17, ttl: 60, rescued: 5, reach: 315_360_000 },
	// Names that `hidden` stopped, listed in the status. A count.
	hidden: { list: 20 },
	// An administrator's entries for one domain. `longest`: seconds its check may be off; `lines` of keys in one entry; `list`
	// entries in all; `every` seconds between two rounds of the repair check, and so many `good` ones in a row end an entry; `again`:
	// seconds between two tries to take away one whose time is over; `names` below an entry that clients asked for are remembered.
	trust: { longest: 604_800, lines: 8, list: 64, every: 3_600, good: 2, again: 60, names: 100 },
	// A forwarder's test counts this long when its list is saved. Milliseconds.
	forward: { tested: 600_000 },
	// Names that only a forwarder in the home knows. Counts: `names` in all; `addresses` remembered for each forwarder; an address
	// given under more than `domains` domains is a block page.
	homes: { names: 64, addresses: 64, domains: 3 },
	// The check of a configured server. Milliseconds; `silent` counts checks in a row and `together` checks at once; `forget` is in
	// seconds. `again` stands in for `idle` until a check has passed.
	// `unanswered`: so many different names, over at least `over`, take a forwarder that answers no check as down.
	probe: {
		wait: 1_500,
		every: 5_000,
		silent: 2,
		idle: 3_600_000,
		again: 60_000,
		forget: 86_400,
		copy: 60_000,
		together: 16,
		unanswered: { names: 5, over: 10_000 }
	},
	// Servers that ask Digby back. Milliseconds; `names` counts test names that are out at once.
	back: { keep: 7_200_000, every: 3_600_000, again: 60_000, names: 256 },
	// The resolver as a whole. Milliseconds: `drain` is how long the calls of a set that was replaced may take, `network.every` how
	// often the machine's addresses are looked at.
	drain: 10_000,
	network: { every: 30_000 }
});
