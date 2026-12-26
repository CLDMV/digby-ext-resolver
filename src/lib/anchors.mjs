/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/anchors.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The root's keys, the start of every DNSSEC chain: built in as DS records, fetched from the root, checked against the
 * ones that are trusted (follow.mjs) and fetched again in time (RFC 4035 5.2, RFC 5011 2.3). And the root's SOA record every hour,
 * whose signature moves Digby's time.
 *
 * A Digby that slept through a change of the root's keys says `lost`: then, and only then, a key may be offered (`offer`). It counts
 * only when the root's own key set has it and is signed by it.
 *
 * One round is one call: `. DNSKEY` over TCP, at another address of the root for each try and once over UDP when TCP brought nothing,
 * then `. SOA`. Or only `. SOA`, while the key set in hand is good. `ask.mjs` and the root decide who is really the root.
 *
 * `later(ms, fn)` runs the next round and returns what cancels it. This file sets no timer of its own, but for the deadline of
 * whoever waits in `ready`.
 */

import { rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { flag } from "./dnskey.mjs";
import { createFollow, delegation } from "./follow.mjs";
import { createWaiting, inOrder, rootServer } from "./hints.mjs";
import { limits } from "./limits.mjs";
import { doubled } from "./servers.mjs";
import { sets } from "./sets.mjs";
import { dated, near } from "./verify.mjs";

const { anchors: rules, check, edns, probe, time: clockRules, wait } = limits;

/** The time of one round: every question at its longest wait, the TCP and UDP tries of the keys and the tries of the SOA. */
const ROUND = (2 * rules.tries + 2) * wait.most;

/* Why nothing is handed out. */
const STOPPED = "the resolver is stopped";
const LOST = "no trusted key of the root fits the keys the root has";
const ENDED = "the key set of the root isn't in date";

/*
 * The root's keys as DS records, from https://data.iana.org/root-anchors/root-anchors.xml: read on 2026-12-23 for the design and on
 * 2026-12-25 again, with the same tags and digests; the same two records are in Debian's dns-root-data package
 * (/usr/share/dns/root.ds), a second source. 20326 is valid from 2017-02-02, 38696 from 2024-07-18.
 */
const PUBLISHED = Object.freeze([
	Object.freeze({ tag: 20326, algorithm: 8, digestType: 2, digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D" }),
	Object.freeze({ tag: 38696, algorithm: 8, digestType: 2, digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16" })
]);

/** The built-in keys as DS records of the codec's shape. */
export function builtIn() {
	return PUBLISHED.map(delegation);
}

/** The root's own set of a type in the answer section, with its signatures, or null. */
function atRoot(message, wanted) {
	const { key } = wire().domain;
	const { RRSIG } = wire().constants.type();
	const IN = wire().constants.class().IN;
	const records = message.answers.filter(
		(record) => record.class === IN && key(record.name) === "" && (record.type === wanted || (record.type === RRSIG && record.data.typeCovered === wanted))
	);
	return sets(records).find((set) => set.type === wanted && set.records.length > 0) ?? null;
}

/** How many records of a type, and signatures over it, the answer section has. Counted before anything is done with them. */
function counts(message, wanted) {
	const { RRSIG } = wire().constants.type();
	let records = 0;
	let signatures = 0;
	for (const record of message.answers) {
		if (record.type === wanted) records++;
		else if (record.type === RRSIG && record.data.typeCovered === wanted) signatures++;
	}
	return { records, signatures };
}

/**
 * @param {object} options `ask` is `createAsk`'s, `root` `createRoot`'s, `keys` and `verify` R7's (`verify` made with `time` as its
 *   clock), `time` `createTime`'s, `store` the resolver's memory, `ds` the built-in records unless a test passes its own, `memory`
 *   where the changes of the root's keys are kept and `follow` the follower itself (follow.mjs), one for every set of the resolver, `ipv6` the setting. `later(ms, fn)` returns a function that cancels it. `world()` gives the start of where.mjs when forwarders take every
 *   name, null when Digby asks the root itself; left out it is always the root. `lost(reason)` is told after each round that ended in the
 *   state `lost`.
 */
export function createAnchors({
	ask,
	root,
	keys,
	verify,
	time,
	store,
	random,
	later,
	ds = builtIn(),
	memory,
	follow = createFollow({ keys, verify, time, memory, ds }),
	ipv6 = "auto",
	world,
	lost
}) {
	const waiting = createWaiting({ clock: time });
	/** Those who wait in `strict` and `late`. */
	const lateWaiting = createWaiting({ clock: time });
	/** A key set that is right but has ended: for `late` alone. It never goes into the store. */
	let aside = null;
	/** Aborted by `stop`: what runs hangs on it. `start` makes a new one. */
	let life = new AbortController();
	let started = false;
	let stopped = false;
	/** The life whose round is running, so that one round runs at a time. */
	let running = null;
	/** The call of the round that runs. */
	let current = null;
	/** The round that runs or ran last, as a promise: an offer waits for it. */
	let ongoing = null;
	/** The offers, one after another. */
	let offers = Promise.resolve();
	/** The life in which a key is being tried: no round begins meanwhile. */
	let offering = null;
	/** Did a round want to run meanwhile? */
	let skipped = false;
	let cancel = null;
	/** When the planned round runs, when the keys are due and when the SOA is, on time.now(). */
	let dueAt = 0;
	let keysAt = 0;
	let soaAt = 0;
	/** The pause after the last round that left no set, 0 after a good one. */
	let pause = 0;
	let proven = null;
	/** What the rounds have found, for `status`: whether the set is still good is asked anew each time. */
	let last = { state: "none", reason: null, since: null };

	const kept = () => store.root.get()?.keys ?? null;

	/** Until the algorithms are proven, `keys` supports nothing: every set would look as if no DS fitted. Once, for everybody. */
	const proved = () => (proven ??= (async () => keys.prove())().catch(() => {}));

	/** What every check needs, wherever its chain begins: the algorithms' own check, and the stored time for the dates. */
	const based = () => Promise.all([proved(), time.load()]);

	/**
	 * Which signatures of a key set are in date now, or with a `span` at some moment of it, and when none is, why. The one place that
	 * says so.
	 */
	function dateCheck(signatures, span) {
		const now = span?.from ?? time.wall();
		const out = signatures.map((signature) => dated(signature, now, span?.to));
		return { now, good: signatures.filter((signature, i) => out[i] === null), reason: out[0] };
	}

	/**
	 * The signatures of a key set that count: `vouched` are those of a key that is still trusted, `good` those of them in date now, and
	 * when none is, `reason` says why.
	 */
	function counting(signatures, span) {
		const vouched = signatures.filter((signature) => follow.trusts(signature.by));
		if (vouched.length === 0) return { now: time.wall(), vouched, good: [], reason: "revoked" };
		return { vouched, ...dateCheck(vouched, span) };
	}

	/** Without the keys that have revoked themselves: an older set, or one from before the revocation, still lists them. */
	const living = (loaded) => Object.freeze(loaded.filter((entry) => !follow.revoked(entry.record)));

	/** A key set when it is usable now, or with a `span` at some moment of it, or null. */
	function usable(held, span) {
		if (held === null) return null;
		const { now, good } = counting(held.signatures, span);
		if (good.length === 0) return null;
		const end = Math.max(...good.map((signature) => near(signature.expiration, now)));
		return { keys: living(held.keys), signed: held.signed, ttl: good[0].originalTtl, end };
	}

	/** The key set in hand when it is usable now, or null. */
	const inDate = () => usable(kept());

	/** Is it lost now? `status()` says the same: a set that is in date again, after the clock was put right, ends it. */
	const isLost = () => last.state === "lost" && inDate() === null;

	/** What `late` may have: the set in date, or else one that was in date at some moment of the time's span. */
	function spare() {
		const set = inDate();
		// What two addresses have shown to be lost serves nobody. This is the one place that says so for a set that has ended.
		if (set !== null || last.state === "lost") return set;
		const span = time.span();
		return span === null ? null : (usable(aside, span) ?? usable(kept(), span));
	}

	/** What `ready` gives of a set. */
	const handed = ({ keys, end }) => ({ keys, end });

	function become(state, reason) {
		last = { state, reason, since: last.state === state ? last.since : time.wall() };
	}

	/* ---- asking ---- */

	/** A round that was stopped goes no further. */
	function alive(round) {
		if (round.signal.aborted) throw rejection("unready", STOPPED);
	}

	/**
	 * Ask the root's addresses one after another until `judge` makes something of a reply. Every question starts at the next address.
	 * One that may not be asked, or whose family was shut meanwhile, is no try.
	 */
	async function each(round, type, { transport = "udp", size = edns.size, tries = rules.tries }, judge) {
		let tried = 0;
		for (let looked = 0; looked < round.order.length && tried < tries; looked++) {
			const server = round.order[round.at++ % round.order.length];
			// Left out before it counts as a try. `one` asks the same again when it sends, since a family can be shut in between.
			if (ask.barred(round.call, server)) continue;
			const out = await ask.one(round.call, { name: ".", type, server, cut: ".", transport, size });
			alive(round);
			if (out.next === "off") continue;
			tried++;
			if (out.reply === undefined) continue;
			const made = await judge(out.reply.message, server);
			if (made !== null) return made;
		}
		return null;
	}

	/** Which signatures of a set of the root are good under these keys, dates aside. */
	async function signedBy(round, set, loaded) {
		const good = [];
		for (const signature of set.signatures) {
			const { keyTag, algorithm } = signature.data;
			const tagged = loaded.filter((entry) => entry.tag === keyTag && entry.algorithm === algorithm).slice(0, check.tag);
			for (const key of tagged) {
				const out = await verify.check(round.call, { owner: ".", type: set.type, records: set.records, signature, zone: ".", key, dates: false });
				alive(round);
				if (!out.ok) continue;
				good.push({ data: signature.data, key });
				break;
			}
		}
		return good;
	}

	/** The signatures of the root's SOA that are good under these keys, or null; `heard`: did a reply come at all? */
	async function rootSoa(round, loaded) {
		const { SOA } = wire().constants.type();
		let heard = false;
		const signatures = await each(round, SOA, {}, async (message) => {
			heard = true;
			const count = counts(message, SOA);
			// The root has one SOA record: a reply with more is of no use, and every one would be sorted for each check.
			if (count.records > 1 || count.signatures > check.set) return null;
			const set = atRoot(message, SOA);
			if (set === null) return null;
			const good = await signedBy(round, set, loaded);
			return good.length > 0 ? good.map((signature) => signature.data) : null;
		});
		return { signatures, heard };
	}

	/** Those of these SOA signatures that began while a signature of the key set was in date. */
	const fitting = (keySignatures, soa) => soa.filter((signature) => keySignatures.some((other) => dated(other, signature.inception) === null));

	/**
	 * Move Digby's time by those of these SOA signatures that began while a signature of the key set was in date. A key set that
	 * wasn't in date then proves nothing by it.
	 * @param {boolean} forwarded - a forwarder gave the SOA
	 * @returns {boolean} whether one did
	 */
	function prove(keySignatures, soa, forwarded) {
		const proving = fitting(keySignatures, soa);
		// The time drops any that began before the newest one.
		for (const { inception, expiration } of proving) time.root(inception, expiration, { forwarded });
		return proving.length > 0;
	}

	/**
	 * What a key set is worth: null when no trusted DS names any of its keys, otherwise its records and keys, the signatures that are
	 * good under a named key with their dates aside (none: its signature is wrong), each with the fingerprint of its key in `by`, and
	 * those fingerprints in `signed`. A round first looks for keys that revoke themselves in it. A round with `records` of its own goes
	 * by those instead of the trusted ones: the try of an offered key.
	 */
	async function judged(round, set) {
		if (round.keeps) {
			await follow.revoke(round.call, set);
			alive(round);
		}
		const loaded = living(keys.load(keys.sift(set.records)));
		const trusted = keys.sift(round.records ?? follow.trusted());
		const matching = [...new Set(trusted.flatMap((record) => keys.match(".", [record], loaded)))];
		if (matching.length === 0) return null;
		const signatures = (await signedBy(round, set, matching)).map(({ data: { inception, expiration, originalTtl }, key }) => ({
			inception,
			expiration,
			originalTtl,
			by: keys.fingerprint(key.record).digest
		}));
		return { records: set.records, keys: loaded, signatures, signed: [...new Set(signatures.map(({ by }) => by))] };
	}

	/** The key set of a reply and what it is worth ({@link judged}), or null when the reply is of no use for it. */
	async function keySet(round, message) {
		const { DNSKEY } = wire().constants.type();
		const count = counts(message, DNSKEY);
		if (count.records > check.keys || count.signatures > check.set) return null;
		const set = atRoot(message, DNSKEY);
		return set === null ? null : { set, found: await judged(round, set) };
	}

	/**
	 * Is this set signed by strangers only? As it came it is no good under any trusted key, dates aside, and it is signed by a key of
	 * its own. A set that nobody signed, or whose signature is wrong, isn't one.
	 * @param {object|null} found what {@link judged} made of it
	 */
	async function strange(round, set, found) {
		if (found !== null && found.signatures.length > 0) return false;
		const own = living(keys.load(keys.sift(set.records))).filter((entry) => entry.flags & flag.sep);
		return (await signedBy(round, set, own)).length > 0;
	}

	/** `. DNSKEY` and `. SOA`: `{ good }`, `{ lost: reason }` or `{ reason }`. */
	async function fetchKeys(round) {
		const { DNSKEY } = wire().constants.type();
		/** The addresses whose set is a stranger's, and whether any set of this round had a trusted key. */
		const strangers = new Set();
		let named = false;
		/** Did a reply say anything else? With forwarders each one that answers has to say so. */
		let otherwise = false;
		let heard = false;
		let reason = "unanswered";

		async function judge(message, server) {
			heard = true;
			const made = await keySet(round, message);
			if (made !== null && (await strange(round, made.set, made.found))) {
				// The page names the clock first where nothing in the set is in date by it.
				reason = dateCheck(made.set.signatures.map(({ data }) => data)).good.length > 0 ? "unmatched" : "clock";
				strangers.add(server.address);
				return !round.forwarded && !named && strangers.size >= 2 ? { lost: reason } : null;
			}
			otherwise = true;
			if (made === null) return null;
			const { set, found } = made;
			named ||= found !== null;
			if (found === null || found.signatures.length === 0) {
				// With no signature at all the server left them out: a forwarder that doesn't do DNSSEC.
				reason = set.signatures.length === 0 ? "unsigned" : "signature";
				return null;
			}
			// Asked for each set anew: only an SOA that this set's own keys signed may be held against this set's dates.
			let soa = null;
			try {
				soa = (await rootSoa(round, found.keys)).signatures;
			} catch {
				// A key set without the SOA is used all the same: the time then stays where it was.
				alive(round);
			}
			// The time first: the dates of the key set are then judged by a clock that may just have moved.
			if (soa !== null) prove(found.signatures, soa, round.forwarded);
			alive(round);
			const { good, reason: why } = counting(found.signatures);
			if (good.length === 0) {
				const span = time.span();
				if (span !== null && usable(found, span) !== null) aside = found;
				reason = why;
				return null;
			}
			return { good: found };
		}

		let made = await each(round, DNSKEY, { transport: "tcp" }, judge);
		if (made === null && !heard) {
			// Some networks block TCP on port 53.
			const large = { size: edns.large, tries: 1 };
			made = await each(round, DNSKEY, large, judge);
			// "Lost" takes two addresses: a second one is asked only when the first one's set was a stranger's. With forwarders, the others.
			if (made === null && !named && strangers.size === 1) {
				made = await each(round, DNSKEY, round.forwarded ? { ...large, tries: rules.tries - 1 } : large, judge);
			}
		}
		// With forwarders every one that answered has to have said so, one alone if there is one alone.
		if (made === null && round.forwarded && strangers.size > 0 && !otherwise) made = { lost: reason };
		return made ?? { reason };
	}

	/**
	 * Is one of the offered keys withdrawn? "stored": it is known as revoked, from now on too when it has the mark "revoked" in this
	 * set and signed the set itself. "marked": it only has the mark, which anybody on the way can put there.
	 * @param {object} round `records` are the offered DS records
	 * @returns {Promise<"stored" | "marked" | null>}
	 */
	async function withdrawn(round, set) {
		const offered = round.records;
		const revoked = (record) => follow.revoked(record);
		const theirs = set.records.filter((record) => {
			if (!keys.supports(record.data.algorithm)) return false;
			// The mark changes the digest, so the key is looked for without it.
			const unmarked = { ...record, data: { ...record.data, flags: record.data.flags & ~flag.revoke } };
			return keys.match(".", offered, keys.load([unmarked])).length > 0;
		});
		await follow.revoke(round.call, set, theirs);
		alive(round);
		if (offered.some(revoked) || theirs.some(revoked)) return "stored";
		return theirs.some((record) => (record.data.flags & flag.revoke) !== 0) ? "marked" : null;
	}

	/** Why an offered key isn't taken, from the least that was found out to the most. */
	const FURTHER = ["unanswered", "absent", "unsigned", "clock"];

	/**
	 * One round for an offered key: `. DNSKEY` and `. SOA` under the offered records. Nothing of it is kept but a key's own revocation.
	 * @returns {Promise<{ made: { set: object, found: object, soa: object[], signed: Set<string> } } | { reason: string }>} `signed`:
	 *   the digests of the offered keys whose own signature of the set is in date
	 */
	async function fetchOffered(round) {
		const { DNSKEY } = wire().constants.type();
		let heard = false;
		let reason = "unanswered";
		/** How many addresses gave the key with the mark on it, and did any other give a set to go by? */
		let marks = 0;
		let otherwise = false;
		const note = (next) => {
			otherwise = true;
			if (FURTHER.indexOf(next) > FURTHER.indexOf(reason)) reason = next;
			return null;
		};

		async function judge(message) {
			heard = true;
			const read = await keySet(round, message);
			if (read === null) return null;
			const { set, found } = read;
			const gone = await withdrawn(round, set);
			if (gone === "stored") return { reason: "revoked" };
			// Never taken from such a set. That it is withdrawn takes its own signature, a second address, or that no other says anything else.
			if (gone === "marked") return ++marks >= 2 ? { reason: "revoked" } : null;
			if (found === null) return note("absent");
			if (found.signatures.length === 0) return note("unsigned");
			const soa = (await rootSoa(round, found.keys)).signatures;
			if (soa === null) return note("unanswered");
			// Dates come last, as at a cold start: the SOA gives a time that has certainly passed, and a clock far behind is no obstacle.
			const now = time.wall();
			const at = Math.max(now, ...fitting(found.signatures, soa).map((signature) => near(signature.inception, now)));
			const inDateThen = (signatures) => dateCheck(signatures, { from: at, to: at }).good.length > 0;
			const signed = new Set(found.signatures.filter((signature) => inDateThen([signature])).map(({ by }) => by));
			if (signed.size === 0 || !inDateThen(soa)) return note("clock");
			return { made: { set, found, soa, signed } };
		}

		let out = await each(round, DNSKEY, { transport: "tcp" }, judge);
		if (out === null && !heard) out = await each(round, DNSKEY, { size: edns.large }, judge);
		if (out === null && marks > 0 && !otherwise) return { reason: "revoked" };
		return out ?? { reason };
	}

	/**
	 * Try the offered keys and take those that signed the root's set.
	 * @returns {Promise<{ taken: { tag: number, digest: string } | null, reason: string|null }>}
	 */
	async function attempt(mine, records, by) {
		const refused = (reason) => ({ taken: null, reason });
		if (inDate() !== null) return refused("known");
		if (!isLost()) return refused("unclear");
		await Promise.all([proved(), follow.load()]);
		// `take` would say the same: nobody is asked for nothing.
		if (follow.unread()) return refused("unread");
		let out;
		let forwarded;
		let call = null;
		try {
			const from = await whom(mine.signal);
			forwarded = from.forwarded;
			call = ask.begin({ lan: true, checking: true, upkeep: true, ipv6, signal: mine.signal, deadline: time.now() + ROUND });
			current = call;
			out = await fetchOffered({ call, order: from.order(call), forwarded, at: 0, signal: mine.signal, keeps: false, records });
		} catch {
			// The root isn't ready, or the round's time or exchanges are used up.
			out = refused("unanswered");
		} finally {
			if (call !== null) {
				verify.leave(call);
				ask.end(call);
				if (current === call) current = null;
			}
		}
		// A stop: nothing is stored.
		alive(mine);
		if (out.made === undefined) {
			// The set may have had a revocation.
			follow.keep();
			return refused(out.reason);
		}
		const { set, found, soa, signed } = out.made;
		let taken = null;
		let reason = "full";
		for (const entry of found.keys) {
			const { tag, digest } = keys.fingerprint(entry.record);
			if (!signed.has(digest)) continue;
			const no = follow.take(entry.record, by, set.records);
			if (no === null) taken ??= Object.freeze({ tag, digest });
			else reason = no;
		}
		if (taken === null) return refused(reason);
		prove(found.signatures, soa, forwarded);
		follow.keep();
		return { taken, reason: null };
	}

	/** `. SOA` alone, checked with the keys in hand: `{ stale }`, true when those keys don't serve for it. */
	async function fetchTime(round) {
		const set = inDate();
		if (set === null) return { stale: true };
		const { signatures, heard } = await rootSoa(round, set.keys);
		if (signatures === null) return { stale: heard };
		return { stale: !prove(kept().signatures, signatures, round.forwarded) };
	}

	/**
	 * Whom a round asks: the forwarders that take every name, in their order, or else the root's addresses. The one place for it.
	 * @returns {Promise<{ forwarded: boolean, order: (call: object) => object[] }>}
	 */
	async function whom(signal) {
		const forwarders = world?.() ?? null;
		if (forwarders !== null) return { forwarded: true, order: () => forwarders.list };
		const { glue } = await root.ready({ signal });
		const addresses = [...new Set(glue.map((each) => each.address))];
		return { forwarded: false, order: (call) => inOrder(addresses, call, random).map(rootServer) };
	}

	/** One round in a call of its own. */
	async function ran(mine, whole) {
		const trusted = follow.trusted();
		if (trusted.length > 0 && keys.sift(trusted).length === 0) return { reason: "algorithm" };
		const { forwarded, order } = await whom(mine.signal);
		// Upkeep: a round is no client's use of a forwarder.
		const call = ask.begin({ lan: true, checking: true, upkeep: true, ipv6, signal: mine.signal, deadline: time.now() + ROUND });
		current = call;
		try {
			const round = { call, order: order(call), forwarded, at: 0, signal: mine.signal, keeps: true };
			return whole ? await fetchKeys(round) : await fetchTime(round);
		} finally {
			verify.leave(call);
			ask.end(call);
			if (current === call) current = null;
		}
	}

	/* ---- when ---- */

	function schedule(at) {
		cancel?.();
		cancel = null;
		if (!started) return;
		dueAt = at;
		cancel = later(Math.max(0, at - time.now()), () => {
			cancel = null;
			round();
		});
	}

	/** Seconds of the TTL or of the time left on the signature, whichever is less, divided and kept within its bounds. */
	const interval = (bounds, share, set) =>
		Math.max(bounds.least, Math.min(bounds.most, Math.floor(Math.min(set.ttl, set.end - time.wall()) / share))) * 1000;

	/** After a round that asked for the keys. */
	function keysDone(out) {
		const now = time.now();
		soaAt = now + clockRules.root * 1000;
		if (out.good !== undefined) {
			const { records, ...found } = out.good;
			store.root.set({ ...store.root.get(), keys: found });
			aside = null;
			const { good } = counting(found.signatures);
			if (good.length > 0) follow.seen({ records, signatures: good, by: [...new Set(good.map(({ by }) => by))] });
		}
		const set = inDate();
		if (out.good !== undefined && set !== null) {
			pause = 0;
			keysAt = now + interval(rules.renew, rules.share.good, set);
			become("known", null);
			return;
		}
		// A failed round changes no state while the set in hand is still good.
		if (set !== null) {
			keysAt = now + interval(rules.retry, rules.share.failed, set);
			return;
		}
		pause = doubled(pause, rules.empty);
		keysAt = now + pause;
		const revoked = follow.trusted().length === 0;
		if (revoked || out.lost) {
			become("lost", revoked ? "revoked" : out.lost);
			waiting.refuse(LOST);
			lateWaiting.refuse(LOST);
		} else if (last.state !== "lost") {
			// `lost` is what two addresses have shown: only a good key set ends it, and nothing that fails to be one.
			become("none", out.reason);
		}
	}

	/** After a round that asked for the SOA alone. */
	function timeDone(out) {
		const now = time.now();
		soaAt = now + clockRules.root * 1000;
		if (out.stale || inDate() === null) keysAt = now;
	}

	async function round() {
		const mine = life;
		if (!started || running === mine) return;
		if (offering === mine) {
			skipped = true;
			return;
		}
		running = mine;
		const whole = inDate() === null || time.now() >= keysAt;
		let out;
		try {
			ongoing = ran(mine, whole);
			out = await ongoing;
		} catch {
			// The root isn't ready, the round's time or exchanges are used up, or it was stopped.
			out = { reason: "unanswered" };
		}
		if (running === mine) running = null;
		if (mine !== life || stopped) return;
		if (whole) keysDone(out);
		else timeDone(out);
		follow.keep();
		const set = inDate();
		// Whatever the round brought: the set in hand can be in date again because the clock was put right.
		if (set !== null) waiting.give(handed(set));
		const other = spare();
		if (other !== null) lateWaiting.give(handed(other));
		// The SOA isn't asked for without a set.
		schedule(set === null ? keysAt : Math.min(keysAt, soaAt));
		if (whole && isLost()) lost?.(last.reason);
	}

	/** With the next round far off it runs now, once for everybody who asks. From there the pauses for "without a set" apply. */
	function hurry() {
		if (cancel !== null && dueAt - time.now() > rules.empty.most) schedule(time.now());
	}

	/** What `find` gives, at once or when a round brings it to `list`. */
	function handOut(find, list, options) {
		if (stopped) return Promise.reject(rejection("unready", STOPPED));
		const set = find();
		if (set !== null) return Promise.resolve(handed(set));
		if (last.state === "lost") return Promise.reject(rejection("unready", LOST));
		hurry();
		return list.wait(options);
	}

	return Object.freeze({
		/** For a chain that doesn't begin at the root (trust.mjs). */
		based,

		/** Proves the algorithms, reads the stored time, then fetches at once and from then on by `later`. A second start does nothing. */
		start() {
			if (started) return;
			started = true;
			stopped = false;
			if (life.signal.aborted) life = new AbortController();
			const mine = life;
			keysAt = 0;
			pause = 0;
			// The first round, with what it waits for: before it nobody can say whether a key is needed.
			ongoing = Promise.all([based(), follow.load()]).then(() => (mine === life ? round() : undefined));
		},

		/**
		 * What one server gives of the root's keys: for the test of a forwarder, before it is saved. Nothing is kept of it.
		 * @param {object} server with origin "none", so that nothing is noted of it either
		 * @returns {Promise<{ tcp: boolean, dnssec: boolean }>} `dnssec`: a signature of the key set holds under a trusted key, its dates
		 *   aside; `tcp`: it gives the set over TCP too
		 */
		async one(server) {
			await Promise.all([proved(), follow.load()]);
			const { DNSKEY } = wire().constants.type();
			// `stop` ends a test that runs too.
			const { signal } = life;
			const call = ask.begin({ lan: true, isolated: true, checking: true, ipv6, signal, wait: probe.wait });
			const out = { tcp: false, dnssec: false };
			try {
				for (const transport of ["udp", "tcp"]) {
					const { reply } = await ask.one(call, { name: ".", type: DNSKEY, server, cut: ".", transport, size: edns.large });
					if (reply === undefined) continue;
					out.tcp ||= transport === "tcp";
					const made = await keySet({ call, signal }, reply.message);
					out.dnssec ||= made?.found?.signatures.length > 0;
				}
			} finally {
				verify.leave(call);
				ask.end(call);
			}
			return out;
		},

		/**
		 * A key for the root, offered by a person or by IANA's file. Only while `lost`, and only a key that the root's set has and that
		 * signed it. After one is taken a round runs at once, and only that one ends `lost`.
		 * @param {object[]} records DS records
		 * @param {"person"|"iana"} [by]
		 * @returns {Promise<{ taken: { tag: number, digest: string } | null, reason: string|null }>} `reason`: null, `known`, `unclear`
		 *   (neither known nor `lost`), `unread` (what is stored isn't known), `unanswered`, `absent`, `unsigned`, `revoked`, `clock` or
		 *   `full`; rejects with code "unready"
		 */
		offer(records, by = "person") {
			const mine = life;
			const gone = () => stopped || mine !== life;
			const out = offers.then(async () => {
				if (gone()) throw rejection("unready", STOPPED);
				// What a running round brings comes first, and at the start the first one.
				await ongoing?.catch(() => {});
				if (gone()) throw rejection("unready", STOPPED);
				offering = mine;
				skipped = false;
				let done = null;
				try {
					done = await attempt(mine, records, by);
				} finally {
					offering = null;
					if (!gone()) {
						if (done?.taken) {
							cancel?.();
							cancel = null;
							round();
						} else if (skipped) schedule(dueAt);
					}
				}
				return done;
			});
			offers = out.catch(() => {});
			return out;
		},

		/**
		 * Something has changed outside: another set took a key for all of them, or a forwarder is back. Without a set in date the next round
		 * runs now, after one that is running, and the pauses begin anew.
		 */
		again() {
			const mine = life;
			const next = () => {
				if (!started || mine !== life || inDate() !== null) return;
				pause = 0;
				schedule(time.now());
			};
			Promise.resolve(ongoing).then(next, next);
		},

		/** Ends what runs and cancels what `later` gave. The keys stay. */
		stop() {
			if (stopped) return;
			stopped = true;
			started = false;
			life.abort();
			cancel?.();
			cancel = null;
			if (current !== null) verify.leave(current);
			waiting.refuse(STOPPED);
			lateWaiting.refuse(STOPPED);
		},

		/**
		 * The root's keys, at once if there is a set in date, otherwise when a round brings one.
		 * @param {{ deadline?: number, signal?: AbortSignal }} [options] `deadline` on time.now()
		 * @returns {Promise<{ keys: ReadonlyArray<object>, end: number }>} `keys` as `keys.load` gives them, `end` in Unix seconds;
		 *   rejects with code "unready"
		 */
		ready: (options) => handOut(inDate, waiting, options),

		/**
		 * As `ready`, for the strict try of a time server's name: it waits as long as `late` has nothing either, and no longer. Once
		 * there is a set that has ended, it rejects with code "unready", and the time that is left is the late way's.
		 * @param {{ deadline?: number, signal?: AbortSignal }} [options]
		 */
		async strict(options) {
			await handOut(spare, lateWaiting, options);
			const set = inDate();
			if (set !== null) return handed(set);
			hurry();
			throw rejection("unready", ENDED);
		},

		/**
		 * As `ready`, for the names of the time servers: a set that was in date at some moment of `time.span()` is enough.
		 * @param {{ deadline?: number, signal?: AbortSignal }} [options]
		 */
		late: (options) => handOut(spare, lateWaiting, options),

		/**
		 * @returns {{ state: "none"|"known"|"lost", reason: string|null, since: number|null, stored: null|"none"|"unreadable"|"failed", full: boolean,
		 *   anchors: { tag: number, algorithm: number, signed: boolean, state: string, since: number|null }[],
		 *   taken: { tag: number, at: number, by: string } | null }} `since` in Unix seconds; `taken`: a key that was taken over by
		 *   `offer` and that no administrator has noted;
		 *   `signed`: this key signed the set in hand; `stored`: what is wrong with the stored keys; `full`: the newest
		 *   set has a new key that isn't followed, since too many are held
		 */
		status() {
			const set = inDate();
			const { stored, full, keys: held } = follow.status();
			const anchors = held.map(({ tag, algorithm, digest, state, since }) => ({
				tag,
				algorithm,
				signed: set?.signed.includes(digest) === true,
				state,
				since
			}));
			const taken = follow.taken();
			const rest = { stored, full, anchors, taken };
			if (set !== null) return { state: "known", reason: null, since: last.state === "known" ? last.since : null, ...rest };
			if (last.state !== "known") return { ...last, ...rest };
			// The set has ended, or its keys were revoked, since the round that brought it.
			const { now, reason, vouched } = counting(kept().signatures);
			const since = reason === "expired" ? near(vouched[0].expiration, now) : null;
			return { state: "none", reason, since, ...rest };
		}
	});
}
