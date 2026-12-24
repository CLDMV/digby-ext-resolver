/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/denial.mjs
 *	@Date: 2026-12-24T04:01:14-08:00 (1798113674)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T04:01:14-08:00 (1798113674)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is it proven that a name or a type doesn't exist? NSEC (RFC 4035 5.4) and NSEC3 (RFC 5155 8), with the
 * corrections of RFC 6840 4. It takes only record sets whose signature was found good, and checks no signature itself.
 * The verdict comes from the records: the reply's rcode, which nobody signs, is not given to it.
 */

import { createHash } from "node:crypto";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { expanded } from "./verify.mjs";

const same = (a, b) => wire().domain.equal(a, b);
const within = (name, zone) => wire().domain.within(name, zone);
const count = (name) => wire().domain.count(name);
const last = (name, labels) => wire().domain.last(name, labels);
const before = (a, b) => wire().domain.compare(a, b) < 0;
const wildcardAt = (encloser) => (encloser === "." ? "*." : `*.${encloser}`);

/** Does an NSEC, or an NSEC3 by its hashes, cover? The owner and the next one are not covered. */
export const covers = Object.freeze({
	/** The last NSEC of a zone, whose next name is not after its owner, covers all that is after the owner. */
	nsec: (owner, next, name) => before(owner, name) && (!before(owner, next) || before(name, next)),
	/** The last NSEC3 covers what is after its owner or before the next one. */
	nsec3(owner, next, hash) {
		const after = Buffer.compare(owner, hash) < 0;
		const short = Buffer.compare(hash, next) < 0;
		return Buffer.compare(owner, next) < 0 ? after && short : after || short;
	}
});

/** Does an NSEC show, by its next name, that `name` or names below it exist? */
const showsBelow = (record, name) => within(record.next, name);

/** Does this rest on an opt-out record? */
const optedOut = (covering) => covering.some((record) => record.optout);

/** NS without SOA: the record is from the parent's side of a zone cut. */
const delegation = (types) => {
	const { NS, SOA } = wire().constants.type();
	return types.includes(NS) && !types.includes(SOA);
};

/** A record at a zone cut or a DNAME says nothing about the names below its owner (RFC 6840 4.1). */
const silent = (types) => delegation(types) || types.includes(wire().constants.type().DNAME);

/** Does the bitmap of a record at `name` deny `type` there? */
function denies(types, type, name) {
	const { NSEC, RRSIG, ANY, DS, SOA, CNAME } = wire().constants.type();
	if (type === NSEC || type === RRSIG || type === ANY) return false;
	// DS is the parent's: a record with SOA is the child's, but the root has no parent. At a cut, DS is all the parent says.
	if (type === DS ? types.includes(SOA) && !same(name, ".") : delegation(types)) return false;
	return !types.includes(type) && !types.includes(CNAME);
}

/** The one place rounds of hashing are counted, before the hashing is done. */
function spend(work, rounds) {
	if (work.rounds + rounds > limits.check.rounds) {
		const err = new Error(`denial: more than ${limits.check.rounds} rounds of hashing in one call`);
		err.code = "limit";
		throw err;
	}
	work.rounds += rounds;
}

/** The sets the records came in. */
const setsOf = (records) => [...new Set(records.map((record) => record.set))];

const answer = (verdict, { optout = false, cut = null, encloser = null, records = [] } = {}) => ({
	verdict,
	optout,
	cut,
	encloser,
	used: setsOf(records)
});
const bogus = () => answer("bogus");

/** For type DS with "nodata": whether NS is there. */
const cutOf = (type, ns) => (type === wire().constants.type().DS ? ns : null);

/** Records at the name itself: every one has to deny the type. */
function nodata(matched, name, type) {
	if (!matched.every((record) => denies(record.types, type, name))) return bogus();
	const { NS } = wire().constants.type();
	return answer("nodata", { cut: cutOf(type, matched.some((record) => record.types.includes(NS))), records: matched });
}

/**
 * No name, or only a wildcard: what stands at `*.` of the closest encloser? NXDOMAIN and wildcard NODATA, for both kinds.
 * @param {(record: object) => boolean} [below] - does a covering record show that names exist below the wildcard?
 */
function atWildcard({ star, type, matched, covering, encloser, records, optout = false }, below = () => false) {
	const rests = (more) => ({ optout, encloser, records: [...records, ...more] });
	const empty = (more) => answer("nodata", { ...rests(more), cut: cutOf(type, false) });
	if (matched.length > 0) return matched.every((record) => denies(record.types, type, star)) ? empty(matched) : bogus();
	if (covering.length === 0) return bogus();
	// A wildcard that has only names below it exists (RFC 4592 2.2.2): there is no data, but it isn't NXDOMAIN.
	const ent = covering.filter(below);
	return ent.length > 0 ? empty(ent) : answer("nxdomain", rests(covering));
}

/**
 * The NSEC records that cover a name and may speak about it. A zone has one for each name; a hostile one can sign thousands
 * into one reply, and each taken here costs a pass over all of them.
 */
const nsecOver = (records, name) =>
	records
		.filter((record) => covers.nsec(record.owner, record.next, name) && !(silent(record.types) && within(name, record.owner)))
		.slice(0, limits.check.covers);

/**
 * The closest encloser by a covering NSEC: the longest name above `name` that its owner or its next name is at or below.
 * The owner itself can be it.
 */
function nsecEncloser(name, { owner, next }) {
	for (let labels = count(name) - 1; labels > 0; labels--) {
		const above = last(name, labels);
		if (within(owner, above) || within(next, above)) return above;
	}
	return ".";
}

function nsecProof(records, name, type) {
	const at = (other) => records.filter((record) => same(record.owner, other));
	const matched = at(name);
	if (matched.length > 0) return nodata(matched, name, type);
	for (const cover of nsecOver(records, name)) {
		// Names exist below it: it is there, with no types.
		if (showsBelow(cover, name)) return answer("nodata", { cut: cutOf(type, false), records: [cover] });
		const encloser = nsecEncloser(name, cover);
		const star = wildcardAt(encloser);
		const found = atWildcard(
			{ star, type, matched: at(star), covering: nsecOver(records, star), encloser, records: [cover] },
			(record) => showsBelow(record, star)
		);
		if (found.verdict !== "bogus") return found;
	}
	return bogus();
}

/** The one salt and iteration count of the NSEC3 records, or the verdict that ends it without hashing. */
function parameters(records) {
	const [first] = records;
	if (records.some((record) => record.iterations !== first.iterations || !record.salt.equals(first.salt))) return { end: bogus() };
	if (first.iterations > limits.check.iterations) return { end: answer("insecure", { records }) };
	return { salt: first.salt, iterations: first.iterations };
}

/** RFC 5155 5, remembered for the call. */
async function hashName(work, pause, name, { salt, iterations }) {
	const octets = wire().domain.octets(name);
	const key = `${Buffer.from(octets).toString("hex")}/${salt.toString("hex")}/${iterations}`;
	const known = work.hashes.get(key);
	if (known) return known;
	spend(work, 1 + iterations);
	let digest = createHash("sha1").update(octets).update(salt).digest();
	for (let i = 0; i < iterations; i++) digest = createHash("sha1").update(digest).update(salt).digest();
	work.hashes.set(key, digest);
	if (work.hashes.size % limits.check.pause === 0) await pause();
	return digest;
}

/** The NSEC3 records that match a name, and those that cover it. */
function lookup(work, pause, records, params) {
	return {
		async at(name) {
			const hash = await hashName(work, pause, name, params);
			return records.filter((record) => record.hash.equals(hash));
		},
		async over(name) {
			const hash = await hashName(work, pause, name, params);
			return records.filter((record) => covers.nsec3(record.hash, record.next, hash));
		}
	};
}

/** The closest encloser by NSEC3: the first name above `name`, going up to the zone, that a record matches (RFC 5155 8.3). */
async function nsec3Encloser(name, zone, at) {
	for (let labels = count(name) - 1; labels >= count(zone); labels--) {
		const encloser = last(name, labels);
		const matched = await at(encloser);
		if (matched.length > 0) return { encloser, matched, closer: last(name, labels + 1) };
	}
	return null;
}

async function nsec3Proof(work, pause, records, { zone, name, type }) {
	const params = parameters(records);
	if (params.end) return params.end;
	const { at, over } = lookup(work, pause, records, params);
	const own = await at(name);
	if (own.length > 0) return nodata(own, name, type);
	const found = await nsec3Encloser(name, zone, at);
	if (found === null || found.matched.some((record) => silent(record.types))) return bogus();
	const { encloser, matched } = found;
	const covering = await over(found.closer);
	if (covering.length === 0) return bogus();
	const optout = optedOut(covering);
	const proof = [...matched, ...covering];
	if (optout && type === wire().constants.type().DS) return answer("insecure", { optout, encloser, records: proof });
	const star = wildcardAt(encloser);
	return atWildcard({ star, type, matched: await at(star), covering: await over(star), encloser, records: proof, optout });
}

/** A record of an NSEC set that counts, or null. */
function nsecRecord(set, data, zone) {
	// One made from a wildcard proves nothing (RFC 4035 5.4).
	if (!within(set.name, zone) || !Number.isInteger(set.labels) || expanded(set.name, set.labels)) return null;
	const { next, types } = data;
	wire().domain.octets(next);
	return Array.isArray(types) ? { owner: set.name, next, types, set } : null;
}

/** A record of an NSEC3 set that counts, or null: one label below the zone, SHA-1, flags 0 or 1 (RFC 5155 8.1, 8.2). */
function nsec3Record(set, data, zone) {
	if (!within(set.name, zone) || count(set.name) !== count(zone) + 1) return null;
	const owner = wire().domain.octets(set.name);
	const hash = Buffer.from(wire().base32.decode(Buffer.from(owner.subarray(1, 1 + owner[0])).toString("latin1")));
	const { hashAlgorithm, flags, iterations, salt, nextHashed, types } = data;
	if (hashAlgorithm !== 1 || (flags !== 0 && flags !== 1) || !Number.isInteger(iterations) || !Array.isArray(types)) return null;
	const next = Buffer.from(nextHashed);
	if (hash.length !== 20 || next.length !== 20) return null;
	return { hash, next, types, iterations, salt: Buffer.from(salt), optout: flags === 1, set };
}

/** The records that count. One the codec can't read is left out. */
function read(zone, sets) {
	const { NSEC, NSEC3 } = wire().constants.type();
	const kinds = new Map([
		[NSEC, { make: nsecRecord, list: [] }],
		[NSEC3, { make: nsec3Record, list: [] }]
	]);
	for (const set of Array.isArray(sets) ? sets : []) {
		const kind = kinds.get(set?.type);
		if (!kind || !Array.isArray(set.records)) continue;
		for (const record of set.records) {
			try {
				const taken = kind.make(set, record.data, zone);
				if (taken) kind.list.push(taken);
			} catch {
				// Not readable: as if it were not there.
			}
		}
	}
	return { nsec: kinds.get(NSEC).list, nsec3: kinds.get(NSEC3).list };
}

/** The records about a name in a zone, or null when the name isn't in it or can't be read. */
function about(zone, name, sets) {
	try {
		return within(name, zone) ? read(zone, sets) : null;
	} catch {
		return null;
	}
}

/**
 * @param {{ pause?: () => Promise<unknown> }} [options] - `pause` gives way to other work between hashes
 * @returns {Readonly<object>}
 */
export function createDenial({ pause = () => new Promise((resolve) => setImmediate(resolve)) } = {}) {
	return Object.freeze({
		/** What one call has used and remembers. It is freed with the call. */
		begin: () => ({ rounds: 0, hashes: new Map() }),

		/**
		 * Is it proven that `name` has no `type`? The verdict comes from the records alone; the rcode is not given.
		 * Rejects only with code `limit`.
		 * @param {object} work - from begin()
		 * @param {{ zone: string, name: string, type: number, sets: object[], referral?: boolean }} question - `sets` are
		 *   `{ name, type, records, labels }` whose signature by `zone` was found good; `referral`: no DS, in a referral
		 */
		async judge(work, { zone, name, type, sets, referral = false }) {
			const records = about(zone, name, sets);
			if (records === null) return bogus();
			// In a referral the name has NS (RFC 5155 8.9).
			const settle = (found) => (referral && (found.verdict === "nxdomain" || found.cut === false) ? bogus() : found);
			const found = settle(nsecProof(records.nsec, name, type));
			if (found.verdict !== "bogus" || records.nsec3.length === 0) return found;
			return settle(await nsec3Proof(work, pause, records.nsec3, { zone, name, type }));
		},

		/**
		 * Is it proven that an answer made from a wildcard was the right one: nothing closer to `name` exists?
		 * Rejects only with code `limit`.
		 * @param {object} work - from begin()
		 * @param {{ zone: string, name: string, labels: number, sets: object[] }} question - `labels` is the RRSIG's count
		 *   for the answer
		 */
		async wildcard(work, { zone, name, labels, sets }) {
			const done = (verdict, optout = false, records = []) => ({ verdict, optout, used: setsOf(records) });
			const records = about(zone, name, sets);
			if (records === null || !Number.isInteger(labels) || labels < count(zone) || labels >= count(name)) return done("bogus");
			const encloser = last(name, labels);

			// The NSEC covers the name, the name has nothing below it, and its closest encloser is the wildcard's: then the
			// name one label longer than that is covered too. A longer encloser means a closer name exists (RFC 4592 3.3.1).
			const cover = nsecOver(records.nsec, name).find((record) => !showsBelow(record, name) && same(nsecEncloser(name, record), encloser));
			if (cover) return done("proven", false, [cover]);
			if (records.nsec3.length === 0) return done("bogus");

			const params = parameters(records.nsec3);
			if (params.end) return { verdict: params.end.verdict, optout: false, used: params.end.used };
			const covering = await lookup(work, pause, records.nsec3, params).over(last(name, labels + 1));
			if (covering.length === 0) return done("bogus");
			return done("proven", optedOut(covering), covering);
		}
	});
}
