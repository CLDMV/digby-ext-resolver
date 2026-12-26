/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/proof.mjs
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
 * @fileoverview Signed proofs that names don't exist, kept and used again (design 9.11, RFC 8198). An NSEC record denies a whole
 * stretch of names. Such records are kept here once they have been checked, and a later name in the stretch is answered from them.
 * NSEC only. Whether a walk may keep or ask at all is for answer.mjs to say: nothing here knows of routes.
 *
 * The memory is a store of its own, so that a flood of proofs pushes out nothing but proofs. It has one entry for each zone:
 * `{ soa: { records, inception, end }, list: [{ name, next, records, labels, inception, end }] }`. `records` is the record and the
 * one signature that was found good, `end` is in milliseconds of `clock.now()`.
 */

import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { covers } from "./denial.mjs";
import { negative } from "./life.mjs";
import { limits } from "./limits.mjs";
import { createStore, usable } from "./store.mjs";
import { expanded } from "./verify.mjs";

const KIND = "proof";

/** How much of the whole memory is the proofs' and how much the other store's, in octets. */
export function split(size) {
	const proofs = Math.floor(size / limits.proofs.part);
	return { store: size - proofs, proofs };
}

/** Is the next name the owner with the label `\000` in front, as servers make a record for one question? */
function madeUp(owner, next) {
	const { domain } = wire();
	const labels = domain.count(owner);
	if (domain.count(next) !== labels + 1) return false;
	const [length, octet] = domain.octets(next);
	return length === 1 && octet === 0 && domain.equal(domain.last(next, labels), owner);
}

/** May this set be kept: one NSEC record, not made from a wildcard and not made for one question. */
const keepable = (set) =>
	set.type === wire().constants.type().NSEC &&
	set.records.length === 1 &&
	!expanded(set.name, set.labels) &&
	!madeUp(set.name, set.records[0].data.next);

/** How long a record of a denial is good, in seconds: the one place that puts its times together. `ttl` is the record's own. */
const lasting = (soa, ttl) => Math.min(ttl, negative({ ttl: soa.ttl, data: soa.records[0].data }), limits.keep.proof);

/** Do two records of a zone contradict each other: the same owner, or one covers the other's owner? */
const contradict = (one, other) =>
	wire().domain.equal(one.name, other.name) || covers.nsec(one.name, one.next, other.name) || covers.nsec(other.name, other.next, one.name);

/** Did the signature of `one` begin after that of `other`? 32-bit serial numbers (RFC 4034 3.1.5). */
const later = (one, other) => ((one.inception - other.inception) | 0) > 0;

/** The kept records with the new ones: of two that contradict, the one whose signature began later stays, or else the new one. */
function joined(kept, fresh) {
	let list = [...kept];
	for (const each of fresh) {
		const against = list.filter((other) => contradict(other, each));
		if (against.some((other) => later(other, each))) continue;
		list = [...list.filter((other) => !against.includes(other)), each];
	}
	// Over the limit, the one that ends first goes, and never one that has just come.
	const mine = list.filter((each) => fresh.includes(each));
	const others = list.filter((each) => !fresh.includes(each)).sort((a, b) => b.end - a.end);
	return [...others.slice(0, Math.max(0, limits.proofs.records - mine.length)), ...mine];
}

/**
 * @param {{ clock: { now: () => number }, size: number, denial: object }} options `clock.now()` is monotonic milliseconds, `size` is
 *   in octets, `denial` from createDenial()
 * @returns {Readonly<object>}
 */
export function createProofs({ clock, size, denial }) {
	const store = createStore({ clock, size, rules: { [KIND]: { most: limits.keep.proof, top: true } } });
	/** How often `known` has given an answer. */
	const proven = { inside: 0, outside: 0 };
	const handle = (call) => store.for(call.lan, { isolated: call.isolated });

	return Object.freeze({
		/**
		 * Keep what a finished check found good. It gives nothing back and never throws for what a server sent.
		 * @param {object} call the walk's: `lan` and `isolated`
		 * @param {{ zone: string, sets: object[], soa: { name: string, records: object[], ttl: number, signature: object, labels: number },
		 *   origin: string, said: object[], entry: object | null | undefined, address: Function }} found `sets` are those of
		 *   `trust.denies`; `origin`, `said` and `entry` are the walk's; `address` as `usable` of store.mjs takes it
		 */
		keep(call, { zone, sets, soa, origin, said, entry, address }) {
			// A cut that wasn't kept: what it depended on is unknown.
			if (origin !== "public" || entry === null || soa.records.length !== 1) return;
			const now = clock.now();
			const part = (records, signature, ttl) => ({
				records: [records[0], signature],
				inception: signature.data.inception,
				end: now + lasting(soa, ttl) * 1000
			});
			const fresh = sets.filter(keepable).map((set) => {
				const { name, labels, records } = set;
				return { name, next: records[0].data.next, labels, ...part(records, set.signature, set.ttl) };
			});
			if (fresh.length === 0) return;

			// Read, joined and written without a wait between: two calls would lose each other's records.
			const half = handle(call);
			const key = fold(zone);
			const old = usable(half, KIND, key, { address, origins: ["public"] });
			const own = part(soa.records, soa.signature, soa.ttl);
			// One that has run out proves nothing any more, however late it began: it would keep the new records from being used.
			const stays = old !== null && old.value.soa.end > now && later(old.value.soa, own);
			const value = {
				soa: stays ? old.value.soa : own,
				list: joined(old?.value.list ?? [], fresh)
			};
			const ttl = (Math.max(value.soa.end, ...value.list.map((each) => each.end)) - now) / 1000;
			const questions = [...(old?.said ?? []), ...said, ...(entry?.said ?? [])];
			// An entry that isn't taken (too large, too many questions, no time left) takes the old one with it: what contradicts it must go.
			if (half.put(KIND, key, { origin: "public", value, ttl, said: questions }) === null) half.drop(KIND, key, { origin: "public" });
		},

		/**
		 * Do the kept records of a zone deny this name or type? Asking writes nothing and moves no end.
		 * @param {object} call the walk's
		 * @param {{ zone: string, name: string, type: number, address: Function }} question
		 * @returns {Promise<{ zone: string, verdict: "nxdomain" | "nodata", records: object[] } | null>} `records`: the SOA and the NSEC
		 *   records used with their signatures, all with the time that is left
		 */
		async known(call, { zone, name, type, address }) {
			const entry = usable(handle(call), KIND, fold(zone), { address, origins: ["public"] });
			if (entry === null) return null;
			const { soa, list } = entry.value;
			const now = clock.now();
			if (soa.end <= now) return null;
			const { NSEC } = wire().constants.type();
			const held = new Map(
				list
					.filter((each) => each.end > now)
					.map((each) => [{ name: each.name, type: NSEC, records: [each.records[0]], labels: each.labels }, each])
			);
			const out = await denial.judge(denial.begin(), { zone, name, type, sets: [...held.keys()] });
			if ((out.verdict !== "nxdomain" && out.verdict !== "nodata") || out.optout) return null;
			const used = out.used.map((set) => held.get(set));
			const ttl = Math.floor((Math.min(soa.end, ...used.map((each) => each.end)) - clock.now()) / 1000);
			if (ttl < 1) return null;
			proven[call.lan === true ? "inside" : "outside"]++;
			const records = [soa, ...used].flatMap((each) => each.records).map((record) => ({ ...record, ttl }));
			return { zone, verdict: out.verdict, records };
		},

		/** What is kept for this zone on the side of this call. */
		drop(call, zone) {
			handle(call).drop(KIND, fold(zone), { origin: "public" });
		},

		flush: () => store.flush(),
		clear: (options) => store.clear(options),
		resize: (octets) => store.resize(octets),

		status() {
			const { size: used, limit, entries } = store.status();
			return { size: used, limit, zones: { inside: entries.inside[KIND], outside: entries.outside[KIND] }, proven: { ...proven } };
		}
	});
}
