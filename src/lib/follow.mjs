/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/follow.mjs
 *	@Date: 2026-12-25T18:02:24-08:00 (1798250544)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T18:02:24-08:00 (1798250544)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Which keys of the root are trusted, and how that changes (RFC 5011). Trust is gained only through a set that a
 * trusted key has signed and after 30 days of patience, and it is lost at once when a key revokes itself. Nobody else can revoke it.
 *
 * One other way leads to trust, for a Digby that no longer knows any key the root signs with: `take`, which anchors.mjs calls for a
 * key that the root's own set has and that signed it.
 *
 * A key is told apart by its fingerprint: the SHA-256 digest of its record with the REVOKE bit cleared, so it stays the same key
 * once it is revoked. What is trusted is a list of DS records, as for the built-in keys.
 */

import { wire } from "./codec.mjs";
import { behind } from "./difference.mjs";
import { dsRecord, flag } from "./dnskey.mjs";
import { limits } from "./limits.mjs";
import { due, FLOOR } from "./time.mjs";
import { near } from "./verify.mjs";

const { anchors: rules, check, takeover, time: clockRules } = limits;

/** The stored value's version. */
const VERSION = 1;
const STATES = Object.freeze(["pending", "valid", "missing", "revoked"]);
const HEX = "0123456789abcdef";

/**
 * A trusted key as a DS record of the codec's shape.
 * @param {{ tag: number, algorithm: number, digestType: number, digest: string }} key `digest` in hex
 */
export function delegation({ tag, algorithm, digestType, digest }) {
	return dsRecord(".", { keyTag: tag, algorithm, digestType, digest: new Uint8Array(Buffer.from(digest, "hex")) });
}

const isDigest = (value) => typeof value === "string" && value.length === 64 && [...value].every((c) => HEX.includes(c));
const isWord = (value, most) => Number.isInteger(value) && value >= 0 && value <= most;
const orNull = (value, fits) => value === null || fits(value);

/** What a pending key was first seen with, or null when it doesn't fit. */
function firstSeen(first) {
	if (first === null || typeof first !== "object") return null;
	const { at, start, ttl, by } = first;
	if (![at, start, ttl].every(Number.isFinite) || !Array.isArray(by) || by.length === 0 || by.length > check.keys || !by.every(isDigest)) return null;
	return { at, start, ttl, by: [...by] };
}

/** One stored key, or null when it doesn't fit. */
function fit(entry) {
	if (entry === null || typeof entry !== "object") return null;
	const { tag, algorithm, digest, state, since } = entry;
	if (!isWord(tag, 65_535) || !isWord(algorithm, 255) || !isDigest(digest) || !STATES.includes(state) || !orNull(since, Number.isFinite)) return null;
	const first = state === "pending" ? firstSeen(entry.first) : null;
	if (state === "pending" ? first === null : entry.first !== null) return null;
	return { tag, algorithm, digest, state, since, first };
}

/** Who may have handed over a key. */
const HANDS = Object.freeze(["person", "iana"]);

/** The note on a key that was taken over, or null: it doesn't fit, and then the value counts without it. */
function noteOf(value) {
	if (value === null || typeof value !== "object") return null;
	const { digest, at, by } = value;
	return isDigest(digest) && Number.isFinite(at) && HANDS.includes(by) ? { digest, at, by } : null;
}

const isName = (value) => typeof value === "string";
const isSpan = (value) => Number.isFinite(value) && value >= 0;

/**
 * The stored value, read field by field: the one place that says what of it counts. `whole`: all of it fits, and it counts as it
 * stands. Of a damaged value only two things count: the keys it names as revoked, which only ever take trust away, and when the root
 * was last seen.
 *
 * `names`: the other keys that can still be read in it and that don't count, by fingerprint. None of them is trusted, and none waits
 * its 30 days any more. But Digby had them from sets of the root that were good, so IANA may be asked for just these (`waiting`).
 *
 * A time that can't be true is unknown: a start that lies ahead of Digby's time, and an uptime of this boot that the machine hasn't
 * reached (a snapshot). Unknown is never "just now". The keys that waited since a start to come start over: nothing says whether a
 * set was missed. A start from before the first release stays, since a set may well begin before it: `slept` counts from the release.
 * @param {any} value
 * @param {{ now: number, boot: string|null, uptime: number|null }} here Digby's time, and the machine's boot and uptime
 */
function unpack(value, here) {
	const { version, seen, keys, note } = value !== null && typeof value === "object" ? value : {};
	const last = seen !== null && typeof seen === "object" ? seen : {};
	const { start, boot, uptime } = last;
	const entries = Array.isArray(keys) ? keys.map(fit) : [];
	const whole =
		version === VERSION &&
		last === seen &&
		Array.isArray(keys) &&
		orNull(start, Number.isFinite) &&
		orNull(boot, isName) &&
		orNull(uptime, Number.isFinite) &&
		!entries.includes(null) &&
		new Set(entries.map((entry) => entry.digest)).size === entries.length;
	const toCome = Number.isFinite(start) && behind(start, here.now);
	// The boot and the uptime say something only together: one that can't be read, or be true, takes the other with it.
	// Null is no fault: a machine without a boot id, or without an uptime, stores it.
	const counts = orNull(boot, isName) && orNull(uptime, isSpan) && !(boot === here.boot && here.uptime !== null && uptime > here.uptime);
	const taken = whole ? entries.filter((entry) => !toCome || entry.state !== "pending") : entries.filter((entry) => entry?.state === "revoked");
	return {
		whole,
		seen: { start: Number.isFinite(start) && !toCome ? start : null, boot: counts ? boot : null, uptime: counts ? uptime : null },
		keys: taken,
		names: entries.filter((entry) => entry !== null && entry.state !== "revoked" && !taken.includes(entry)).map(({ digest }) => digest),
		note: whole ? noteOf(note) : null
	};
}

/** Keys by fingerprint. */
const byDigest = (entries) => new Map(entries.map((entry) => [entry.digest, entry]));

/**
 * @param {object} options `keys` and `verify` are R7's, `time` `createTime`'s. `memory` is where the one value is kept:
 *   `{ read?, write?, uptime?, boot? }`; `uptime` and `boot` are the machine's and only noted beside the newest set's start. `ds` are
 *   the built-in records, SHA-256 ones as IANA's are. `wall()` is the machine's own clock, Unix seconds, never Digby's time: without
 *   it `slept` is never true.
 */
export function createFollow({ keys, verify, time, memory = {}, ds, wall }) {
	/** The built-in keys, valid without waiting. */
	const builtin = () =>
		ds.map(({ data }) => ({
			tag: data.keyTag,
			algorithm: data.algorithm,
			digest: Buffer.from(data.digest).toString("hex"),
			state: "valid",
			since: null,
			first: null
		}));
	/** The keys by fingerprint: the built-in ones first, in their order. An entry is replaced, never changed. */
	let held = byDigest(builtin());
	const named = new Set(held.keys());
	/** The keys that the stored value only names, see `unpack`: until the next good set, which says itself which keys wait. */
	let names = new Set();
	/** The newest valid set of the root: its start, and the machine's boot and uptime then. */
	let newest = { start: null, boot: null, uptime: null };
	/** The machine's uptime at the last good set of this run, or null; and how many there were. */
	let looked = null;
	let good = 0;
	/** The start as it was read or written last. */
	let written = null;
	/** What was read is damaged: the next good set writes a new value. */
	let mend = false;
	/** What came of reading: null, "none" or "unreadable". A write that worked ends it. */
	let stored = null;
	/**
	 * No read has worked yet: what is stored isn't known, and it may hold a revocation. The rounds go on with the built-in keys, and
	 * until it is known no key is taken, no note goes and nothing is written.
	 */
	let unread = true;
	/** The newest set had a new key for which there was no room. */
	let full = false;
	/** The note on the key that was taken over last and that no administrator has noted: `{ digest, at, by }`. */
	let note = null;
	/** A state changed since the last write; the last write didn't work. */
	let changed = false;
	let failed = false;
	let writing = Promise.resolve();
	let loading = null;

	/** Is a key in this state trusted? */
	const stands = (entry) => entry?.state === "valid" || entry?.state === "missing";
	/** The newest start among signatures, read near now. */
	const startOf = (signatures) => Math.max(...signatures.map((signature) => near(signature.inception, time.wall())));
	/** A set that began before the newest one seen changes nothing but revocations. */
	const older = (start) => newest.start !== null && start < newest.start;

	/** A key takes a state. */
	function put(entry, state, first = null) {
		held.set(entry.digest, { ...entry, state, since: time.wall(), first });
		changed = true;
	}

	function drop(entry) {
		held.delete(entry.digest);
		changed = true;
	}

	/** The fingerprints of these DNSKEY records. */
	const digestsOf = (records) =>
		new Set(records.filter((each) => keys.supports(each.data.algorithm)).map((each) => keys.fingerprint(each).digest));

	/**
	 * Is there room for one more key? When it is full, the key that was revoked longest ago goes that is neither built in nor in the
	 * newest set, whose keys are `present`.
	 */
	function room(present) {
		if (held.size < rules.held) return true;
		const [oldest] = [...held.values()]
			.filter(({ digest, state }) => state === "revoked" && !named.has(digest) && !present.has(digest))
			.sort((one, other) => one.since - other.since);
		if (oldest === undefined) return false;
		drop(oldest);
		return true;
	}

	/** The fingerprint of the key of a record: a DNSKEY record, or a DS record with a SHA-256 digest. */
	const digestOf = (record) =>
		record.data.publicKey === undefined ? Buffer.from(record.data.digest).toString("hex") : keys.fingerprint(record).digest;

	/** Does the key of this fingerprint wait for its 30 days, or is it one that isn't held and that the stored value names? */
	function waits(digest) {
		const entry = held.get(digest);
		return entry === undefined ? names.has(digest) : entry.state === "pending";
	}

	/**
	 * The keys held and those that were stored, as one. A key that either has as revoked is revoked, else one that either trusts is
	 * trusted: so one that is built in now waits no longer. Which keys wait is said by the side that saw the newer set, `ahead` when
	 * that is this one.
	 */
	function joined(theirs, ahead) {
		const out = new Map();
		for (const digest of new Set([...held.keys(), ...theirs.keys()])) {
			const mine = held.get(digest);
			const other = theirs.get(digest);
			const [newer, older] = ahead ? [mine, other] : [other, mine];
			const entry = [newer, older].find((each) => each?.state === "revoked") ?? [newer, older].find(stands) ?? newer;
			if (entry !== undefined) out.set(digest, entry);
		}
		return out;
	}

	async function read() {
		let value;
		try {
			value = (await memory.read?.()) ?? null;
		} catch {
			stored = "unreadable";
			return;
		}
		// Digby's time is never behind the root's line once that is loaded, so a machine clock that is behind makes a true start look like
		// one to come only when no line is stored, or for the day at most that the stored one is older than the start.
		await time.load?.();
		unread = false;
		if (value === null) {
			stored = "none";
			return;
		}
		const taken = unpack(value, { now: time.wall(), boot: memory.boot?.() ?? null, uptime: memory.uptime?.() ?? null });
		stored = taken.whole ? null : "unreadable";
		// Sets may have been seen since a first read failed.
		const { start } = taken.seen;
		const ahead = newest.start !== null && (start === null || newest.start > start);
		// A damaged value says nothing about which keys wait.
		held = joined(byDigest(taken.keys), ahead || !taken.whole);
		names = new Set(ahead ? [] : taken.names);
		if (!ahead) newest = taken.seen;
		if (taken.whole || !ahead) written = start;
		if (!taken.whole && !ahead) mend = true;
		if (taken.note !== null && (note === null || taken.note.at > note.at)) note = taken.note;
	}

	/** What a pending key still has to pass: 30 days, or its TTL, on the clock, and 30 days between the starts of the two sets. */
	const ripe = ({ at, start, ttl }, now, begun) => now - at >= Math.max(rules.hold, ttl) && begun - start >= rules.hold;

	return Object.freeze({
		/** Reads what was stored: once, but again after a read that failed. Never rejects. */
		load() {
			loading ??= read().finally(() => {
				if (unread) loading = null;
			});
			return loading;
		},

		/** Is what is stored still not known? `take`, `noted` and `keep` go by it themselves. */
		unread: () => unread,

		/** The DS records of every key that is trusted now. */
		trusted: () =>
			[...held.values()]
				.filter(stands)
				.map(({ tag, algorithm, digest }) => delegation({ tag, algorithm, digestType: 2, digest })),

		/** Is the key of this fingerprint digest one of those `trusted` gives? */
		trusts: (digest) => stands(held.get(digest)),

		/**
		 * Has this key revoked itself? Of a DNSKEY record of a supported algorithm, or a DS record with a SHA-256 digest; another DS
		 * record tells nothing without its key.
		 */
		revoked: (record) => held.get(digestOf(record))?.state === "revoked",

		/**
		 * Does the key of this record wait for its 30 days, or did it stand in a stored value of which it doesn't count? Left out: does any?
		 * Digby has seen such a key in a good set of the root, so IANA's file may be asked for it at any time.
		 */
		waiting: (record) => (record === undefined ? [...held.keys(), ...names].some(waits) : waits(digestOf(record))),

		/** How many good sets of the root have been seen in this run. */
		sights: () => good,

		/**
		 * May a change of the keys have been missed: is the newest good set of the root longer ago than a key waits, and more? Seen in
		 * this run, or in this boot of the machine, that is counted by its uptime, and no clock is asked. Otherwise by the machine's clock
		 * against the start of that set. While what is stored isn't known, never.
		 */
		slept() {
			if (unread) return false;
			const uptime = memory.uptime?.() ?? null;
			const boot = memory.boot?.() ?? null;
			const since = looked ?? (boot !== null && boot === newest.boot ? newest.uptime : null);
			if (since !== null && uptime !== null) return uptime - since > takeover.after;
			// No set that Digby saw is older than its first release.
			return wall !== undefined && wall() - Math.max(newest.start ?? FLOOR, FLOOR) > takeover.after;
		},

		/**
		 * Trust a key at once: the root's set has it and it signed that set. A revoked key never, nor any before what is stored is known.
		 * @param {object} record its DNSKEY record
		 * @param {"person"|"iana"} by who handed it over
		 * @param {object[]} [present] the DNSKEY records of that set: none of them is forgotten to make room
		 * @returns {null | "unread" | "revoked" | "full"} null: it is trusted now
		 */
		take(record, by, present = []) {
			if (unread) return "unread";
			const { tag, algorithm, digest } = keys.fingerprint(record);
			const known = held.get(digest);
			if (known?.state === "revoked") return "revoked";
			if (known === undefined && !room(digestsOf(present))) return "full";
			if (!stands(known)) put({ tag, algorithm, digest }, "valid");
			note = { digest, at: time.wall(), by };
			changed = true;
			return null;
		},

		/** @returns {{ tag: number, at: number, by: string } | null} the note on a key that was taken over */
		taken() {
			const entry = note === null ? undefined : held.get(note.digest);
			return entry === undefined ? null : Object.freeze({ tag: entry.tag, at: note.at, by: note.by });
		},

		/** An administrator has read the note. @returns {null | "unread"} "unread": the stored note isn't known, and stays */
		noted() {
			if (unread) return "unread";
			if (note === null) return null;
			note = null;
			changed = true;
			this.keep();
			return null;
		},

		/**
		 * Look for keys that revoke themselves in a set as it came: whatever its dates and Digby's time, and whoever else signed it.
		 * @param {object} call the lookup's, for the checks
		 * @param {{ records: object[], signatures: object[] }} set the DNSKEY records and the RRSIG records over them
		 * @param {object[]} [offered] those of the records whose keys are looked at though they aren't held: somebody offers them. When
		 *   there is no room for one, it isn't kept, and `take` has no room for it either
		 */
		async revoke(call, { records, signatures }, offered = []) {
			for (const record of records) {
				const { flags, algorithm } = record.data;
				if (!(flags & flag.sep) || !(flags & flag.revoke) || !keys.supports(algorithm)) continue;
				const key = keys.fingerprint(record);
				const known = held.get(key.digest);
				if (known === undefined ? !offered.includes(record) : known.state === "revoked") continue;
				const marked = wire().key.tag(record.data);
				const own = signatures.filter((signature) => signature.data.keyTag === marked && signature.data.algorithm === algorithm);
				for (const signature of own.slice(0, check.tag)) {
					const { ok } = await verify.own(call, { zone: ".", records, signature, record });
					if (!ok) continue;
					const entry = held.get(key.digest);
					if (entry !== undefined) put(entry, "revoked");
					else if (offered.includes(record) && room(digestsOf(records))) put(key, "revoked");
					break;
				}
			}
		},

		/**
		 * A valid set of the root has been stored.
		 * @param {object} set `records` are its DNSKEY records; `signatures` the RRSIG fields of those that are good and in date; `by`
		 *   the fingerprints of the keys that made them
		 */
		seen({ records, signatures, by }) {
			const start = startOf(signatures);
			// An older set changes no key, but it is a good one all the same: Digby is in touch.
			looked = memory.uptime?.() ?? null;
			good++;
			if (mend) {
				changed = true;
				mend = false;
			}
			if (older(start)) return;
			names = new Set();
			// A key may have been withdrawn in a set in between, which nobody here saw.
			const missed = newest.start !== null && start - newest.start > rules.gap;
			// The boot and the uptime are those of the last look: after a restart of the machine they are renewed for the same set too.
			const boot = memory.boot?.() ?? null;
			const uptime = memory.uptime?.() ?? null;
			// The same set for a day renews them too: a restart of Digby alone goes by the stored uptime.
			const later = uptime !== null && newest.uptime !== null && uptime - newest.uptime > clockRules.store;
			if (boot !== newest.boot || later) changed = true;
			if (start !== newest.start || boot !== newest.boot || later) newest = { start, boot, uptime };
			const now = time.wall();

			// A set was missed, or whoever vouched for a waiting key is trusted no more: it starts over.
			for (const entry of [...held.values()]) {
				if (entry.state === "pending" && (missed || !entry.first.by.some((digest) => stands(held.get(digest))))) drop(entry);
			}

			/** The keys of the set by fingerprint; one that stands there without the REVOKE bit counts that way. */
			const present = new Map();
			for (const record of records) {
				if (!keys.supports(record.data.algorithm)) continue;
				const { tag, algorithm, digest } = keys.fingerprint(record);
				const revoked = (record.data.flags & flag.revoke) !== 0;
				if (present.get(digest)?.revoked !== false) present.set(digest, { tag, algorithm, digest, record, revoked });
			}

			for (const entry of [...held.values()]) {
				const item = present.get(entry.digest);
				if (item === undefined) {
					if (entry.state === "pending") drop(entry);
					else if (entry.state === "valid") put(entry, "missing");
				} else if (entry.state === "missing") {
					put(entry, "valid");
				} else if (entry.state === "pending" && !item.revoked && ripe(entry.first, now, start)) {
					put(entry, "valid");
				}
			}

			const ttl = Math.max(...signatures.map((signature) => signature.originalTtl));
			full = false;
			for (const { tag, algorithm, digest, record } of present.values()) {
				// `load` takes no key with the REVOKE bit.
				if (held.has(digest) || !(record.data.flags & flag.sep) || keys.load([record]).length === 0) continue;
				if (!room(present)) {
					full = true;
					break;
				}
				put({ tag, algorithm, digest }, "pending", { at: now, start, ttl, by: [...by] });
			}
		},

		/**
		 * Writes what has to be written, after an exchange: a state that changed, the newest start when it has moved far enough, and
		 * whatever a failed write left. A write that fails costs nothing but what it would have saved. While what is stored couldn't be
		 * read, that is tried again instead: it may hold a revocation.
		 */
		keep() {
			if (unread) {
				this.load().then(() => {
					if (!unread) this.keep();
				});
				return;
			}
			if (typeof memory.write !== "function") return;
			if (!changed && !failed && !(newest.start !== null && due(written, newest.start))) return;
			changed = false;
			written = newest.start;
			const value = {
				version: VERSION,
				seen: { ...newest },
				keys: [...held.values()].map((entry) => ({ ...entry, first: entry.first === null ? null : { ...entry.first, by: [...entry.first.by] } })),
				...(note !== null && { note: { ...note } })
			};
			writing = writing
				.then(() => memory.write(value))
				.then(
					() => {
						failed = false;
						stored = null;
					},
					() => {
						failed = true;
					}
				);
		},

		/** @returns {{ stored: null|"none"|"unreadable"|"failed", full: boolean, keys: { tag: number, algorithm: number, digest: string, state: string, since: number|null }[] }} */
		status: () => ({
			stored: failed ? "failed" : stored,
			full,
			keys: [...held.values()].map(({ tag, algorithm, digest, state, since }) => ({ tag, algorithm, digest, state, since }))
		})
	});
}
