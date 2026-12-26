/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/exceptions.mjs
 *	@Date: 2026-12-25T19:00:00-08:00 (1798254000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:00:00-08:00 (1798254000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview An administrator's entries for one domain: its DNSSEC check switched off for a while, or keys of his own for it.
 * `readEntry` alone says whether a stored or a new entry is good; `createExceptions` alone says which one counts for a name.
 */

import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { algorithms, flag, readKey } from "./dnskey.mjs";
import { digestOf, STRONG } from "./keys.mjs";
import { limits } from "./limits.mjs";
import { demand, reading, STORED } from "./record.mjs";

/** What a person reads when an entry is refused, by its reason. */
export const TEXTS = Object.freeze({
	value: "This entry isn't valid.",
	unknown: "This field isn't known.",
	long: "The check can't be switched off for that long.",
	line: "This key line can't be used.",
	many: "There are too many entries.",
	twice: "This name is listed twice.",
	stopped: "The resolver isn't running yet."
});

/** The fields of each kind. */
const FIELDS = Object.freeze({
	unchecked: Object.freeze(["name", "kind", "from", "until", "sample", "note"]),
	keys: Object.freeze(["name", "kind", "keys", "note"])
});
const KNOWN = new Set(Object.values(FIELDS).flat());

/** A full name in the one form it is compared in, or null: it is none. */
function nameOf(value) {
	if (typeof value !== "string") return null;
	try {
		return fold(value);
	} catch {
		return null;
	}
}

/** The data of a DS record from one line of an entry for `name`, or null: the line can't be used. */
function dsOf(name, line) {
	const { record, rdata, domain, constants } = wire();
	const { DS, DNSKEY } = constants.type();
	if (typeof line !== "string" || /[\r\n]/.test(line)) return null;
	const text = line.trim();
	try {
		let data;
		if (text.split(/\s+/).some((word) => /^(ds|dnskey)$/i.test(word))) {
			const read = record.parse(text, { ttl: 0 });
			if (read.class !== constants.class().IN || !domain.equal(read.name, name) || read.data === null) return null;
			if (read.type === DNSKEY) {
				const key = readKey(read);
				if (key === null || key.flags & flag.revoke) return null;
				data = { keyTag: key.tag, algorithm: key.algorithm, digestType: 2, digest: digestOf(name, read.data, 2) };
			} else if (read.type === DS) data = read.data;
			else return null;
		} else {
			if (!/^\d+\s+\d+\s+\d+\s+[0-9a-f][0-9a-f\s]*$/i.test(text)) return null;
			data = rdata.parse(DS, text);
		}
		const usable = Object.hasOwn(algorithms, data.algorithm) && data.digest.length === STRONG[data.digestType];
		return usable ? data : null;
	} catch {
		return null;
	}
}

/** The DS records of the lines of an entry. */
function records(name, lines) {
	demand(Array.isArray(lines) && lines.length >= 1 && lines.length <= limits.trust.lines, "keys");
	const { constants } = wire();
	return lines.map((line, i) => {
		const data = dsOf(name, line);
		demand(data !== null, `keys.${i}`, "line");
		return Object.freeze({ name, type: constants.type().DS, class: constants.class().IN, ttl: 0, data: Object.freeze(data) });
	});
}

/**
 * @param {object} record a stored record, or what it would be after a write
 * @param {number} now Digby's time, seconds
 * @returns {{ entry: object } | { field: string, reason: string }} the entry is frozen: `{ name, kind, from, until, sample, note,
 *   records }`, the names folded. `records`: the DS records of an entry with keys, none otherwise.
 */
export function readEntry(record, now) {
	return reading(() => {
		demand(record !== null && typeof record === "object" && !Array.isArray(record), "");
		demand(typeof record.kind === "string" && Object.hasOwn(FIELDS, record.kind), "kind");
		for (const [key, value] of Object.entries(record)) {
			if (STORED.includes(key) || FIELDS[record.kind].includes(key)) continue;
			// A field of the other kind may be there, emptied.
			demand(KNOWN.has(key) && (value === null || value === undefined), key, "unknown");
		}
		const name = nameOf(record.name);
		demand(name !== null && name !== ".", "name");
		const note = record.note ?? "";
		demand(typeof note === "string", "note");
		const entry = { name, kind: record.kind, from: null, until: null, sample: null, note, records: [] };
		if (record.kind === "keys") entry.records = records(name, record.keys);
		else {
			const { from, until } = record;
			demand(Number.isInteger(from) && from <= now + limits.check.tolerance, "from");
			demand(Number.isInteger(until) && until > from, "until");
			demand(until - from <= limits.trust.longest, "until", "long");
			entry.from = from;
			entry.until = until;
			if (record.sample !== null && record.sample !== undefined) {
				entry.sample = nameOf(record.sample);
				demand(entry.sample !== null && wire().domain.within(entry.sample, name), "sample");
			}
		}
		Object.freeze(entry.records);
		return { entry: Object.freeze(entry) };
	});
}

/**
 * An entry that can't be read makes things stricter, never looser: one that may have been keys counts as keys with no key in it,
 * so that everything below its name fails. One that only ever switched a check off counts for nothing.
 */
const shut = (name) => Object.freeze({ name, kind: "keys", from: null, until: null, sample: null, note: "", records: Object.freeze([]) });

/** One entry in force, as one string: what an answer depends on. Notes and samples change nothing about an answer. */
const textOf = ({ name, kind, until, records }) =>
	JSON.stringify([
		name,
		kind,
		until,
		records.map(({ data }) => `${data.keyTag} ${data.algorithm} ${data.digestType} ${Buffer.from(data.digest).toString("hex")}`).sort()
	]);

/**
 * @param {{ rows: object[], time: { wall: () => number } }} options `rows` the stored records, `time` Digby's
 * @returns {Readonly<object>} `closest(name, { strict })`, `left(name)`, `asked(name, routed)`, `direct(name, sample)`, `renew`, `samples`, `ends`,
 *   `damaged`, `listed`, `each` (the text of each entry in force, by name), `text`
 */
export function createExceptions({ rows, time }) {
	const now = time.wall();
	const damaged = [];
	const named = new Map();
	for (const row of rows) {
		const read = readEntry(row, now);
		const name = read.entry?.name ?? nameOf(row?.name);
		if (read.entry === undefined) damaged.push(Object.freeze({ name: name ?? (typeof row?.name === "string" ? row.name : null), reason: read.reason }));
		if (name === null || name === ".") continue;
		const same = named.get(name) ?? [];
		same.push({ entry: read.entry, kind: row.kind });
		named.set(name, same);
	}

	const entries = [];
	for (const [name, same] of named) {
		const [{ entry }] = same;
		if (same.length === 1 && entry !== undefined) entries.push(entry);
		else {
			// Each readable one of a name that is there twice is listed too; the others were above.
			if (same.length > 1) for (const each of same) if (each.entry !== undefined) damaged.push(Object.freeze({ name, reason: "twice" }));
			if (same.some((each) => each.kind !== "unchecked")) entries.push(shut(name));
		}
	}

	const gone = (entry, at) => entry.kind === "unchecked" && at >= entry.until;
	const live = entries.filter((entry) => !gone(entry, now));
	// The deepest name first, so that the first that holds a name is the closest. Only those in force now: what had ended when this
	// was made stays ended, though the time may go back.
	const deepest = [...live].sort((a, b) => wire().domain.count(b.name) - wire().domain.count(a.name));
	Object.freeze(damaged);
	const each = new Map(live.map((entry) => [entry.name, textOf(entry)]).sort(([a], [b]) => (a < b ? -1 : 1)));
	/** The name that had failed, by the entry's name. It alone may change while the entries count as the same: see `renew`. */
	const samples = new Map(live.map((entry) => [entry.name, entry.sample]));
	/** By which ways the names of each entry whose check is off were asked, by the entry's name: see `asked`. */
	const ways = new Map();

	const reasons = new Map();
	for (const { name, reason } of damaged) if (!reasons.has(name)) reasons.set(name, reason);
	const listed = live.map(({ name, kind, until }) => Object.freeze({ name, kind, until, damaged: reasons.get(name) ?? null }));
	for (const [name, reason] of reasons) {
		if (!each.has(name)) listed.push(Object.freeze({ name, kind: null, until: null, damaged: reason }));
	}
	Object.freeze(listed);

	/**
	 * The entry that counts for a name: the one at it or the nearest above by whole labels, or null. A check that is switched
	 * off isn't there once its time is over, nor at all with `strict`.
	 */
	function closest(name, { strict = false } = {}) {
		if (deepest.length === 0) return null;
		const { domain } = wire();
		for (const entry of deepest) {
			if (!domain.within(name, entry.name)) continue;
			if (entry.kind === "unchecked" && (strict || gone(entry, time.wall()))) continue;
			return entry;
		}
		return null;
	}

	return Object.freeze({
		closest,
		/** The seconds the check at the entry of this name is still off, 0 when it isn't. */
		left(name) {
			const entry = live.find((each) => each.name === name && each.kind === "unchecked");
			return entry === undefined ? 0 : Math.max(0, Math.floor(entry.until - time.wall()));
		},
		/**
		 * A client asked for this name, over a route or without one. The resolver doesn't know the routes, so this is all it knows about
		 * which names it may ask without one.
		 */
		asked(name, routed) {
			const entry = closest(name);
			if (entry?.kind !== "unchecked") return;
			const way = ways.get(entry.name) ?? { plain: false, sample: null, routed: false };
			ways.set(entry.name, way);
			if (routed) way.routed = true;
			else {
				way.plain = true;
				const sample = samples.get(entry.name);
				if (sample !== null && wire().domain.equal(name, sample)) way.sample = sample;
			}
		},
		/**
		 * May the names of the entry at `name` be asked without a route? Only when clients asked below it without one and never over one,
		 * and `sample`, where it has one, was among them.
		 */
		direct(name, sample) {
			const way = ways.get(name);
			return way !== undefined && way.plain && !way.routed && (sample === null || sample === way.sample);
		},
		/** Takes over the samples of entries that are otherwise the same. */
		renew(next) {
			for (const [name, sample] of next) if (samples.has(name)) samples.set(name, sample);
		},
		samples,
		/** The entries as `status` shows them, those that can't be read too. */
		listed,
		/** The text of each entry in force, by its name. */
		each,
		/** When the first check that is off now is on again, seconds, or Infinity. */
		ends: Math.min(Infinity, ...live.filter((entry) => entry.kind === "unchecked").map((entry) => entry.until)),
		damaged,
		text: JSON.stringify([...each.values()])
	});
}
