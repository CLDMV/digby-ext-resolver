/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/store.mjs
 *	@Date: 2026-12-23T21:10:00-08:00 (1798089000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:10:00-08:00 (1798089000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The resolver's memory: name servers, keys and notes, never answers for clients. It lives in the process, so a restart
 * empties it. Two sides, inside and outside, that share nothing but the root; within a side an entry is found only under the origin
 * it was put with, and origin.mjs says which origins are kept at all. A private answer that a client inside caused must not be
 * readable for a client outside: that promise rests on this file and on origin.mjs.
 *
 * Sizes are counted by a formula (`cost` in limits.mjs), not measured.
 */

import { isDeepStrictEqual, types } from "node:util";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";

const { cost, memory, keep, rest } = limits;

/** The `rest` limits are milliseconds, a kind's times are seconds. */
const seconds = (ms) => ms / 1000;

/**
 * Every kind of entry. Times in seconds: `least` and `most` clamp a `ttl`, `none` is the most for an empty list of addresses.
 * `top`: the entries of names with at most one label are pushed out last. `renews`: a `get` starts the entry's time anew.
 */
export const kinds = Object.freeze({
	cut: Object.freeze({ least: keep.least, most: keep.most, top: true }),
	ds: Object.freeze({ most: keep.most, top: true }),
	address: Object.freeze({ least: keep.least, most: keep.most, none: keep.negative }),
	keys: Object.freeze({ most: keep.most, top: true }),
	whole: Object.freeze({ most: keep.negative }),
	bad: Object.freeze({ most: seconds(rest.keys.most) }),
	lame: Object.freeze({ most: seconds(rest.lame) }),
	// Twice the longest pause: the entry has to outlive its pause, or the next failure would start again at the first one.
	failed: Object.freeze({ most: seconds(2 * rest.cut.most) }),
	server: Object.freeze({ most: keep.health, renews: true })
});

/** Thrown inside this file only, to end a walk as soon as an entry counts too much. */
const TOO_LARGE = Symbol("too large");

/** The rule of one kind. An unknown kind is a mistake in the calling code. */
function ruleOf(rules, kind) {
	if (!Object.hasOwn(rules, kind)) throw new TypeError(`store: unknown kind ${String(kind)}`);
	return rules[kind];
}

/** A plain object, of this realm or another. */
function isPlain(value) {
	if (value === null || typeof value !== "object") return false;
	const proto = Object.getPrototypeOf(value);
	return proto === null || Object.getPrototypeOf(proto) === null;
}

/** Add to an entry's size, and stop the walk when that passes its limit. */
function count(state, octets) {
	state.sum += octets;
	if (state.sum > state.limit) throw TOO_LARGE;
}

/**
 * Copy a value into new, frozen objects and count it on the way, so that nothing the caller holds stays alive in the store or can
 * change it. Octets can't be frozen: a `Uint8Array` (a `Buffer` too) becomes a plain one with memory of its own, but whoever gets
 * the entry could still write into it. A `KeyObject` can't be changed and is taken as it is.
 * @param {unknown} value
 * @param {{ sum: number, limit: number }} state
 * @param {number} level how deep a list or an object found here lies, 1 for the outermost
 * @returns {unknown}
 */
function copy(value, state, level) {
	if (value === null || typeof value === "boolean" || typeof value === "number") return value;
	if (typeof value === "string") {
		count(state, cost.string + cost.letter * value.length);
		return value;
	}
	if (types.isKeyObject(value)) {
		count(state, cost.key);
		return value;
	}
	if (value instanceof Uint8Array) {
		count(state, (value.length > cost.bytes.edge ? cost.bytes.large : cost.bytes.small) + value.length);
		return new Uint8Array(value);
	}
	const list = Array.isArray(value);
	if (!list && !isPlain(value)) throw new TypeError(`store: a value of type ${typeof value} can't be kept`);
	// This also ends a value that has a cycle.
	if (level > memory.depth) throw new TypeError(`store: a value nested deeper than ${memory.depth} levels can't be kept`);
	if (list) {
		count(state, cost.list + cost.item * value.length);
		const items = [];
		for (let i = 0; i < value.length; i++) items.push(copy(value[i], state, level + 1));
		return Object.freeze(items);
	}
	const names = Object.keys(value);
	count(state, cost.object + cost.field * names.length);
	const fields = Object.fromEntries(names.map((name) => [name, copy(value[name], state, level + 1)]));
	return Object.freeze(fields);
}

/** A key, copied: a string, or a list of strings and numbers. */
function keyOf(key) {
	if (typeof key === "string") return key;
	if (Array.isArray(key)) {
		const parts = Array.from(key);
		if (parts.every((part) => typeof part === "string" || Number.isFinite(part))) return Object.freeze(parts);
	}
	throw new TypeError("store: a key is a string or a list of strings and numbers");
}

/** The length of a key: of the string, or of all its parts written out. */
const lengthOf = (key) => (typeof key === "string" ? key.length : key.reduce((sum, part) => sum + String(part).length, 0));

/** Where an entry is filed within its side. */
const idOf = (kind, key, origin) => JSON.stringify([kind, key, origin]);

/** Does a name have at most one label (`.`, `com.`)? A dot after a backslash is part of its label. */
function isTopName(name) {
	if (typeof name !== "string") return false;
	if (name === ".") return true;
	let dots = 0;
	for (let i = 0; i < name.length; i++) {
		if (name[i] === "\\") i++;
		else if (name[i] === "." && i < name.length - 1) dots++;
	}
	return dots === 0;
}

/**
 * An entry's `said`: its own questions and those of the cut it hangs below, equal ones once, copied and counted.
 * @returns {object[] | null} null when there are more questions than one entry may depend on
 */
function merge(said, under, state) {
	if (!Array.isArray(said)) throw new TypeError("store: said is a list");
	const merged = [];
	for (const question of [...said, ...(under?.said ?? [])]) {
		if (!isPlain(question)) throw new TypeError("store: a question in said is { host, from }");
		const own = { sum: 0, limit: memory.entry };
		const held = copy(question, own, 2);
		if (typeof held.host !== "string" || (held.from !== null && !isPlain(held.from))) {
			throw new TypeError("store: a question in said is { host, from }, from null or an object");
		}
		if (merged.some((other) => isDeepStrictEqual(other, held))) continue;
		if (merged.length === memory.questions) return null;
		count(state, own.sum);
		merged.push(held);
	}
	count(state, cost.list + cost.item * merged.length);
	return Object.freeze(merged);
}

/**
 * Would `address` still say nothing about everything an entry depended on?
 * @param {{ said: { host: string, from: object | null }[] }} entry
 * @param {(host: string, from: object | null) => unknown} address
 * @returns {boolean} true only when every answer is null; a throw counts as no
 */
export function still(entry, address) {
	try {
		return entry.said.every(({ host, from }) => address(host, from) === null);
	} catch {
		return false;
	}
}

/**
 * The entry that may be used: the first of these origins that has one which `address` says nothing about. The only `get` for
 * anything that has a `said`.
 * @param {{ get: Function }} half from `store.for`
 * @returns {object | null}
 */
export function usable(half, kind, key, { address, origins }) {
	for (const origin of origins) {
		const entry = half.get(kind, key, { origins: [origin] });
		if (entry && still(entry, address)) return entry;
	}
	return null;
}

/** The half of a call that has no memory: nothing is found, nothing is kept, and so nothing goes from it to another call or back. */
const BLANK = Object.freeze({ put: () => null, get: () => null, drop: () => undefined });

/**
 * @param {{ clock: { now: () => number }, size: number, rules?: object }} options `clock.now()` is monotonic milliseconds, `size` is in
 *   octets, `rules` are the kinds this store has, in the form of `kinds`
 */
export function createStore({ clock, size, rules = kinds }) {
	// `plain` and `top` hold the records of one side, each in the order of use, the longest unused first.
	const side = () => ({ limit: 0, used: 0, topUsed: 0, plain: new Map(), top: new Map() });
	const sides = { inside: side(), outside: side() };
	const both = [sides.inside, sides.outside];
	/** The side of every cut this store gave out, for `under`. */
	const cuts = new WeakMap();
	let limit = 0;
	let root = null;
	let rootSize = 0;

	/** Share the size out: a stranger's flood can't push out the household's entries. */
	function share(octets) {
		if (!Number.isFinite(octets) || octets < 0) throw new TypeError("store: size is a number of octets");
		limit = octets;
		sides.outside.limit = Math.floor((octets * memory.outside) / 100);
		sides.inside.limit = octets - sides.outside.limit;
	}
	share(size);

	function remove(half, map, id) {
		const record = map.get(id);
		if (record === undefined) return;
		map.delete(id);
		half.used -= record.size;
		if (map === half.top) half.topUsed -= record.size;
	}

	/** The longest unused record of a map, but never the one just put. */
	function oldest(map, spare) {
		for (const [id, record] of map) if (record !== spare) return { map, id };
		return null;
	}

	/**
	 * Push out until the side is within its limit. The top-level names go last while they take at most `memory.top` percent of it.
	 * Without that end, somebody who asks for every top-level domain once would fill the side with them for good: an expired entry
	 * stays until it is read or pushed out.
	 */
	function trim(half, spare) {
		while (half.used > half.limit) {
			const crowded = half.topUsed > (half.limit * memory.top) / 100;
			const [first, then] = crowded ? [half.top, half.plain] : [half.plain, half.top];
			const victim = oldest(first, spare) ?? oldest(then, spare);
			if (victim === null) return;
			remove(half, victim.map, victim.id);
		}
	}

	/** One side, as one call sees it. */
	function half(own, isolated) {
		return Object.freeze({
			/**
			 * `under` is the entry of the cut this one hangs below, as `put` or `get` of the same side gave it. Left out: there is no cut
			 * above. null: the cut above wasn't kept, so what it depended on is unknown here, and this isn't kept either.
			 * @returns {object | null} the entry, or null when it isn't kept
			 * @throws {TypeError} for an `under` of the other side, or of an origin this one can't hang below: a mistake in the calling code
			 */
			put(kind, key, { origin, value, ttl, said = [], under }) {
				const rule = ruleOf(rules, kind);
				if (isolated) return null;
				if (!Number.isFinite(ttl)) throw new TypeError("store: ttl is a finite number of seconds");
				if (under === null) return null;
				if (under !== undefined && cuts.get(under) !== own) throw new TypeError("store: under is not a cut of this side");
				if (!origins.kept(origin)) return null;
				if (under !== undefined && !origins.below(origin, under.origin)) throw new TypeError("store: under is a cut of another origin");

				const name = keyOf(key);
				const state = { sum: cost.entry + cost.letter * lengthOf(name), limit: memory.entry };
				let held;
				let questions;
				try {
					count(state, 0);
					held = copy(value, state, 1);
					questions = merge(said, under, state);
				} catch (err) {
					if (err === TOO_LARGE) return null;
					throw err;
				}
				// Larger than the whole share: nothing else is pushed out for it.
				if (questions === null || state.sum > own.limit) return null;

				// Decided from the copy: what the caller holds may answer differently the next time it is read.
				const none = rule.none !== undefined && Array.isArray(held?.addresses) && held.addresses.length === 0;
				let lasts = Math.min(ttl, none ? rule.none : rule.most);
				if (rule.least !== undefined) lasts = Math.max(lasts, rule.least);
				if (lasts <= 0) return null;

				const span = lasts * 1000;
				const at = clock.now();
				const entry = Object.freeze({ kind, key: name, origin, value: held, said: questions, end: at + span });
				if (kind === "cut") cuts.set(entry, own);
				const record = { entry, size: state.sum, span, at };
				const map = rule.top === true && isTopName(name) ? own.top : own.plain;
				if (map === own.top) own.topUsed += record.size;
				const id = idOf(kind, name, origin);
				remove(own, map, id);
				map.set(id, record);
				own.used += record.size;
				trim(own, record);
				return entry;
			},

			/**
			 * @returns {object | null} the first live entry in the order of `wanted`, or null
			 */
			get(kind, key, { origins: wanted }) {
				const rule = ruleOf(rules, kind);
				const name = keyOf(key);
				for (const origin of wanted) {
					if (!origins.kept(origin)) continue;
					const id = idOf(kind, name, origin);
					const map = own.top.has(id) ? own.top : own.plain;
					const record = map.get(id);
					if (record === undefined) continue;
					if (clock.now() >= record.entry.end) {
						if (!isolated) remove(own, map, id);
						continue;
					}
					if (isolated) return record.entry;
					map.delete(id);
					map.set(id, record);
					if (rule.renews === true) record.entry = Object.freeze({ ...record.entry, end: clock.now() + record.span });
					return record.entry;
				}
				return null;
			},

			drop(kind, key, { origin }) {
				ruleOf(rules, kind);
				if (isolated) return;
				const id = idOf(kind, keyOf(key), origin);
				remove(own, own.top.has(id) ? own.top : own.plain, id);
			}
		});
	}

	return Object.freeze({
		/**
		 * @param {boolean} lan only `true` is inside
		 * @param {{ isolated?: boolean, blank?: boolean }} [options] `isolated` reads and changes nothing, `blank` doesn't read either
		 */
		for(lan, { isolated = false, blank = false } = {}) {
			if (blank) return BLANK;
			return half(lan === true ? sides.inside : sides.outside, Boolean(isolated));
		},

		/** One for both sides: it comes from the background, never from a call. No share holds it and nothing pushes it out. */
		root: Object.freeze({
			get: () => root,
			set(value) {
				const state = { sum: 0, limit: Infinity };
				root = copy(value, state, 1);
				rootSize = state.sum;
				return root;
			}
		}),

		resize(octets) {
			share(octets);
			for (const each of both) trim(each, null);
		},

		flush() {
			for (const each of both) {
				each.plain.clear();
				each.top.clear();
				each.used = 0;
				each.topUsed = 0;
			}
		},

		/** Both sides. A filter that is left out matches everything; `since` takes what was put at or after that clock time. */
		clear({ origin, kinds: wanted, since } = {}) {
			if (wanted !== undefined) for (const kind of wanted) ruleOf(rules, kind);
			for (const each of both) {
				for (const map of [each.plain, each.top]) {
					for (const [id, record] of map) {
						if (origin !== undefined && record.entry.origin !== origin) continue;
						if (wanted !== undefined && !wanted.includes(record.entry.kind)) continue;
						if (since !== undefined && record.at < since) continue;
						remove(each, map, id);
					}
				}
			}
		},

		/** Every entry that is held, for tests and status. Moves nothing. */
		entries() {
			return Object.entries(sides).flatMap(([name, each]) =>
				[...each.plain.values(), ...each.top.values()].map(({ entry }) => Object.freeze({ side: name, ...entry }))
			);
		},

		status() {
			const entries = {};
			for (const [name, each] of Object.entries(sides)) {
				entries[name] = Object.fromEntries(Object.keys(rules).map((kind) => [kind, 0]));
				for (const map of [each.plain, each.top]) for (const { entry } of map.values()) entries[name][entry.kind]++;
			}
			return { size: sides.inside.used + sides.outside.used + rootSize, limit, entries };
		}
	});
}
