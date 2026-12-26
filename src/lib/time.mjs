/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/time.mjs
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
 * @fileoverview Digby's own time, for the dates of signatures: never behind the newest signature of the root's SOA record that was
 * ever found good, the "root line". It needs no time server, never sets the machine's clock, and where the machine's clock is right
 * it is the machine's time.
 *
 * Only a signature that was checked may be given to `root`, and only one over the root's SOA: its key sets are signed for a quarter in
 * advance, so their dates prove nothing about now.
 */

import { limits } from "./limits.mjs";
import { near } from "./verify.mjs";

/** The date of the built-in root file (hints.mjs): the line starts here until a signature was seen. Unix seconds. */
export const FLOOR = Date.parse("2026-12-22T00:00:00Z") / 1000;

/** Is this a stored value that says something: a signature that begins before it ends, and the uptime it was seen at? */
const fits = (value) =>
	value !== null &&
	typeof value === "object" &&
	Number.isFinite(value.start) &&
	Number.isFinite(value.end) &&
	Number.isFinite(value.uptime) &&
	value.start <= value.end;

/**
 * Is a newer start of a signature far enough from the stored one to be written? `stored` is null while there is none.
 * @param {number|null} stored
 * @param {number} start
 */
export const due = (stored, start) => stored === null || start - stored >= limits.time.store;

/**
 * @param {{ clock: { now: () => number, wall: () => number, timers?: object }, floor?: number,
 *   memory?: { read?: () => Promise<object|null>, write?: (value: object) => Promise<void>, uptime?: () => number, boot?: () => string|null } }} options
 *   `clock` is the machine's: `now` monotonic milliseconds, `wall` Unix seconds; its `timers` are handed on. `floor` is Unix seconds.
 *   `uptime` is the machine's, in seconds, and `boot` names the boot; without them less is counted of the time since a stored value.
 */
export function createTime({ clock, floor = FLOOR, memory = {} }) {
	/** The newest root signature ever seen, or null. */
	let newest = null;
	/** Where the line runs from: it stood at `start` when the uptime was `at`. */
	let anchor = null;
	let state = "right";
	/** The start that was read or written last, null while there is none. */
	let stored = null;
	let loading = null;

	const counted = typeof memory.uptime === "function";
	const up = () => (counted ? memory.uptime() : clock.now() / 1000);
	const boot = () => (typeof memory.boot === "function" ? memory.boot() : null) ?? null;
	/** The line as the signatures have it, without the floor; null before the first. */
	const line = () => (anchor === null ? null : anchor.start + (up() - anchor.at));
	/** A time that has certainly passed, in whole seconds: the line, but never before the floor. */
	const passed = () => Math.floor(Math.max(floor, line() ?? floor));
	/** Does a root signature that begins then prove that the machine's clock is behind? */
	const behind = (start) => start > clock.wall() + limits.check.tolerance;
	/** Take another anchor only if it puts the line later: the line never goes back. */
	function raise(start, at) {
		const now = line();
		if (now === null || start + (up() - at) > now) anchor = { start, at };
	}

	/**
	 * Written when the newest start is a day later than the stored one: at most once a day, however often Digby is started again. What
	 * is written continues the line exactly, for the same boot.
	 */
	function keep() {
		if (typeof memory.write !== "function") return;
		if (!due(stored, newest.start)) return;
		stored = newest.start;
		const value = { start: newest.start, end: newest.end, uptime: up() - (line() - newest.start), boot: boot() };
		// A write that fails costs nothing but what it would have saved.
		Promise.resolve()
			.then(() => memory.write(value))
			.catch(() => {});
	}

	/**
	 * The uptime at which a stored value's line stood at its start. Another boot: the uptime counts from 0. The same boot: from the
	 * stored uptime, and not at all when that is more than now (a snapshot). Without a boot id it can't be told whether the machine was
	 * restarted, so the shorter of the two counts: the line is never later than the time that really passed. Without an uptime nothing
	 * says how long ago it was.
	 */
	function since(value) {
		const now = up();
		if (!counted) return now;
		const here = boot();
		if (here !== null && value.boot === here) return Math.min(value.uptime, now);
		if (here !== null && typeof value.boot === "string") return 0;
		return value.uptime <= now ? value.uptime : 0;
	}

	async function read() {
		try {
			const value = (await memory.read?.()) ?? null;
			if (!fits(value)) return;
			raise(value.start, since(value));
			stored = value.start;
			if (newest !== null && value.start <= newest.start) return;
			newest = { start: value.start, end: value.end };
			// Its end says nothing: how old it is depends on how long Digby was off.
			if (behind(value.start)) state = "root";
		} catch {
			// Unreadable counts as none.
		}
	}

	return Object.freeze({
		/** Reads what was stored, once. Never rejects. */
		load() {
			loading ??= read();
			return loading;
		},

		now: () => clock.now(),
		timers: clock.timers,

		/** Where the time is: the steady clock and, both in seconds, the time without the floor. For `moved`. */
		mark: () => ({ at: clock.now() / 1000, free: Math.max(clock.wall(), line() ?? -Infinity) }),

		/**
		 * How many seconds the time jumped between two marks: what the steady clock doesn't explain. That it stands still at the floor is
		 * no jump, and neither is leaving the floor as time passes.
		 */
		moved: (from, to) => Math.max(floor, to.free) - Math.max(floor, from.free + (to.at - from.at)),

		/** Whole seconds: the later of the machine's clock and the root line. */
		wall: () => Math.max(Math.floor(clock.wall()), passed()),

		/**
		 * A signature of the root's SOA was found good. One that began before the newest ever seen is dropped. Its dates have 32 bits and
		 * are read as near the time that has certainly passed: near a machine's clock that is 68 years ahead they would lie in the next
		 * century, and the line would never come back from there.
		 * @param {number} inception - the RRSIG's field
		 * @param {number} expiration - the RRSIG's field
		 */
		root(inception, expiration) {
			const start = near(inception, passed());
			const end = near(expiration, start);
			if (newest !== null && start < newest.start) return;
			// Judged against the machine's clock alone, and it stays until the next one: a signature that doesn't come says nothing.
			state = behind(start) ? "root" : end < clock.wall() - limits.check.tolerance ? "wrong" : "right";
			newest = { start, end };
			raise(start, up());
			keep();
		},

		/** @returns {{ state: "right"|"root"|"wrong", root: number|null }} `root`: the start of the newest root signature */
		status: () => ({ state, root: newest?.start ?? null })
	});
}
