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
	/** The uptime of the last write, null before the first. */
	let written = null;
	let loading = null;

	const counted = typeof memory.uptime === "function";
	const up = () => (counted ? memory.uptime() : clock.now() / 1000);
	const boot = () => (typeof memory.boot === "function" ? memory.boot() : null) ?? null;
	/** The line as the signatures have it, without the floor; null before the first. */
	const line = () => (anchor === null ? null : anchor.start + (up() - anchor.at));
	/** Take another anchor only if it puts the line later: the line never goes back. */
	function raise(start, at) {
		const now = line();
		if (now === null || start + (up() - at) > now) anchor = { start, at };
	}

	/** At most one write a day. What is written continues the line exactly, for the same boot. */
	function keep() {
		if (typeof memory.write !== "function") return;
		const now = up();
		if (written !== null && now - written < limits.time.store) return;
		written = now;
		const value = { start: newest.start, end: newest.end, uptime: now - (line() - newest.start), boot: boot() };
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
			if (newest === null || value.start > newest.start) newest = { start: value.start, end: value.end };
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

		/** Whole seconds: the later of the machine's clock and the root line. */
		wall: () => Math.floor(Math.max(clock.wall(), floor, line() ?? floor)),

		/**
		 * A signature of the root's SOA was found good. One that began before the newest ever seen is dropped.
		 * @param {number} start - its inception, Unix seconds
		 * @param {number} end - its expiration
		 */
		root(start, end) {
			if (newest !== null && start < newest.start) return;
			// Judged against the machine's clock alone, and it stays until the next one: a signature that doesn't come says nothing.
			const machine = clock.wall();
			const { tolerance } = limits.check;
			state = start > machine + tolerance ? "root" : end < machine - tolerance ? "wrong" : "right";
			newest = { start, end };
			raise(start, up());
			keep();
		},

		/** @returns {{ state: "right"|"root"|"wrong", root: number|null }} `root`: the start of the newest root signature */
		status: () => ({ state, root: newest?.start ?? null })
	});
}
