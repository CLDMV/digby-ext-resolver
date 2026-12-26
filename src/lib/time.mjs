/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/time.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T15:00:00-08:00 (1798239600)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Digby's own time, for the dates of signatures: never behind the newest signature of the root's SOA record that was
 * ever found good, the "root line". It needs no time server, never sets the machine's clock, and where the machine's clock is right
 * it is the machine's time.
 *
 * Beside the line stands what rummage's time service has measured. Time answers aren't signed, so which difference may be used is
 * judged here against what the root's signatures prove (difference.mjs). Each is measured against the machine's clock, is gone the
 * moment that clock jumps, and never puts the time before the line.
 *
 * Only a signature that was checked may be given to `root`, and only one over the root's SOA: its key sets are signed for a quarter in
 * advance, so their dates prove nothing about now.
 */

import { asks, behind, big, candidate, judge, latest, TEXTS, unconfirmed } from "./difference.mjs";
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

/** Is this what an administrator said about a difference, as `decide` stores it? */
const word = (value) =>
	value !== null &&
	typeof value === "object" &&
	(value.kind === "accept" || value.kind === "refuse") &&
	Number.isFinite(value.offset) &&
	Number.isFinite(value.at);

/** A difference in words for the log: whole days from two days on, else minutes. */
function spoken(offset) {
	const seconds = Math.abs(offset) / 1000;
	const [count, unit] = seconds >= 172_800 ? [Math.round(seconds / 86_400), "days"] : [Math.round(seconds / 60), "minutes"];
	return `${count} ${unit} ${offset > 0 ? "ahead" : "behind"}`;
}

/**
 * Is a newer start of a signature far enough from the stored one to be written? `stored` is null while there is none.
 * @param {number|null} stored
 * @param {number} start
 */
export const due = (stored, start) => stored === null || start - stored >= limits.time.store;

/**
 * @param {{ clock: { now: () => number, wall: () => number, timers?: object }, floor?: number, say?: (line: string) => void,
 *   memory?: { read?: () => Promise<object|null>, write?: (value: object) => Promise<void>, uptime?: () => number, boot?: () => string|null } }} options
 *   `clock` is the machine's: `now` monotonic milliseconds, `wall` Unix seconds; its `timers` are handed on. `floor` is Unix seconds.
 *   `uptime` is the machine's, in seconds, and `boot` names the boot; without them less is counted of the time since a stored value.
 *   `say` is the log.
 */
export function createTime({ clock, floor = FLOOR, memory = {}, say = () => {} }) {
	/** The newest root signature ever seen, or null. */
	let newest = null;
	/** An SOA of the root was accepted in this run. */
	let heard = false;
	/** Where the line runs from: it stood at `start` when the uptime was `at`. */
	let anchor = null;
	/** What the newest root signature showed about the machine's clock. */
	let shown = "right";
	/** The start that was read or written last, null while there is none, and whether it was written as unproven. */
	let stored = null;
	let doubted = false;
	let loading = null;

	/** What rummage's `read` gave last, and the verdict on the difference that counts of it: `{ found, use, by, why }` or null. */
	let reading = null;
	let judged = null;
	/** The `since` of what counts, and the monotonic time at which it was first seen. */
	let noted = null;
	/** What an administrator said: `{ kind, offset, at }`, or null. */
	let said = null;
	/** An SOA came from the root's own servers in this run; the newest one came from a forwarder. */
	let direct = false;
	let forwarded = false;
	/** When a correction forward that nothing confirms was first used since the machine's clock last jumped: `{ at, base }`, or null. */
	let unsure = null;
	/** The start is known: stored as proven, or a root signature of this run hadn't ended. */
	let known = false;
	/** The state the log had last, and the last difference there was. */
	let logged = "right";
	let last = null;
	/** The writes of the stored value, one after the other. */
	let writing = Promise.resolve();

	const counted = typeof memory.uptime === "function";
	const up = () => (counted ? memory.uptime() : clock.now() / 1000);
	const boot = () => (typeof memory.boot === "function" ? memory.boot() : null) ?? null;
	/** The line as the signatures have it, without the floor; null before the first. */
	const line = () => (anchor === null ? null : anchor.start + (up() - anchor.at));
	/** A time that has certainly passed, in whole seconds: the line, but never before the floor. */
	const passed = () => Math.floor(Math.max(floor, line() ?? floor));
	/** Take another anchor only if it puts the line later: the line never goes back. */
	function raise(start, at) {
		const now = line();
		if (now === null || start + (up() - at) > now) anchor = { start, at };
	}

	/**
	 * The one write of the stored value: what the line needs as it is now, and what the administrator said as it is when the write's
	 * turn comes, or as `change` has it. That one is in use only once it is stored.
	 * @param {{ said: object|null }} [change]
	 */
	function write(change) {
		if (newest === null || typeof memory.write !== "function") {
			if (change !== undefined) said = change.said;
			return Promise.resolve();
		}
		stored = newest.start;
		doubted = !known;
		const value = { start: newest.start, end: newest.end, uptime: up() - (line() - newest.start), boot: boot() };
		if (doubted) value.unproven = true;
		const done = writing.then(async () => {
			const next = change === undefined ? said : change.said;
			await memory.write(next === null ? value : { ...value, said: next });
			if (change !== undefined) said = next;
		});
		writing = done.catch(() => {});
		return done;
	}

	/**
	 * Written when the newest start is a day later than the stored one, so at most once a day, however often Digby is started again; and
	 * once more when a start that was stored as unproven is proven. What is written continues the line exactly, for the same boot.
	 */
	function keep() {
		if (!due(stored, newest.start) && !(doubted && known)) return;
		// A write that fails costs nothing but what it would have saved.
		write().catch(() => {});
	}

	/** The machine's clock less its monotonic one, milliseconds: what a `base` of rummage's is. */
	const offsetOfClocks = () => clock.wall() * 1000 - clock.now();
	/** Has the machine's clock been set, or has it slept, since `base` was taken? */
	const jumped = (base) => Math.abs(offsetOfClocks() - base) > limits.time.jump * 1000;
	/** The verdict as long as it holds: a jump ends it at once. */
	const holding = () => (judged === null || jumped(judged.found.base) ? null : judged);
	/** The difference in use, milliseconds. */
	const used = () => {
		const now = holding();
		return now?.use ? now.found.offset : 0;
	};
	/** Does a big difference of one server wait for a second one? */
	const waits = () => {
		const other = reading?.waiting ?? null;
		return other !== null && Number.isFinite(other.offset) && big(other.offset) && !jumped(other.base);
	};

	/** The later of the machine's clock, less the difference in use, and the root line; without the floor. */
	const free = () => Math.max(clock.wall() - used() / 1000, line() ?? -Infinity);
	/** Whole seconds: that, and never before the floor. */
	const wall = () => Math.floor(Math.max(floor, free()));

	/** The state, the first that fits. */
	function state() {
		const now = holding();
		const large = now !== null && big(now.found.offset);
		if (now?.use && large) return "corrected";
		if (now?.use && !large && !waits()) return "right";
		if (shown !== "right") return shown;
		return large || waits() ? "doubt" : "right";
	}

	/**
	 * One line when the state has changed, and always one with a `note` or for a difference that is `gone` by a jump. No name and no
	 * address.
	 */
	function tell(note, gone) {
		const now = state();
		if (now === logged && note === undefined && gone === undefined) return;
		const from = logged;
		logged = now;
		const told = gone ?? last;
		const what = told === null ? "no difference" : `${spoken(told.offset)}, servers: ${told.servers}`;
		try {
			say(`resolver: time ${from} -> ${now}, ${what}${note ?? ""}`);
		} catch {
			// The log must not change what time it is.
		}
	}

	/** Judges the difference anew: at each reading and each root signature, and when the administrator has spoken. */
	function settle(note) {
		const gone = judged !== null && big(judged.found.offset) && jumped(judged.found.base) ? judged.found : undefined;
		if (unsure !== null && jumped(unsure.base)) unsure = null;
		const machine = clock.wall();
		let found = candidate(reading, { machine, line: passed(), direct });
		if (found !== null && jumped(found.base)) found = null;
		if (found === null) judged = null;
		else {
			last = found;
			if (noted === null || noted.since !== found.since) noted = { since: found.since, at: clock.now() };
			const expired = unsure !== null && clock.now() - unsure.at > limits.time.confirm * 1000;
			const facts = {
				machine,
				line: passed(),
				end: newest?.end ?? null,
				direct,
				forwarded,
				said,
				expired,
				known
			};
			const verdict = judge(found, facts);
			judged = { found, ...verdict };
			// One deadline for every correction that nothing confirms, whatever its size and whatever was said in between. Only a jump
			// starts a new one: without one a clock falls behind only while its machine is paused, and the next root signature proves that.
			if (verdict.by === "digby" && unconfirmed(found.offset, facts)) unsure ??= { at: clock.now(), base: offsetOfClocks() };
			// The clock is right: what was said about a wrong one is over.
			if (said !== null && verdict.use && !big(found.offset) && !waits()) {
				said = null;
				write().catch(() => {});
			}
		}
		tell(note, gone);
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
			doubted = value.unproven === true;
			if (!doubted) known = true;
			if (word(value.said)) said = value.said;
			if (newest !== null && value.start <= newest.start) return;
			newest = { start: value.start, end: value.end };
			// Its end says nothing: how old it is depends on how long Digby was off.
			if (behind(value.start, clock.wall())) shown = "root";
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
		mark: () => ({ at: clock.now() / 1000, free: free() }),

		/**
		 * How many seconds the time jumped between two marks: what the steady clock doesn't explain. That it stands still at the floor is
		 * no jump, and neither is leaving the floor as time passes.
		 */
		moved: (from, to) => Math.max(floor, to.free) - Math.max(floor, from.free + (to.at - from.at)),

		/** What the root's signatures prove, whole seconds: see above. No clock that is ahead moves it. */
		passed,

		/** Whole seconds: see above. */
		wall,

		/**
		 * Between which times a signature's dates may lie for a time server's name (rescue.mjs), or null while no SOA was accepted in this
		 * run: from the root line to Digby's time, and where that is far behind the line, to shortly after the line.
		 * @returns {{ from: number, to: number }|null} Unix seconds
		 */
		span() {
			if (!heard) return null;
			const from = passed();
			// The dates of a signature are 32 bits that go round: a far end that is too far off would read as before the start.
			return { from, to: Math.min(state() === "root" ? latest(from) : wall(), from + limits.time.reach) };
		},

		/**
		 * A signature of the root's SOA was found good. One that began before the newest ever seen is dropped. Its dates have 32 bits and
		 * are read as near the time that has certainly passed: near a machine's clock that is 68 years ahead they would lie in the next
		 * century, and the line would never come back from there.
		 * @param {number} inception - the RRSIG's field
		 * @param {number} expiration - the RRSIG's field
		 * @param {{ forwarded?: boolean }} [source] `forwarded`: a forwarder gave the SOA
		 */
		root(inception, expiration, { forwarded: relayed = false } = {}) {
			const start = near(inception, passed());
			const end = near(expiration, start);
			if (newest !== null && start < newest.start) return;
			heard = true;
			const ended = end < clock.wall() - limits.check.tolerance;
			// Judged against the machine's clock alone, and it stays until the next one: a signature that doesn't come says nothing.
			shown = behind(start, clock.wall()) ? "root" : ended ? "wrong" : "right";
			if (!ended) known = true;
			forwarded = relayed;
			if (!relayed) direct = true;
			newest = { start, end };
			raise(start, up());
			keep();
			settle();
		},

		/** What rummage's `read` gave, or null. @param {object|null} value */
		measured(value) {
			reading = value ?? null;
			settle();
		},

		/**
		 * The difference that counts: `offset` in whole seconds, positive when the machine is ahead, `since` in Unix seconds of Digby's
		 * time; `ask`: it is the administrator's to say; `by`: who put it in use; `why` it isn't.
		 * @returns {{ offset: number|null, servers: number|null, since: number|null, ask: boolean, by: string|null, why: string|null }}
		 */
		difference() {
			const now = holding();
			if (now === null) return { offset: null, servers: null, since: null, ask: false, by: null, why: null };
			return {
				offset: Math.round(now.found.offset / 1000),
				servers: now.found.servers,
				since: Math.floor(wall() - (clock.now() - noted.at) / 1000),
				ask: asks(now.why),
				by: now.by,
				why: now.why
			};
		},

		/**
		 * The administrator's word on the difference shown. It is stored first and used then.
		 * @param {{ kind: "accept"|"refuse", offset: number, who: string }} request `offset`: seconds, as shown
		 * @throws {Error} with `code` "none" when there is nothing to ask, "changed" when another difference is there now; or what the
		 *   write threw
		 */
		async decide({ kind, offset, who }) {
			const now = holding();
			const refusal = (code) => Object.assign(new Error(TEXTS[code]), { code });
			if (now === null || !asks(now.why)) throw refusal("none");
			const present = now.found.offset / 1000;
			if (!(Math.abs(offset - present) <= limits.check.tolerance)) throw refusal("changed");
			const machine = clock.wall();
			const at = Math.floor(machine - present);
			await write({ said: { kind, offset: present, at } });
			const times = `the machine said ${new Date(machine * 1000).toISOString()}, the time servers ${new Date(at * 1000).toISOString()}`;
			settle(`; ${kind === "accept" ? "accepted" : "refused"} by ${who}: ${times}`);
		},

		/** Takes back what was said. A write that fails costs nothing but that it is asked for again after a restart. */
		async clear({ who }) {
			// What is stored has to be known, or it would come back when it is read.
			await (loading ??= read());
			const done = write({ said: null });
			await done.catch(() => {
				said = null;
			});
			settle(`; cleared by ${who}`);
		},

		/** @returns {{ state: "right"|"root"|"wrong"|"corrected"|"doubt", root: number|null }} `root`: the start of the newest root signature */
		status: () => ({ state: state(), root: newest?.start ?? null })
	});
}
