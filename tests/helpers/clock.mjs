/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/clock.mjs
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
 * @fileoverview A fake clock for this package's tests, copied from digby-ext-server `tests/helpers/clock.mjs` at commit a247e4c:
 * `now()` in monotonic milliseconds, `wall()` in Unix seconds, `timers` with the shape of `setTimeout` and `clearTimeout`, and
 * `advance(ms)`, which fires the due timers in order and leaves the clock at the target time. Added here: `shift(seconds)` moves only
 * the wall clock, and `run(ms)` advances while letting waiting promises finish between the timers. One turn of the event loop does
 * that for promises alone. Work that takes longer in real time (`setImmediate`, Node's thread pool) goes through `work(promise)`:
 * `run` waits for it before the next timer fires. Such work must not wait for a timer of this clock.
 */

/** The real one, taken at load. */
const immediate = setImmediate;

/** One turn of the event loop: every promise that can finish does. */
const turn = () => new Promise((resolve) => immediate(resolve));

/**
 * @param {{ now?: number, wall?: number }} [start] `now` in ms, `wall` in Unix seconds at that moment
 * @returns {{ now: () => number, wall: () => number, shift: (seconds: number) => void, timers: { set: Function, clear: Function }, advance: (ms: number) => void, run: (ms: number) => Promise<void>, work: <T>(promise: Promise<T>) => Promise<T>, pending: () => number }}
 */
export function createClock({ now: startNow = 1000, wall: startWall = 1_790_000_000 } = {}) {
	let now = startNow;
	let shifted = 0;
	let next = 1;
	/** @type {Map<number, { at: number, fn: Function }>} */
	const timers = new Map();
	/** @type {Set<Promise<unknown>>} */
	const working = new Set();

	/** Let everything finish that needs no timer. */
	const settle = async () => {
		await turn();
		while (working.size > 0) {
			await Promise.allSettled(working);
			await turn();
		}
	};

	/** Fire the earliest timer due at or before `target`. Answers false when there is none. */
	const fire = (target) => {
		let due = null;
		for (const [id, timer] of timers) if (timer.at <= target && (due === null || timer.at < due.timer.at)) due = { id, timer };
		if (due === null) return false;
		timers.delete(due.id);
		now = Math.max(now, due.timer.at);
		due.timer.fn();
		return true;
	};

	const clock = {
		now: () => now,
		wall: () => Math.floor(startWall + shifted + (now - startNow) / 1000),
		shift(seconds) {
			shifted += seconds;
		},
		timers: {
			set(fn, ms) {
				const id = next++;
				timers.set(id, { at: now + ms, fn });
				return id;
			},
			clear(id) {
				timers.delete(id);
			}
		},
		advance(ms) {
			const target = now + ms;
			while (fire(target));
			now = target;
		},
		async run(ms) {
			const target = now + ms;
			await settle();
			while (fire(target)) await settle();
			now = Math.max(now, target);
		},
		work(promise) {
			const done = () => working.delete(promise);
			working.add(promise);
			promise.then(done, done);
			return promise;
		},
		pending: () => timers.size
	};
	return clock;
}
