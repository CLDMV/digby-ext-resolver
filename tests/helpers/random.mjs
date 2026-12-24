/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/random.mjs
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
 * @fileoverview The random source of this package's tests: a fixed sequence (mulberry32, as `seeded` in digby-ext-server
 * `tests/helpers/reply-fixtures.mjs`), with values a test can queue in front of it.
 */

/**
 * @param {number} seed
 * @returns {() => number} numbers from 0 up to, not including, 1
 */
function seeded(seed) {
	let s = seed >>> 0;
	return () => {
		s = (s + 0x6d2b79f5) >>> 0;
		let t = s;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

/**
 * @param {{ seed: number }} options
 * @returns {{ int: (max: number) => number, bytes: (size: number) => Uint8Array, next: (...values: number[]) => void }}
 *   `int(max)` is a whole number from 0 to max − 1. `next` queues values that `int` gives first, in order; one that doesn't fit
 *   the asked range throws. `bytes` never takes a queued value.
 */
export function createRandom({ seed } = {}) {
	if (!Number.isInteger(seed)) throw new TypeError("createRandom: seed must be a whole number");
	const draw = seeded(seed);
	const queued = [];

	return {
		int(max) {
			if (!Number.isInteger(max) || max < 1 || max > 4294967296) throw new TypeError(`random.int: max ${max} is not from 1 to 2^32`);
			if (queued.length === 0) return Math.floor(draw() * max);
			const value = queued.shift();
			if (!Number.isInteger(value) || value < 0 || value >= max) throw new RangeError(`random.int: the queued ${value} does not fit int(${max})`);
			return value;
		},
		bytes(size) {
			if (!Number.isInteger(size) || size < 0) throw new TypeError(`random.bytes: size ${size} is not a count`);
			return Uint8Array.from({ length: size }, () => Math.floor(draw() * 256));
		},
		next(...values) {
			queued.push(...values);
		}
	};
}
