/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/random.test.vitest.mjs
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
 * @fileoverview The test random source (tests/helpers/random.mjs).
 */

import { describe, expect, it } from "vitest";
import { createRandom } from "./random.mjs";

const draws = (random, count, max = 4294967296) => Array.from({ length: count }, () => random.int(max));

describe("the random source", () => {
	it("gives the same sequence for the same seed and another for another", () => {
		expect(draws(createRandom({ seed: 1 }), 20)).toEqual(draws(createRandom({ seed: 1 }), 20));
		expect(draws(createRandom({ seed: 1 }), 20)).not.toEqual(draws(createRandom({ seed: 2 }), 20));
	});

	it("keeps int below max and reaches both ends of a small max", () => {
		const random = createRandom({ seed: 3 });
		for (const max of [1, 2, 3, 7, 16]) {
			const seen = new Set(draws(random, 1000, max));
			expect([...seen].sort((a, b) => a - b)).toEqual(Array.from({ length: max }, (_, i) => i));
		}
	});

	it("does not start over within 100,000 draws of 32 bits", () => {
		const values = draws(createRandom({ seed: 4 }), 100_000);
		const starts = values.findIndex((value, i) => i > 0 && value === values[0] && values[i + 1] === values[1] && values[i + 2] === values[2]);
		const different = new Set(values).size;
		console.log(`random source: ${different} different values in ${values.length} draws`);
		expect(starts).toBe(-1);
		// Chance alone repeats about one value in this many draws.
		expect(different).toBeGreaterThan(99_900);
	});

	it("gives queued values first, in order, and then the sequence from its start", () => {
		const random = createRandom({ seed: 5 });
		random.next(4, 0);
		random.next(2);
		expect(draws(random, 3, 5)).toEqual([4, 0, 2]);
		expect(draws(random, 5)).toEqual(draws(createRandom({ seed: 5 }), 5));
	});

	it.each([[5], [-1], [1.5]])("refuses the queued %s for int(5)", (value) => {
		const random = createRandom({ seed: 6 });
		random.next(value);
		expect(() => random.int(5)).toThrow(RangeError);
	});

	it("gives bytes of the asked size from the sequence, leaving queued values alone", () => {
		const random = createRandom({ seed: 7 });
		random.next(3);
		const bytes = random.bytes(1000);
		expect(bytes).toBeInstanceOf(Uint8Array);
		expect(bytes).toHaveLength(1000);
		expect(new Set(bytes).size).toBeGreaterThan(200);
		expect(bytes).toEqual(createRandom({ seed: 7 }).bytes(1000));
		expect(random.int(10)).toBe(3);
	});

	it("refuses a wrong call", () => {
		expect(() => createRandom({})).toThrow(TypeError);
		const random = createRandom({ seed: 8 });
		expect(() => random.int(0)).toThrow(TypeError);
		expect(() => random.int(2.5)).toThrow(TypeError);
		expect(() => random.bytes(-1)).toThrow(TypeError);
	});
});
