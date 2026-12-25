/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/denial-work.test.vitest.mjs
 *	@Date: 2026-12-24T04:01:14-08:00 (1798113674)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T04:01:14-08:00 (1798113674)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/denial.mjs: how much hashing one call may do, what it remembers, and when it gives way.
 */

import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { describe, expect, it, vi } from "vitest";
import { createDenial } from "../src/lib/denial.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { SALT } from "./helpers/denial-sets.mjs";
import { createSigner, prove, signZone, type } from "./helpers/sign.mjs";

/* The same createHash, counted. */
vi.mock("node:crypto", async (original) => {
	const actual = await original();
	return { ...actual, createHash: vi.fn(actual.createHash) };
});

const zone = "example.";
const clock = createClock();
const signer = createSigner({ zone, algorithm: 13, clock });
const record = (name, kind, data) => ({ name, type: kind, class: 1, ttl: 3600, data });
const RECORDS = [
	record(zone, type.SOA, { mname: "ns.example.", rname: "admin.example.", serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 }),
	record(zone, type.NS, { target: "ns.example." }),
	record("ns.example.", type.A, { address: "198.51.100.1" })
];
const signed = signZone(RECORDS, { signer, denial: { salt: SALT, iterations: 50 } });

/** A name of 34 labels, `example.` among them, every label its own. */
const deep = (mark) => `${Array.from({ length: 33 }, (_, i) => `${mark}${i}`).join(".")}.example.`;
const question = (name) => ({ zone, name, type: type.A, sets: prove(signed, name, type.A) });
const hashings = () => vi.mocked(createHash).mock.calls.filter(([algorithm]) => algorithm === "sha1").length;

describe("the rounds of one call", () => {
	/* 35 hashes of 51 rounds: the name, the 33 names above it up to the zone, and the wildcard. */
	const whole = 35 * 51;

	it("judges a name of 34 labels with 50 iterations in at most 1,785 rounds", async () => {
		const denial = createDenial();
		const work = denial.begin();
		const asked = question(deep("a"));
		vi.mocked(createHash).mockClear();
		expect((await denial.judge(work, asked)).verdict).toBe("nxdomain");
		expect(work.rounds).toBeLessThanOrEqual(1785);
		expect(work.rounds).toBe(whole);
		expect(hashings()).toBe(whole);
	});

	it("says limit for a second such name, before making the hash that would be too much", async () => {
		const denial = createDenial();
		const work = denial.begin();
		await denial.judge(work, question(deep("a")));
		const second = question(deep("b"));
		vi.mocked(createHash).mockClear();
		await expect(denial.judge(work, second)).rejects.toMatchObject({ code: "limit" });
		/* 2000 - 1785 leaves room for 4 hashes of 51. */
		expect(hashings()).toBe(4 * 51);
		expect(work.rounds).toBe(whole + 4 * 51);
	});

	it("hashes nothing for the same name again", async () => {
		const denial = createDenial();
		const work = denial.begin();
		const asked = question(deep("a"));
		await denial.judge(work, asked);
		vi.mocked(createHash).mockClear();
		expect(await denial.judge(work, asked).catch((err) => err)).toMatchObject({ verdict: "nxdomain" });
		expect(hashings()).toBe(0);
		expect(work.rounds).toBe(whole);
	});

	it("shares nothing between two calls", async () => {
		const denial = createDenial();
		const [one, two] = [denial.begin(), denial.begin()];
		const asked = question(deep("a"));
		await denial.judge(one, asked);
		vi.mocked(createHash).mockClear();
		await denial.judge(two, asked);
		expect(hashings()).toBe(whole);
		expect(two.rounds).toBe(whole);
		expect(two.hashes).not.toBe(one.hashes);
	});

	it("gives way after every 8 hashes", async () => {
		const at = [];
		const denial = createDenial({ pause: async () => at.push(hashings()) });
		const asked = question(deep("a"));
		vi.mocked(createHash).mockClear();
		await denial.judge(denial.begin(), asked);
		expect(at).toEqual([8 * 51, 16 * 51, 24 * 51, 32 * 51]);
	});

	it("gives way to the event loop when no pause is given", async () => {
		const denial = createDenial();
		const asked = question(deep("a"));
		let ran = false;
		setImmediate(() => {
			ran = true;
		});
		await denial.judge(denial.begin(), asked);
		expect(ran).toBe(true);
	});

	it("measures, without judging the time", async () => {
		let last = performance.now();
		let longest = 0;
		const mark = () => {
			const now = performance.now();
			longest = Math.max(longest, now - last);
			last = now;
		};
		const denial = createDenial({ pause: async () => mark() });
		const work = denial.begin();
		const asked = question(deep("a"));
		last = performance.now();
		await denial.judge(work, asked);
		mark();
		console.log(`measure: ${work.rounds} rounds, longest stretch between two pauses ${longest.toFixed(2)} ms`);
		expect(work.rounds).toBe(whole);
	});
});
