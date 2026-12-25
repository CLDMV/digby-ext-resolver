/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/verify-queue.test.vitest.mjs
 *	@Date: 2026-12-23T21:22:55-08:00 (1798089775)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:22:55-08:00 (1798089775)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The queue of src/lib/verify.mjs: how many checks run at once, whose turn it is, and a call that has ended.
 * The stand-in for crypto.verify keeps every callback, so nothing here waits for a time.
 */

import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createKeys } from "../src/lib/keys.mjs";
import { createVerify } from "../src/lib/verify.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { createSigner, type } from "./helpers/sign.mjs";

const zone = "example.org.";
const clock = createClock();
const sets = new Map();
let keys;
let signer;
let entry;

beforeAll(async () => {
	keys = createKeys();
	await keys.prove();
	signer = createSigner({ zone, algorithm: 13, clock });
	[entry] = keys.load([signer.key]);
});

/** A signed set at `<name>.example.org.`, so that a check can be told apart by the octets it was given. */
function signed(name) {
	if (!sets.has(name)) {
		const records = [{ name: `${name}.${zone}`, type: type.A, class: 1, ttl: 3600, data: { address: "10.0.10.7" } }];
		sets.set(name, { owner: records[0].name, type: type.A, records, signature: signer.sign(records), zone, key: entry });
	}
	return sets.get(name);
}

/** The checks that have been started and not answered, oldest first, and every start in order. */
let held;
let started;
let verify;

beforeEach(() => {
	held = [];
	started = [];
	const run = (_hash, data, _key, _signature, done) => {
		const name = ["a-set", "b-set", "c-set", "n-set"].find((one) => data.includes(one));
		started.push(name);
		held.push(done);
	};
	verify = createVerify({ clock, keys, run });
});

/** Answer the oldest running check. */
const answer = (good = true) => held.shift()(null, good);
const answerAll = () => {
	while (held.length > 0) answer();
};

const many = (call, name, count) => Array.from({ length: count }, () => verify.check(call, signed(name)));

describe("places", () => {
	it("are two over all calls", async () => {
		const checks = [...many({}, "a-set", 4), ...many({}, "b-set", 3), ...many({}, "c-set", 3)];
		expect(verify.status()).toEqual({ running: 2, waiting: 8 });
		expect(held).toHaveLength(2);
		for (let left = 10; left > 0; left--) {
			expect(held.length).toBe(Math.min(2, left));
			answer();
		}
		expect((await Promise.all(checks)).every((result) => result.ok)).toBe(true);
		expect(verify.status()).toEqual({ running: 0, waiting: 0 });
	});

	it("go to a call with one check third at latest, beside a call with a hundred", () => {
		many({}, "a-set", 100);
		many({}, "b-set", 1);
		expect(started).toEqual(["a-set", "a-set"]);
		answer();
		expect(started).toEqual(["a-set", "a-set", "b-set"]);
	});

	it("go to each waiting call in turn", () => {
		many({}, "a-set", 5);
		many({}, "b-set", 3);
		many({}, "c-set", 3);
		while (held.length > 0) answer();
		expect(started.slice(2, 8).sort()).toEqual(["a-set", "a-set", "b-set", "b-set", "c-set", "c-set"]);
		expect(started).toHaveLength(11);
	});

	it("still reach a call while new calls keep arriving", () => {
		many({}, "a-set", 3);
		for (let i = 0; i < 6; i++) {
			many({}, "n-set", 1);
			answer();
		}
		expect(started.filter((name) => name === "a-set")).toHaveLength(3);
	});

	it("count a second answer of one check once", async () => {
		const checks = many({}, "a-set", 4);
		const done = held.shift();
		done(null, true);
		done(null, true);
		expect(verify.status()).toEqual({ running: 2, waiting: 1 });
		expect(held).toHaveLength(2);
		answerAll();
		await Promise.all(checks);
	});

	it("are given back by a run that answers before it returns", async () => {
		const at = createVerify({ clock, keys, run: (_hash, _data, _key, _signature, done) => done(null, true) });
		const call = {};
		const checks = Array.from({ length: 500 }, () => at.check(call, signed("a-set")));
		expect((await Promise.all(checks)).every((result) => result.ok)).toBe(true);
		expect(at.status()).toEqual({ running: 0, waiting: 0 });
	});
});

describe("a call that has ended", () => {
	const gone = { ok: false, reason: "gone", wildcard: false, until: null };

	it("has its waiting checks ended at once, without running them", async () => {
		const a = {};
		const b = {};
		const running = many(a, "a-set", 2);
		const waiting = many(b, "b-set", 3);
		verify.leave(b);
		expect(verify.status()).toEqual({ running: 2, waiting: 0 });
		expect(await Promise.all(waiting)).toEqual([gone, gone, gone]);
		answerAll();
		expect(started).toEqual(["a-set", "a-set"]);
		await Promise.all(running);
	});

	it("has its running checks ended at once, and their places are free only when their answers come", async () => {
		const a = {};
		const running = many(a, "a-set", 2);
		const waiting = many({}, "b-set", 1);
		verify.leave(a);
		expect(await Promise.all(running)).toEqual([gone, gone]);
		expect(verify.status()).toEqual({ running: 2, waiting: 1 });
		expect(started).toEqual(["a-set", "a-set"]);
		answer();
		expect(started).toEqual(["a-set", "a-set", "b-set"]);
		answerAll();
		expect((await waiting[0]).ok).toBe(true);
		expect(verify.status()).toEqual({ running: 0, waiting: 0 });
	});

	it("starts afresh with a later check", async () => {
		const call = {};
		const before = many(call, "a-set", 3);
		verify.leave(call);
		const later = verify.check(call, signed("b-set"));
		answerAll();
		expect((await later).ok).toBe(true);
		await Promise.all(before);
	});

	it("leaves nothing behind when a hundred calls end", async () => {
		const calls = Array.from({ length: 100 }, () => ({}));
		const checks = calls.map((call) => verify.check(call, signed("a-set")));
		for (const call of calls) verify.leave(call);
		expect(verify.status()).toEqual({ running: 2, waiting: 0 });
		answerAll();
		expect(await Promise.all(checks)).toEqual(calls.map(() => gone));
		expect(verify.status()).toEqual({ running: 0, waiting: 0 });
		expect(started).toHaveLength(2);
	});

	it("can be collected, the running one and the waiting one", async () => {
		const references = (() => {
			const ran = {};
			const waited = {};
			verify.check(ran, signed("a-set"));
			verify.check(ran, signed("a-set"));
			verify.check(waited, signed("b-set"));
			verify.leave(ran);
			verify.leave(waited);
			return [new WeakRef(ran), new WeakRef(waited)];
		})();
		answerAll();
		setFlagsFromString("--expose-gc");
		const collect = runInNewContext("gc");
		await new Promise((resolve) => setImmediate(resolve));
		collect();
		expect(references.map((reference) => reference.deref())).toEqual([undefined, undefined]);
		expect(verify.status()).toEqual({ running: 0, waiting: 0 });
	});

	it("that has no check is no error", () => {
		expect(() => verify.leave({})).not.toThrow();
	});
});
