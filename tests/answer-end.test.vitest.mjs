/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/answer-end.test.vitest.mjs
 *	@Date: 2026-12-25T09:34:00-08:00 (1798220040)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T09:34:00-08:00 (1798220040)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview How a call ends (design 3, row C8): aborted at any step of a chain it stops the exchanges, sends nothing more, and
 * keeps no timer, no listener and nothing of its options.
 */

import { getEventListeners } from "node:events";
import { setImmediate } from "node:timers/promises";
import v8 from "node:v8";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { settle } from "./helpers/asking.mjs";
import { types } from "./helpers/walking.mjs";
import { optionsFor, world } from "./helpers/answering.mjs";
import { wellFormed } from "./helpers/shape.mjs";
import { createResolve } from "../src/lib/answer.mjs";

v8.setFlagsFromString("--expose-gc");
const gc = vm.runInNewContext("gc");

/** A chain over three zones: www.example.net. to a.example.org. to b.example.com. */
const chained = () => world({ net: "www CNAME a.example.org.", org: "a CNAME b.example.com.", com: "b A 203.0.113.9" });
const QUESTION = Object.freeze({ name: "www.example.net.", type: types.A, class: 1 });
const resolver = (where) => createResolve({ walk: where.walk, clock: where.clock });

/** Abort as the `n`th exchange goes out. */
function abortAt(where, n, controller) {
	const real = where.exchange.udp;
	let count = 0;
	where.exchange.udp = (options) => {
		const promise = real(options);
		if (++count === n) controller.abort();
		return promise;
	};
}

/** Nothing of the call is left: no exchange runs, no timer waits, the signal has no listener, and time brings nothing more. */
async function left(where, signal) {
	const sent = where.exchange.calls.length;
	const state = [where.exchange.running(), where.clock.pending(), getEventListeners(signal, "abort").length];
	await where.clock.run(60000);
	return [...state, where.exchange.calls.length - sent];
}

describe("the end of a call", () => {
	it("C8: leaves nothing behind after an answer", async () => {
		const where = chained();
		const { signal } = new AbortController();
		const out = await settle(where, resolver(where)(QUESTION, optionsFor({ signal })));
		expect(wellFormed(out.value, QUESTION)).toBe(true);
		expect(out.value?.answers.length).toBe(3);
		expect(await left(where, signal)).toEqual([0, 0, 0, 0]);
	});

	it("C8: stops at whichever exchange the call is aborted", async () => {
		const whole = chained();
		await settle(whole, resolver(whole)(QUESTION, optionsFor()));
		const total = whole.exchange.calls.length;
		expect(total).toBeGreaterThan(4);
		for (let n = 1; n <= total; n++) {
			const where = chained();
			const controller = new AbortController();
			abortAt(where, n, controller);
			const out = await settle(where, resolver(where)(QUESTION, optionsFor({ signal: controller.signal })));
			expect([n, out.error?.code, where.exchange.calls.length]).toEqual([n, "timeout", n]);
			expect([n, ...(await left(where, controller.signal))]).toEqual([n, 0, 0, 0, 0]);
		}
	});

	for (const [link, target] of [
		[1, "a.example.org."],
		[2, "b.example.com."]
	]) {
		it(`C8: asks nothing more when the call is aborted while stop is asked at link ${link}`, async () => {
			const where = chained();
			const controller = new AbortController();
			let at = 0;
			const stop = (name) => {
				if (name === target) {
					at = where.exchange.calls.length;
					controller.abort();
				}
				return false;
			};
			const out = await settle(where, resolver(where)(QUESTION, optionsFor({ signal: controller.signal, stop })));
			expect([out.error?.code, where.exchange.calls.length]).toEqual(["timeout", at]);
			expect(await left(where, controller.signal)).toEqual([0, 0, 0, 0]);
		});
	}

	it("C8: rejects a call that is aborted before it starts, and asks nothing", async () => {
		const where = chained();
		const controller = new AbortController();
		controller.abort();
		const out = await settle(where, resolver(where)(QUESTION, optionsFor({ signal: controller.signal })));
		expect([out.error?.code, where.exchange.calls.length]).toEqual(["timeout", 0]);
	});

	it("C8: keeps nothing of a call's options, whether it answered, failed or was aborted", async () => {
		const where = chained();
		const resolve = resolver(where);
		const kept = [];
		/** One call with options that nobody but it holds, unless `keep` says so. */
		async function call(how, keep = false) {
			const controller = new AbortController();
			const stop = () => {
				if (how === "failed") throw new Error("no");
				if (how === "aborted") controller.abort();
				return false;
			};
			const options = optionsFor({ signal: controller.signal, stop, address: () => null });
			await settle(where, resolve(QUESTION, options));
			if (keep) kept.push(options);
			return new WeakRef(options);
		}
		const refs = [await call("answered"), await call("failed"), await call("aborted")];
		const control = await call("answered", true);
		await setImmediate();
		gc();
		expect(control.deref()).toBe(kept[0]);
		expect(refs.map((ref) => ref.deref())).toEqual([undefined, undefined, undefined]);
	});
});
