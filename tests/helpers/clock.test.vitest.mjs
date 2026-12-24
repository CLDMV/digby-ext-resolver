/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/clock.test.vitest.mjs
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
 * @fileoverview The fake clock (tests/helpers/clock.mjs).
 */

import { describe, expect, it } from "vitest";
import { createClock } from "./clock.mjs";

describe("the fake clock", () => {
	it("starts at the given times, now in ms and wall in seconds", () => {
		const clock = createClock({ now: 5, wall: 100 });
		expect([clock.now(), clock.wall()]).toEqual([5, 100]);
		clock.advance(1999);
		expect([clock.now(), clock.wall()]).toEqual([2004, 101]);
	});

	it("fires the due timers in the order of their times and ends at the target", () => {
		const clock = createClock({ now: 0 });
		const fired = [];
		clock.timers.set(() => fired.push(["late", clock.now()]), 30);
		clock.timers.set(() => fired.push(["early", clock.now()]), 10);
		clock.timers.set(() => fired.push(["beyond", clock.now()]), 90);
		clock.advance(50);
		expect(fired).toEqual([
			["early", 10],
			["late", 30]
		]);
		expect([clock.now(), clock.pending()]).toEqual([50, 1]);
	});

	it("never fires a cleared timer", () => {
		const clock = createClock();
		let fired = 0;
		const id = clock.timers.set(() => fired++, 10);
		expect(clock.pending()).toBe(1);
		clock.timers.clear(id);
		clock.advance(20);
		expect([fired, clock.pending()]).toEqual([0, 0]);
	});

	it("shift moves only the wall clock, either way", () => {
		const clock = createClock({ now: 1000, wall: 500 });
		clock.shift(3600);
		expect([clock.now(), clock.wall()]).toEqual([1000, 4100]);
		clock.shift(-3700);
		expect([clock.now(), clock.wall()]).toEqual([1000, 400]);
		clock.advance(2000);
		expect([clock.now(), clock.wall()]).toEqual([3000, 402]);
	});

	it("run fires a timer that another timer sets", async () => {
		const clock = createClock({ now: 0 });
		const fired = [];
		clock.timers.set(() => clock.timers.set(() => fired.push(clock.now()), 10), 10);
		await clock.run(25);
		expect(fired).toEqual([20]);
		expect(clock.now()).toBe(25);
	});

	it("run lets waiting promises finish before the next timer fires", async () => {
		const clock = createClock({ now: 0 });
		const order = [];
		const first = new Promise((resolve) => clock.timers.set(resolve, 10));
		first
			.then(() => null)
			.then(() => null)
			.then(() => {
				order.push("after the first");
				clock.timers.set(() => order.push(`set afterwards at ${clock.now()}`), 5);
			});
		clock.timers.set(() => order.push("second"), 30);
		await clock.run(40);
		expect(order).toEqual(["after the first", "set afterwards at 15", "second"]);
	});

	it("run lets promises that are already waiting set their timer first", async () => {
		const clock = createClock({ now: 0 });
		let fired = false;
		Promise.resolve()
			.then(() => null)
			.then(() => clock.timers.set(() => (fired = true), 5));
		await clock.run(10);
		expect(fired).toBe(true);
	});

	it("run waits for work outside the clock before the next timer fires", async () => {
		const clock = createClock({ now: 0 });
		const order = [];
		const pause = () => clock.work(new Promise((resolve) => setImmediate(resolve)));
		const hashing = (async () => {
			for (let i = 0; i < 5; i++) await pause();
			order.push(`done at ${clock.now()}`);
		})();
		clock.timers.set(() => order.push("timer"), 10);
		await clock.run(20);
		await hashing;
		expect(order).toEqual(["done at 0", "timer"]);
	});

	it("run leaves a timer beyond the target waiting", async () => {
		const clock = createClock({ now: 0 });
		clock.timers.set(() => {}, 100);
		await clock.run(99);
		expect([clock.now(), clock.pending()]).toEqual([99, 1]);
	});
});
