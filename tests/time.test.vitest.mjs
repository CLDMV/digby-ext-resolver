/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/time.test.vitest.mjs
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
 * @fileoverview Digby's time: the machine's clock, never behind the newest signature of the root's SOA. The rows about what may be
 * given to it at all are in anchors.test.vitest.mjs.
 */

import { describe, expect, it } from "vitest";
import { createClock } from "./helpers/clock.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createAnchorWorld, createMemory, DAY, HOUR, REAL } from "./helpers/anchors.mjs";
import { createTime, FLOOR } from "../src/lib/time.mjs";

const T = REAL;

function world({ wall = 100, value = null, uptime, boot } = {}) {
	const clock = createClock({ wall });
	const memory = createMemory(clock, { uptime, boot });
	memory.value = value;
	return { clock, memory, time: createTime({ clock, memory }) };
}

describe("the line", () => {
	it("starts at the date of the built-in root file and adds nothing for time passed", async () => {
		const { clock, time } = world();
		await time.load();
		clock.advance(1000 * HOUR);
		expect(FLOOR).toBe(Date.parse("2026-12-22T00:00:00Z") / 1000);
		expect(time.wall(), "the floor").toBe(FLOOR);
		expect(time.status()).toEqual({ state: "right", root: null });
	});

	it("is the machine's time where that is later", () => {
		const { time } = world({ wall: T + 5000 });
		time.root(T, T + DAY);
		expect(time.wall()).toBe(T + 5000);
	});

	it("runs with the uptime from the newest signature and never goes back", () => {
		const { clock, time } = world();
		time.root(T, T + DAY);
		clock.advance(1_000_500);
		expect(time.wall(), "whole seconds, down").toBe(T + 1000);
		time.root(T + 10, T + DAY);
		expect(time.wall(), "a newer signature that is behind").toBe(T + 1000);
		time.root(T - 500, T + 5 * DAY);
		expect([time.wall(), time.status().root], "an older one is dropped").toEqual([T + 1000, T + 10]);
		time.root(T + 2000, T + DAY);
		expect(time.wall()).toBe(T + 2000);
	});

	it.each([
		["starts as far ahead as the tolerance", [300, 1000], "right"],
		["starts a second further ahead", [301, 1000], "root"],
		["ended as long ago as the tolerance", [-1000, -300], "right"],
		["ended a second longer ago", [-1000, -301], "wrong"]
	])("judges a signature that %s", (_name, [start, end], expected) => {
		const { clock, time } = world({ wall: T });
		time.root(T + start, T + end);
		expect(time.status().state).toBe(expected);
		clock.advance(100 * HOUR);
		expect(time.status().state, "hours without a signature change nothing").toBe(expected);
		clock.shift(20 * DAY);
		expect(time.status().state).toBe(expected);
	});

	it("uses the monotonic clock where there is no uptime", () => {
		const clock = createClock({ wall: 100 });
		const time = createTime({ clock });
		time.root(T, T + DAY);
		clock.advance(HOUR);
		expect(time.wall()).toBe(T + 3600);
	});
});

describe("what was stored", () => {
	const value = (over) => ({ start: T, end: T + DAY, uptime: 5000, boot: "boot-1", ...over });

	it.each([
		["the same boot: the time since counts", value(), { uptime: 8000 }, T + 3000],
		["the same boot with more uptime stored than now: nothing since", value(), { uptime: 100 }, T],
		["another boot: the present uptime", value({ uptime: 50 }), { uptime: 700, boot: "boot-2" }, T + 700],
		["no boot name, a reboot with the uptime still below the stored one: the present uptime", value({ boot: null }), { uptime: 100, boot: null }, T + 100],
		["no boot name, a reboot with the uptime past the stored one: less than really passed", value({ uptime: 50, boot: null }), { uptime: 700, boot: null }, T + 650]
	])("after %s", async (name, stored, machine, expected) => {
		const { time } = world({ value: stored, ...machine });
		await time.load();
		expect(time.wall(), `after ${name}`).toBe(expected);
		expect(time.status().root).toBe(T);
	});

	it("counts only the time since the stored uptime when Digby alone was restarted on a machine without a boot name", async () => {
		const clock = createClock({ wall: 100 });
		const memory = createMemory(clock, { uptime: 30 * DAY, boot: null });
		createTime({ clock, memory }).root(T, T + DAY);
		await clock.run(1000 * 1000);
		const again = createTime({ clock, memory });
		await again.load();
		expect(again.wall(), "not the 30 days the machine has been up").toBe(T + 1000);
	});

	it.each([
		["nothing", null],
		["text", "yes"],
		["a start later than the end", value({ end: T - 1 })],
		["a missing uptime", value({ uptime: undefined })]
	])("counts %s as none", async (_name, stored) => {
		const { time } = world({ value: stored });
		await time.load();
		expect([time.wall(), time.status().root]).toEqual([FLOOR, null]);
	});

	it("never rejects when it can't be read", async () => {
		const clock = createClock({ wall: 100 });
		const time = createTime({ clock, memory: { read: async () => Promise.reject(new Error("unreadable")) } });
		await expect(time.load()).resolves.toBeUndefined();
		expect(time.wall()).toBe(FLOOR);
	});

	it("K17: keeps a start later than the machine's clock, with no network", async () => {
		const { time } = world({ wall: T - 30 * DAY, value: value(), uptime: 8000 });
		await time.load();
		expect(time.wall(), "K17").toBe(T + 3000);
		time.root(T - 10 * DAY, T + DAY);
		expect(time.wall(), "K17: an older SOA").toBe(T + 3000);
	});

	it("is written at the first signature and then at most once a day", async () => {
		const { clock, memory, time } = world();
		time.root(T, T + DAY);
		clock.advance(HOUR);
		time.root(T + 3600, T + DAY);
		await clock.run(0);
		expect(memory.writes, "one write in a day").toEqual([{ start: T, end: T + DAY, uptime: 1000, boot: "boot-1" }]);
		clock.advance(23 * HOUR);
		time.root(T + DAY, T + 2 * DAY);
		await clock.run(0);
		expect(memory.writes.length).toBe(2);
	});

	it("isn't written again by restarts until a signature is a day newer", async () => {
		const { clock, memory, time } = world();
		time.root(T, T + DAY);
		await clock.run(0);
		let again;
		for (let i = 1; i <= 3; i++) {
			again = createTime({ clock, memory });
			await again.load();
			again.root(T + i * 3600, T + DAY);
			await clock.run(0);
		}
		expect(memory.writes.length, "three restarts").toBe(1);
		again.root(T + DAY, T + 2 * DAY);
		await clock.run(0);
		expect(memory.writes.length).toBe(2);
	});

	it("shows by its start that the machine's clock is behind, and nothing by its end", async () => {
		const behind = world({ wall: T - 30 * DAY, value: value(), uptime: 8000 });
		await behind.time.load();
		expect(behind.time.status(), "a stored start").toEqual({ state: "root", root: T });
		const later = world({ wall: T + 30 * DAY, value: value(), uptime: 8000 });
		await later.time.load();
		expect(later.time.status(), "a stored end").toEqual({ state: "right", root: T });
	});

	it("goes on when a write fails", async () => {
		const clock = createClock({ wall: 100 });
		let writes = 0;
		const time = createTime({
			clock,
			memory: {
				write: () => {
					writes++;
					throw new Error("full");
				}
			}
		});
		time.root(T, T + DAY);
		await clock.run(0);
		expect([writes, time.wall()]).toEqual([1, T]);
	});
});

const EVENTS = ["good", "old", "forged", "missing", "restart", "restart without a boot name", "reboot", "reboot without a boot name", "step", "pause"];

/**
 * One run of the whole chain with what a network and a machine can do to it. Returns what was found wrong.
 * `fault` makes the machine's memory lie, to show that the run notices.
 */
async function run(seed, seen, { fault = 0 } = {}) {
	const random = createRandom({ seed });
	const made = createAnchorWorld({ seed, nsTtl: 30 * DAY });
	const { clock, zone } = made;
	const memory = createMemory(clock);
	const write = memory.write;
	memory.write = (value) => write({ ...value, start: value.start + fault, end: value.end + fault });

	let age = 0;
	let mode = "good";
	const dates = () => ({ inception: made.real() - 3600 - age, expiration: made.real() + 14 * DAY - age });
	zone.keyDates = dates;
	zone.soaDates = dates;
	zone.answer = () => (mode === "missing" ? null : undefined);
	await made.start({ memory });

	const wrong = [];
	const line = () => {
		const machine = clock.wall();
		clock.shift(-machine);
		const value = made.made.time.wall();
		clock.shift(machine);
		return value;
	};
	let last = line();
	let boots = 1;

	const events = 1 + random.int(40);
	for (let i = 0; i < events; i++) {
		const event = EVENTS[random.int(EVENTS.length)];
		seen[event] = (seen[event] ?? 0) + 1;
		age = event === "old" ? 5 * DAY : 0;
		zone.forged = event === "forged";
		mode = event === "missing" ? "missing" : "good";
		const before = made.made.time.status().root;
		if (event.startsWith("restart") || event.startsWith("reboot")) {
			made.made.anchors.stop();
			if (event.startsWith("reboot")) memory.reboot(`boot-${++boots}`);
			memory.boots = event.endsWith("without a boot name") ? null : `boot-${boots}`;
			const rest = { ...made.store.root.get() };
			delete rest.keys;
			made.store.root.set(rest);
			made.build({ memory });
			made.made.anchors.start();
			last = 0;
		}
		if (event === "step") clock.shift(random.int(20) * DAY - 10 * DAY);
		if (event === "pause") made.pause(random.int(10 * DAY));
		await clock.run(HOUR);

		const { root } = made.made.time.status();
		// What a restart loads may be older than what ran before, never older than what was stored.
		if (event === "forged" && root !== before) wrong.push(`${seed}/${i} forged: a forged reply moved the newest signature`);
		const now = line();
		const stored = memory.value?.start ?? 0;
		if (now < stored - fault) wrong.push(`${seed}/${i} ${event}: the line is behind what was stored`);
		if (now < last) wrong.push(`${seed}/${i} ${event}: the line went back`);
		// Every signature the zone made began before the time it was made at, so the line is never ahead of the true time.
		const bound = Math.max(FLOOR, made.real());
		if (now > bound) wrong.push(`${seed}/${i} ${event}: the line is ${now - bound} s ahead of the time that passed`);
		last = now;
	}
	made.stop();
	return wrong;
}

describe("seeded runs of good, old, forged and missing replies, restarts, reboots, clock steps and pauses", () => {
	it.each([0, 1, 2, 3, 4, 5])(
		"block %i of 50 seeds keeps the line",
		async (block) => {
			const seen = {};
			const wrong = [];
			for (let seed = block * 50 + 1; seed <= block * 50 + 50; seed++) wrong.push(...(await run(seed, seen)));
			process.stdout.write(`time: seeds ${block * 50 + 1} to ${block * 50 + 50}, events ${JSON.stringify(seen)}\n`);
			expect(Object.keys(seen).sort()).toEqual([...EVENTS].sort());
			expect(wrong.slice(0, 5)).toEqual([]);
		},
		300_000
	);

	it("notices a fault that is built in: a memory that stores a later start", async () => {
		const wrong = [];
		for (let seed = 1; seed <= 20; seed++) wrong.push(...(await run(seed, {}, { fault: 100 * DAY })));
		expect(wrong.filter((each) => each.includes("ahead")).length).toBeGreaterThan(0);
	}, 300_000);
});
