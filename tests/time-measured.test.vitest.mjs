/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/time-measured.test.vitest.mjs
 *	@Date: 2026-12-25T15:00:00-08:00 (1798239600)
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
 * @fileoverview src/lib/time.mjs with what rummage's time service measured: which difference is used, for how long, and the
 * administrator's word about it. The reading is a stand-in and the clock is the helpers': nothing is sent. Days are days of that clock.
 * `T` is the true time at the start of a row.
 */

import { describe, expect, it } from "vitest";
import { createClock } from "./helpers/clock.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createMemory, DAY, REAL } from "./helpers/anchors.mjs";
import { limits } from "../src/lib/limits.mjs";
import { createTime } from "../src/lib/time.mjs";

const T = REAL;
/** Seconds, as `DAY` is; the helpers' `HOUR` is in milliseconds. */
const HOUR = 3_600;
const YEAR = 365 * DAY;
/** For rows whose line starts before the built-in floor, which lies 24 days before `T`. */
const EARLY = T - 100 * DAY;
/** As far ahead as most rows put the machine. */
const FAR = 20 * DAY;

/** A stored value whose signature began a day ago, in this boot. */
const yesterday = (over) => ({ start: T - DAY, end: T + 12 * DAY, uptime: 500, boot: "boot-1", ...over });

/**
 * A machine that is `off` seconds wrong, with its memory and Digby's time on it. `start` makes a second Digby on the same machine.
 */
function machine({ off = 0, value = null, uptime, boot, floor } = {}) {
	const clock = createClock({ wall: T + off });
	const memory = createMemory(clock, { uptime, boot });
	memory.value = value;
	const lines = [];
	let slept = 0;
	let since = 0;
	const made = {
		clock,
		memory,
		lines,
		time: createTime({ clock, memory, floor, say: (line) => lines.push(line) }),
		/** The true time. */
		real: () => T + slept + Math.floor((clock.now() - 1000) / 1000),
		/** The true time passes while the steady clock stands. */
		sleep(seconds) {
			slept += seconds;
			clock.shift(seconds);
		},
		base: () => clock.wall() * 1000 - clock.now(),
		/** A root signature of an hour ago, good for 13 days, from the root's own servers unless said else. */
		sign({ at = made.real() - HOUR, days = 13, forwarded = false } = {}) {
			made.time.root(at, at + days * DAY, { forwarded });
		},
		/** What rummage's `read` gives: seconds the machine is ahead, or null, and a value that waits for a second server. */
		reading(offset, { servers = 2, waiting = null, since: given } = {}) {
			const at = given ?? ++since;
			return {
				offset: offset === null ? null : offset * 1000,
				servers,
				since: at,
				base: made.base(),
				waiting: waiting === null ? null : { offset: waiting * 1000, since: at, base: made.base() }
			};
		},
		says(offset, options) {
			made.time.measured(made.reading(offset, options));
		},
		async start() {
			made.time = createTime({ clock, memory, floor, say: (line) => lines.push(line) });
			await made.time.load();
			return made.time;
		},
		/** How the difference stands, in one line. */
		stands: () => {
			const { by, why, ask } = made.time.difference();
			return [by, why, ask, made.time.status().state];
		}
	};
	return made;
}

/** A machine 20 days ahead with a start stored yesterday, after its first root signature. */
async function ahead(options) {
	const made = machine({ off: FAR, value: yesterday() });
	await made.time.load();
	made.sign(options);
	return made;
}

/** The same with one server and a forwarded SOA: the administrator's to decide. */
async function asked() {
	const made = await ahead({ forwarded: true });
	made.says(FAR, { servers: 1 });
	return made;
}

const accept = (made, offset = FAR) => made.time.decide({ kind: "accept", offset, who: "the owner" });
const refuse = (made, offset = FAR) => made.time.decide({ kind: "refuse", offset, who: "the owner" });

describe("a clock that is wrong at a start", () => {
	it("K10: 20 days ahead is corrected from two servers, and from one only beside an SOA from the root's servers", async () => {
		const two = await ahead();
		expect(two.time.status().state).toBe("wrong");
		two.says(FAR);
		expect([two.time.wall(), ...two.stands()]).toEqual([two.real(), "digby", null, false, "corrected"]);
		const one = await ahead();
		one.says(null, { waiting: FAR });
		expect([one.time.wall(), ...one.stands()]).toEqual([one.real(), "digby", null, false, "corrected"]);
		const relayed = await ahead({ forwarded: true });
		relayed.says(null, { waiting: FAR });
		expect(relayed.stands()).toEqual([null, "alone", true, "wrong"]);
		expect(relayed.time.wall()).toBe(T + FAR);
	});

	it("K10e: with nothing stored it asks at the first start and at every one after it", async () => {
		const made = machine({ off: FAR });
		for (let start = 1; start <= 3; start++) {
			await made.start();
			made.sign({ at: T - HOUR });
			made.says(FAR);
			await made.clock.run(0);
			expect(made.stands(), `start ${start}`).toEqual([null, "first", true, "wrong"]);
			expect(made.memory.value.unproven, `start ${start}`).toBe(true);
		}
		// A signature that hasn't ended by the machine's clock proves the start, and it is written so although no day has passed.
		made.clock.shift(-FAR);
		made.sign({ at: T - HOUR });
		await made.clock.run(0);
		expect(made.memory.value).toEqual({ start: T - HOUR, end: T - HOUR + 13 * DAY, uptime: expect.any(Number), boot: "boot-1" });
	});

	it("K12b: 5 years behind, then what the servers measured, then a time after the end of the root's signature", async () => {
		const made = machine({ off: -5 * YEAR });
		made.sign();
		expect([made.time.wall(), made.time.status().state]).toEqual([T - HOUR, "root"]);
		made.says(-5 * YEAR);
		expect([made.time.wall(), ...made.stands()]).toEqual([T, "digby", null, false, "corrected"]);
		made.says(-5 * YEAR - 14 * DAY);
		expect(made.stands()).toEqual([null, "end", false, "root"]);
		expect(made.time.wall()).toBe(T - HOUR);
	});

	it.each([
		["an hour", HOUR, "digby"],
		["3 days", 3 * DAY, "digby"],
		["12 days", 12 * DAY, "digby"],
		["14 days", 14 * DAY, null]
	])("K19: the first start, ahead by %s", (_name, off, by) => {
		const made = machine({ off });
		made.sign({ at: T - HOUR });
		made.says(off);
		expect(made.stands()).toEqual(by === null ? [null, "first", true, "wrong"] : [by, null, false, "corrected"]);
	});

	it("K19: 20 minutes behind stays corrected for a day", () => {
		const made = machine({ off: -1200 });
		made.says(-1200);
		made.sign();
		made.clock.advance(2 * DAY * 1000);
		made.says(-1200);
		expect([made.time.wall(), made.stands()[0]]).toEqual([made.real(), "digby"]);
	});
});

describe("what the root line forbids", () => {
	it("K13: a right clock and two servers that say a year ago, with the root's old records", async () => {
		const made = machine({ value: yesterday() });
		await made.time.load();
		for (let day = 0; day < 7; day++) {
			made.sign();
			made.clock.advance(DAY * 1000);
		}
		made.sign({ at: made.real() - YEAR });
		made.says(YEAR);
		expect(made.stands()).toEqual([null, "line", false, "doubt"]);
		expect(made.time.wall()).toBe(made.real());
	});

	it("K13b: a right clock and a reading of 60 days behind lie after the root's signature", () => {
		const made = machine();
		made.sign();
		made.says(-60 * DAY);
		expect([made.time.wall(), ...made.stands()]).toEqual([T, null, "end", false, "doubt"]);
	});

	it.each([5, 43])("K13c: after %i days off a forger gets back to the stored start, never before it", async (days) => {
		const start = T - days * DAY;
		const made = machine({ value: yesterday({ start, end: start + 13 * DAY, boot: "boot-0" }), floor: EARLY });
		await made.time.load();
		// Another boot: the line is the stored start and the uptime since.
		const line = start + 1000;
		made.says(T - line + 1);
		expect([made.stands()[1], made.time.wall()]).toEqual(["line", T]);
		// What the row costs: signatures that ended while Digby was off count again.
		made.says(T - line);
		expect([made.stands()[0], made.time.wall()]).toEqual(["digby", line]);
	});

	it("K16: 400 readings, each 4 minutes further back, never put the time before the line", () => {
		const made = machine();
		made.sign();
		const found = new Set();
		for (let i = 1; i <= 400; i++) {
			made.clock.advance(1000);
			made.says(240 * i);
			found.add(made.time.difference().why);
			expect(made.time.wall(), `reading ${i}`).toBeGreaterThanOrEqual(T - HOUR + i);
		}
		expect([...found]).toEqual([null, "line"]);
	});

	it.each([
		["by Digby", 2, false],
		["by the button", 1, true]
	])("K22: 43 days taken %s are dropped by the root's own SOA, with the time servers silent", async (_name, servers, button) => {
		const start = T - 43 * DAY;
		const made = machine({ value: yesterday({ start, end: start + 13 * DAY, boot: "boot-0" }), floor: EARLY });
		await made.time.load();
		const offset = T - (start + 2000);
		if (button) made.sign({ at: start, forwarded: true });
		made.says(offset, { servers });
		if (button) await accept(made, offset);
		expect([made.time.wall(), made.stands()[0]]).toEqual([start + 2000, button ? "person" : "digby"]);
		made.sign();
		expect([made.time.wall(), ...made.stands()]).toEqual([T, null, "line", false, "doubt"]);
	});
});

describe("a jump of the machine's clock", () => {
	it.each([
		["behind by 5 years", -5 * YEAR],
		["ahead by 20 days", FAR]
	])("K14: a clock %s, corrected and then set right, is right at once", async (_name, off) => {
		const made = machine({ off, value: yesterday() });
		await made.time.load();
		made.sign();
		made.says(off);
		expect([made.time.wall(), made.stands()[0]]).toEqual([T, "digby"]);
		made.clock.shift(-off);
		expect(made.time.wall()).toBe(T);
		expect(made.time.difference().offset).toBe(null);
	});

	it("is one of two seconds, and a reading measured before it counts for nothing", () => {
		const made = machine();
		made.sign();
		const old = made.reading(HOUR);
		made.clock.shift(2);
		made.time.measured(old);
		expect([made.time.difference().offset, made.time.wall()]).toEqual([null, T + 2]);
	});

	it("K14b: 30 days ahead while running, after a restart of Digby alone", async () => {
		const made = machine({ value: yesterday({ uptime: 30 * DAY - 500 }), uptime: 30 * DAY });
		await made.time.load();
		made.sign();
		await made.clock.run(10 * HOUR * 1000);
		await made.start();
		made.clock.shift(30 * DAY);
		made.says(32 * DAY);
		expect(made.stands()[1], "32 days lie before the line").toBe("line");
		made.says(30 * DAY);
		expect([made.time.wall(), made.stands()[0]]).toEqual([made.real(), "digby"]);
	});

	it("K14c: one server that says the clock is right doesn't undo what the root backs", async () => {
		const made = await ahead();
		made.says(FAR);
		made.says(0, { servers: 1, waiting: FAR });
		expect([made.time.wall(), ...made.stands()]).toEqual([made.real(), "digby", null, false, "corrected"]);
	});

	it("K14c: beside a forwarded SOA it ends it, and what the administrator said is kept", async () => {
		const made = await asked();
		await accept(made);
		made.says(0, { servers: 1, waiting: FAR });
		await made.clock.run(0);
		expect([made.time.wall(), made.time.status().state]).toEqual([T + FAR, "wrong"]);
		expect(made.memory.value.said).toEqual({ kind: "accept", offset: FAR, at: T });
	});

	it("K14c: an older SOA from the root's servers is dropped and backs nothing", async () => {
		const made = await ahead({ forwarded: true });
		made.sign({ at: T - 2 * DAY });
		made.says(null, { waiting: FAR });
		expect(made.stands()[1]).toBe("alone");
	});

	it.each([
		["20 days", FAR],
		["2 days back", -2 * DAY]
	])("K14c: a right clock and a forged waiting value of %s move nothing", (_name, forged) => {
		const made = machine();
		made.sign();
		made.says(0, { servers: 1, waiting: forged });
		expect([made.time.wall(), made.time.difference().offset]).toEqual([T, 0]);
	});
});

describe("a correction forward that needs a confirmation", () => {
	it("K15: 5 hours behind is corrected at once, and a root signature 4 hours later confirms it", async () => {
		const made = machine({ off: -5 * HOUR, value: yesterday({ start: T - 6 * HOUR }) });
		await made.time.load();
		made.says(-5 * HOUR);
		expect([made.time.wall(), made.stands()[0]]).toEqual([T, "digby"]);
		made.clock.advance(4 * HOUR * 1000);
		made.sign({ at: made.real() });
		made.clock.advance(2 * DAY * 1000);
		made.says(-5 * HOUR);
		expect([made.time.wall(), made.stands()[0]]).toEqual([made.real(), "digby"]);
	});

	it("K15: on a right clock it is dropped after a day", () => {
		const made = machine();
		made.sign();
		made.says(-5 * HOUR);
		made.clock.advance(limits.time.confirm * 1000);
		made.says(-5 * HOUR);
		expect(made.stands()).toEqual(["digby", null, false, "corrected"]);
		made.clock.advance(1000);
		made.says(-5 * HOUR);
		expect(made.stands()).toEqual([null, "unconfirmed", true, "doubt"]);
		expect(made.time.wall()).toBe(made.real());
	});

	it("K15: a reading that is refused starts no new day, a jump of the clock does", () => {
		const made = machine();
		made.sign();
		made.says(-5 * HOUR);
		made.clock.advance((limits.time.confirm + 1) * 1000);
		made.says(2 * DAY);
		expect(made.stands()[1]).toBe("line");
		made.says(-5 * HOUR);
		expect(made.stands()[1]).toBe("unconfirmed");
		made.clock.shift(2);
		made.says(-5 * HOUR);
		expect(made.stands()[0]).toBe("digby");
	});

	it("K15: a new value every hour starts no new day", () => {
		const made = machine();
		made.sign();
		const used = [];
		for (let hour = 0; hour <= 30; hour++) {
			made.says(-5 * HOUR - hour * 600);
			used.push(made.stands()[0] === "digby");
			made.clock.advance(HOUR * 1000);
		}
		expect(used).toEqual(Array.from({ length: 31 }, (_, hour) => hour <= 24));
	});

	it("K15c: a clock proven 10 minutes behind isn't one that is 12 days behind", () => {
		const made = machine({ off: -600 });
		const both = () => {
			made.sign({ at: made.real() });
			made.says(-600);
			const honest = made.stands()[0];
			made.says(-600 - 12 * DAY);
			return [honest, ...made.stands()];
		};
		expect(both()).toEqual(["digby", "digby", null, false, "corrected"]);
		made.clock.advance((limits.time.confirm + 1) * 1000);
		expect(both()).toEqual(["digby", null, "unconfirmed", true, "root"]);
		expect(made.time.wall()).toBe(made.real());
	});

	it("K15d: a reading in between that says the clock is right starts no new day", () => {
		const made = machine();
		made.sign();
		const used = [];
		for (let hour = 0; hour <= 30; hour++) {
			made.says(0, { servers: 1 });
			made.says(-5 * DAY);
			used.push(made.stands()[0] === "digby");
			made.clock.advance(HOUR * 1000);
		}
		expect(used).toEqual(Array.from({ length: 31 }, (_, hour) => hour <= 24));
	});

	it.each([
		["2 hours behind", 2 * HOUR, false],
		["10 hours behind with a forwarded SOA", 10 * HOUR, true]
	])("K15b: %s is never dropped", (_name, behind, forwarded) => {
		const made = machine();
		made.sign({ forwarded });
		made.says(-behind);
		made.clock.advance(3 * DAY * 1000);
		made.says(-behind);
		expect([made.time.wall(), made.stands()[0]]).toEqual([made.real() + behind, "digby"]);
	});
});

describe("the button", () => {
	it("K20: takes what is shown, stores it and uses it", async () => {
		const made = await asked();
		expect(made.time.difference()).toEqual({
			offset: FAR,
			servers: 1,
			// By Digby's time, which is still the machine's.
			since: T + FAR,
			ask: true,
			by: null,
			why: "alone"
		});
		await accept(made);
		expect([made.time.wall(), ...made.stands()]).toEqual([T, "person", null, false, "corrected"]);
		expect(made.memory.value.said).toEqual({ kind: "accept", offset: FAR, at: T });
		expect(made.lines.at(-1)).toBe(
			`resolver: time wrong -> corrected, 20 days ahead, servers: 1; accepted by the owner: the machine said ${new Date(
				(T + FAR) * 1000
			).toISOString()}, the time servers ${new Date(T * 1000).toISOString()}`
		);
		await expect(accept(made), "nothing to ask").rejects.toMatchObject({ code: "none" });
	});

	it("K20: refuses another difference than the one shown, and when there is nothing to ask", async () => {
		const made = await asked();
		await expect(accept(made, FAR + 360)).rejects.toMatchObject({ code: "changed" });
		await expect(accept(made, Number.NaN)).rejects.toMatchObject({ code: "changed" });
		expect(made.memory.value.said).toBe(undefined);
		await expect(accept(await ahead())).rejects.toMatchObject({ code: "none" });
	});

	it("K20: uses nothing that couldn't be stored", async () => {
		const made = await asked();
		made.memory.write = async () => {
			throw new Error("full");
		};
		await expect(accept(made)).rejects.toThrow("full");
		expect([made.time.wall(), ...made.stands()]).toEqual([T + FAR, null, "alone", true, "wrong"]);
		made.says(FAR, { servers: 1 });
		expect(made.stands()[1]).toBe("alone");
	});

	it.each([
		["the same difference", FAR, ["person", null]],
		["another one", FAR - DAY / 2, [null, "alone"]]
	])("K20: holds over a restart for %s", async (_name, offset, expected) => {
		const made = await asked();
		await accept(made);
		await made.start();
		made.sign({ at: T - HOUR, forwarded: true });
		made.says(offset, { servers: 1 });
		expect(made.stands().slice(0, 2)).toEqual(expected);
	});

	it("K20: holds after the machine slept", async () => {
		const made = await asked();
		await accept(made);
		made.sleep(HOUR);
		made.says(FAR, { servers: 1 });
		expect([made.time.wall(), made.stands()[0]]).toEqual([made.real(), "person"]);
	});

	it("K20b: a refusal holds over a restart, until it is cleared or the clock was right", async () => {
		const made = await asked();
		await refuse(made);
		await made.start();
		made.sign({ at: T - HOUR, forwarded: true });
		made.says(FAR, { servers: 1 });
		expect(made.stands()).toEqual([null, "refused", false, "wrong"]);
		await made.time.clear({ who: "the owner" });
		await made.clock.run(0);
		expect(made.memory.value.said, "cleared in the stored value too").toBe(undefined);
		expect(made.stands()).toEqual([null, "alone", true, "wrong"]);
		expect(made.lines.at(-1)).toMatch(/; cleared by the owner$/);
		await refuse(made);
		made.clock.shift(-FAR);
		made.says(0);
		await made.clock.run(0);
		expect(made.memory.value.said).toBe(undefined);
		made.clock.shift(FAR);
		made.says(FAR, { servers: 1 });
		expect(made.stands()).toEqual([null, "alone", true, "wrong"]);
	});

	it("K20b: clear takes back a stored word that wasn't read yet", async () => {
		const made = machine({ off: FAR, value: yesterday({ said: { kind: "refuse", offset: FAR, at: T } }) });
		await made.time.clear({ who: "the owner" });
		await made.time.load();
		made.sign({ forwarded: true });
		made.says(FAR, { servers: 1 });
		expect(made.stands()).toEqual([null, "alone", true, "wrong"]);
		expect(made.memory.value.said).toBe(undefined);
	});

	it("K26: the daily write keeps what was said", async () => {
		const made = await asked();
		await accept(made);
		made.clock.advance(2 * DAY * 1000);
		made.sign({ forwarded: true });
		await made.clock.run(0);
		expect(made.memory.value.start).toBe(made.real() - HOUR);
		expect(made.memory.value.said).toEqual({ kind: "accept", offset: FAR, at: T });
	});

	it.each([
		["text", "accept"],
		["another kind", { kind: "maybe", offset: FAR, at: T }],
		["no time", { kind: "accept", offset: FAR }]
	])("K26: counts %s as nothing said and keeps the stored start", async (_name, said) => {
		const made = machine({ off: FAR, value: yesterday({ said }) });
		await made.time.load();
		expect(made.time.status().root).toBe(T - DAY);
		made.sign({ forwarded: true });
		made.says(FAR, { servers: 1 });
		expect(made.stands()).toEqual([null, "alone", true, "wrong"]);
	});
});

describe("the state, the log and no reading", () => {
	it("is right as soon as a time server says so and none says otherwise", () => {
		const made = machine();
		made.sign({ at: T - 20 * DAY });
		expect(made.time.status().state).toBe("wrong");
		made.says(0, { waiting: FAR });
		expect(made.time.status().state).toBe("wrong");
		made.says(0);
		expect(made.time.status().state).toBe("right");
	});

	it("writes one line for a change, with no line for a turn that changes nothing", async () => {
		const made = await ahead();
		made.says(FAR);
		const shown = () => made.time.difference().since;
		const first = shown();
		for (let turn = 0; turn < 1000; turn++) {
			made.clock.advance(250);
			made.says(FAR, { since: 1 });
		}
		expect(made.lines).toEqual([
			"resolver: time right -> wrong, no difference",
			"resolver: time wrong -> corrected, 20 days ahead, servers: 2"
		]);
		expect(Math.abs(shown() - first), "K25: the same reading").toBeLessThanOrEqual(1);
		made.clock.advance(10_000);
		made.says(FAR, { since: 2 });
		expect(shown() - first, "K25: a new one").toBeGreaterThan(200);
		expect(made.lines.length).toBe(2);
	});

	it("says when a jump ends a difference", async () => {
		const made = await ahead();
		made.says(FAR);
		const old = made.reading(FAR);
		made.clock.shift(HOUR);
		made.time.measured(old);
		expect(made.lines.at(-1)).toBe("resolver: time corrected -> wrong, 20 days ahead, servers: 2");
	});

	it("says so also where the state stays", async () => {
		const made = await asked();
		const old = made.reading(FAR, { servers: 1 });
		made.clock.shift(HOUR);
		made.time.measured(old);
		made.time.measured(old);
		expect(made.lines.slice(1)).toEqual(["resolver: time wrong -> wrong, 20 days ahead, servers: 1"]);
	});

	it("goes on when the log fails", () => {
		const clock = createClock({ wall: T + FAR });
		const time = createTime({
			clock,
			say: () => {
				throw new Error("no log");
			}
		});
		expect(() => time.root(T, T + DAY)).not.toThrow();
		expect(time.status().state).toBe("wrong");
	});

	it.each([
		["nothing", () => null],
		["a reading that knows no offset", (made) => made.reading(null)],
		["a reading without numbers", (made) => ({ offset: "1", base: made.base(), waiting: {} })]
	])("K18: with %s the line and the machine's clock count", (_name, reading) => {
		const made = machine({ off: -10 * DAY });
		made.sign();
		made.time.measured(reading(made));
		expect([made.time.wall(), made.time.difference().offset, made.time.status().state]).toEqual([T - HOUR, null, "root"]);
	});
});

const EVENTS = ["genuine", "old", "missing", "honest", "forged", "wrong", "slept", "restart", "reboot", "press"];

/**
 * One run of a machine whose clock is right, behind or ahead, against a model that knows the true time. `blind` is a built-in fault:
 * the difference is never seen to be from before a jump. Returns what was found wrong.
 */
async function run(seed, seen, { blind = false } = {}) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	const error = () => pick([0, random.int(400) - 200, -random.int(20 * HOUR), random.int(12 * DAY), 14 * DAY + random.int(YEAR)]);
	// Every tenth machine stays far ahead with nothing stored and nobody to press: it has to be asked about at the end.
	const stuck = seed % 10 === 0;
	const chosen = pick([0, -random.int(2 * YEAR), -random.int(20 * HOUR), random.int(12 * DAY), 14 * DAY + random.int(YEAR)]);
	let off = stuck ? 14 * DAY + random.int(YEAR) : chosen;
	const before = T - DAY * (1 + random.int(40));
	const value = pick([null, yesterday({ start: before, end: before + 13 * DAY, boot: "boot-0" })]);
	const made = machine({ off, value: stuck ? null : value });
	await made.time.load();
	let boots = 1;
	let held = null;
	/** Since when, by the steady clock, a time is in use that no root signature can confirm, and the machine's base then. */
	let far = null;
	const wrong = [];
	const count = (what) => (seen[what] = (seen[what] ?? 0) + 1);
	const turn = () => {
		if (held !== null) made.time.measured(blind ? { ...held, base: made.base() } : held);
	};
	const check = (at) => {
		turn();
		const wall = made.time.wall();
		const { root, state } = made.time.status();
		const { offset, by, why, ask } = made.time.difference();
		count(`state ${state}`);
		count(`why ${why}`);
		if (root !== null && wall < root) wrong.push(`${seed}/${at}: before the newest root signature`);
		// Every signature of the model lasts 13 days, the stored ones included.
		if (root !== null && by !== null && wall > made.clock.wall() + limits.check.tolerance && wall > root + 13 * DAY + limits.check.tolerance)
			wrong.push(`${seed}/${at}: a reading put the time after the end of the root signature`);
		if (far !== null && Math.abs(far.base - made.base()) > 1000) far = null;
		const machineSays = made.clock.wall();
		const beyond = Math.max(made.real(), machineSays) + limits.time.near + 1;
		if (by === "digby" && machineSays - offset > beyond) {
			count("forged far ahead");
			far ??= { at: made.clock.now(), base: made.base() };
			const late = made.clock.now() - far.at > limits.time.confirm * 1000;
			if (late) wrong.push(`${seed}/${at}: a time nothing confirms is in use for over a day`);
		}
		return { wall, offset, ask };
	};

	const events = 1 + random.int(40);
	for (let i = 0; i < events; i++) {
		const event = pick(EVENTS);
		if (stuck && (event === "wrong" || event === "press")) continue;
		count(event);
		if (event === "genuine") made.sign({ at: made.real() - random.int(13 * HOUR), forwarded: random.int(3) === 0 });
		if (event === "old") made.sign({ at: made.real() - DAY * (1 + random.int(40)), forwarded: random.int(3) === 0 });
		if (event === "honest") held = made.reading(-(made.real() - made.clock.wall()), { servers: 1 + random.int(2) });
		if (event === "forged")
			held = made.reading(pick([off + 3 * DAY, off - 5 * HOUR, off - DAY * (1 + random.int(11)), random.int(2 * YEAR) - YEAR]), {
				servers: 1 + random.int(2),
				waiting: pick([null, random.int(40 * DAY) - 20 * DAY])
			});
		if (event === "wrong" || event === "slept") {
			if (event === "wrong") {
				const next = error();
				if (Math.abs(next - off) < 2) continue;
				made.clock.shift(next - off);
				off = next;
			} else made.sleep(2 + random.int(3 * DAY));
			// Before any turn: the very next look at the time doesn't use what was measured before.
			const before = made.time.wall();
			turn();
			if (made.time.wall() !== before || made.time.difference().offset !== null)
				wrong.push(`${seed}/${i} ${event}: a difference outlived a jump`);
			held = null;
		}
		if (event === "restart" || event === "reboot") {
			if (event === "reboot") made.memory.reboot(`boot-${++boots}`);
			await made.start();
			far = null;
		}
		if (event === "press" && made.time.difference().ask) {
			const shown = made.time.difference().offset;
			// The one who presses looks at a watch.
			const truth = made.clock.wall() - made.real();
			if (Math.abs(shown - truth) <= 150) await accept(made, shown);
			else if (Math.abs(shown - truth) > 5000) await refuse(made, shown);
		}
		made.clock.advance(1000 * (1 + random.int(random.int(5) === 0 ? 3 * DAY : 10 * HOUR)));
		check(i);
	}

	// The forger is gone: one SOA and one reading of two servers, both honest.
	made.sign({ at: made.real() });
	held = made.reading(made.clock.wall() - made.real(), { servers: 2 });
	const { wall, ask } = check("end");
	count(ask ? "asked at the end" : "right at the end");
	if (!ask && Math.abs(wall - made.real()) > limits.check.tolerance) wrong.push(`${seed}/end: ${wall - made.real()} s off and nobody is asked`);
	return wrong;
}

describe("seeded runs against a model that knows the true time", () => {
	it.each([0, 1, 2, 3, 4, 5])(
		"block %i of 50 seeds",
		async (block) => {
			const seen = {};
			const wrong = [];
			for (let seed = block * 50 + 1; seed <= block * 50 + 50; seed++) wrong.push(...(await run(seed, seen)));
			process.stdout.write(`time-measured: seeds ${block * 50 + 1} to ${block * 50 + 50}: ${JSON.stringify(seen)}\n`);
			const verdicts = ["state corrected", "state doubt", "why alone", "why line"];
			for (const what of [...EVENTS, ...verdicts, "forged far ahead", "right at the end", "asked at the end"])
				expect(seen[what] ?? 0, what).toBeGreaterThan(0);
			expect(wrong.slice(0, 5)).toEqual([]);
		},
		300_000
	);

	it("notices a fault that is built in: no jump is seen", async () => {
		const wrong = [];
		for (let seed = 1; seed <= 60; seed++) wrong.push(...(await run(seed, {}, { blind: true })));
		expect(wrong.filter((each) => each.includes("outlived")).length).toBeGreaterThan(0);
	}, 300_000);
});
