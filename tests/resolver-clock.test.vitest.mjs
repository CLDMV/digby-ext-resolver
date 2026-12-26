/**
 * @fileoverview Digby's time against the machine's steady clock (CLDMV/digby#16): what was checked before the time moved by more than
 * the check's tolerance is forgotten, once.
 */

import { describe, expect, it } from "vitest";
import { FLOOR } from "../src/lib/time.mjs";
import { createMemory } from "./helpers/anchors.mjs";
import { behind, came, createWorld, forwardTo, FWD, REAL, ROOT, tree, WWW } from "./helpers/resolving.mjs";

/** How often the root's keys have been asked for: once by each set that was made. */
const sets = (world) => world.sent().filter((each) => each === `${ROOT} . DNSKEY`).length;

/** Several questions at once, after something happened to the clocks. */
async function asked(world) {
	const names = ["www.example.com.", "www.plain.com.", "mail.plain.com.", "ftp.plain.com.", "www.example.com."];
	const out = await Promise.all(names.map((name) => world.question(name)));
	await world.clock.run(0);
	return out.map((each) => each.error?.code ?? "answered");
}

const ALL = Array.from({ length: 5 }, () => "answered");

/** A forwarder's policy with checking off: no signature of the root ever moves the time. */
const UNCHECKED = { ...forwardTo(FWD), validation: "off" };

/** A world with that forwarder whose machine's clock is `seconds` after the floor. */
function beside(seconds, options) {
	const world = createWorld({ texts: behind(tree(), FWD), ...options });
	world.clock.shift(FLOOR + seconds - REAL);
	/** How many sets there have been: each asks the forwarder for a made-up name once, at its start. */
	world.made = () => world.sent().filter((each) => each.startsWith(`${FWD} `) && each.includes(".invalid.")).length;
	/** Time passes, and the job looks every 200 seconds. */
	world.pass = async (seconds) => {
		for (let left = seconds; left > 0; left -= 200) {
			await world.clock.run(Math.min(left, 200) * 1000);
			world.resolver.look();
		}
		await world.clock.run(0);
	};
	/** The machine's clock is set, and the job looks. */
	world.set = async (seconds) => {
		world.clock.shift(seconds);
		world.resolver.look();
		await world.clock.run(0);
	};
	return world;
}

/** A set that runs, on a machine whose clock is right. */
async function started() {
	const world = await createWorld().start();
	expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
	expect(sets(world)).toBe(1);
	return world;
}

describe("Digby's time moves against the steady clock", () => {
	it("a root signature that moves the time makes one new set", async () => {
		const world = createWorld({ wall: REAL });
		// The zones are signed for now; the machine's clock is five years behind.
		world.clock.shift(-5 * 365 * 86_400);
		await world.start();
		expect(sets(world)).toBe(1);
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
		world.resolver.look();
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
	});

	it("the machine's clock that jumps forward makes one new set", async () => {
		const world = await started();
		world.clock.shift(3_600);
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
	});

	it("the machine's clock that jumps back makes one new set", async () => {
		const world = await started();
		// Not so far that the root's newest signature, an hour old, would hold the time where it was.
		world.clock.shift(-3_000);
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
		expect(await asked(world)).toEqual(ALL);
		expect(sets(world)).toBe(2);
	});

	it("look() does it without a question", async () => {
		const world = await started();
		world.clock.shift(3_600);
		world.resolver.look();
		world.resolver.look();
		await world.clock.run(0);
		expect(sets(world)).toBe(2);
	});

	it("a time that the floor holds still is no jump", async () => {
		const world = createWorld({ texts: behind(tree(), FWD) });
		// Before the floor, and with checking off no signature of the root ever moves the time.
		world.clock.shift(-5 * 365 * 86_400);
		await world.start({ ...forwardTo(FWD), validation: "off" });
		/** A set asks the forwarder for a made-up name once, at its start. */
		const made = () => world.sent().filter((each) => each.startsWith(`${FWD} `) && each.includes(".invalid.")).length;
		const first = made();
		expect(first).toBeGreaterThan(0);
		await world.clock.run(1_000_000);
		world.resolver.look();
		await world.clock.run(0);
		expect(made()).toBe(first);
	});

	it("a stored signature older than the floor is no jump either", async () => {
		const start = FLOOR - 172_800;
		const value = { start, end: start + 1_209_600, uptime: 0, boot: "boot-1" };
		const world = beside(-864_000, { memory: (clock) => ({ clock: Object.assign(createMemory(clock), { value }) }) });
		world.listen();
		// What is stored is read only where checking is on; then it is switched off before anything has come.
		world.apply(forwardTo(FWD));
		world.apply(UNCHECKED);
		await world.clock.run(0);
		expect(world.resolver.status().clock.root).toBe(start);
		const first = world.made();
		expect(first).toBeGreaterThan(0);
		await world.pass(2_000);
		expect(world.made()).toBe(first);
	});

	it("leaving the floor as time passes is no jump, and the next one makes one new set", async () => {
		const world = await beside(-500).start(UNCHECKED);
		expect(world.made()).toBe(1);
		// Set to and fro before the floor: Digby's time doesn't move.
		await world.set(-3_600);
		await world.set(3_600);
		await world.pass(2_000);
		expect(world.made()).toBe(1);
		await world.set(3_600);
		await world.pass(1_000);
		expect(world.made()).toBe(2);
	});

	it("a clock that falls back to the floor makes one new set, wherever the set began", async () => {
		const world = await beside(10).start(UNCHECKED);
		await world.pass(10_000);
		expect(world.made()).toBe(1);
		await world.set(-20_000);
		await world.pass(1_000);
		expect(world.made()).toBe(2);
	});

	it("under the tolerance nothing happens", async () => {
		const world = await started();
		for (const seconds of [290, -580, 290]) {
			world.clock.shift(seconds);
			world.resolver.look();
			expect(await asked(world)).toEqual(ALL);
		}
		// Time that passes moves both clocks.
		await world.clock.run(60_000);
		world.resolver.look();
		await world.clock.run(0);
		expect(sets(world)).toBe(1);
	});
});
