/**
 * @fileoverview Digby's time against the machine's steady clock (CLDMV/digby#16): what was checked before the time moved by more than
 * the check's tolerance is forgotten, once.
 */

import { describe, expect, it } from "vitest";
import { came, createWorld, REAL, ROOT, WWW } from "./helpers/resolving.mjs";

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
