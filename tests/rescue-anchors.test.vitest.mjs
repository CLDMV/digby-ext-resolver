/**
 * @fileoverview Who waits for a key set in `late` and `strict`, and when that ends (CLDMV/digby#16).
 */

import { describe, expect, it } from "vitest";
import { createAnchorWorld, DAY, REAL } from "./helpers/anchors.mjs";
import { watch } from "./helpers/root.mjs";
import { type } from "./helpers/sign.mjs";

/** One of the ways to the keys, asked with all the time it could want. */
const asks = (way) => (world) => watch(world.made.anchors[way]({ deadline: world.clock.now() + 3_600_000_000 }));
const late = asks("late");
const strict = asks("strict");
const ready = asks("ready");

/** Until one more round is planned. */
async function oneRound(world) {
	const before = world.counts.scheduled;
	for (let i = 0; i < 1000 && world.counts.scheduled === before; i++) await world.clock.run(250);
	expect(world.counts.scheduled, "one more round").toBe(before + 1);
}

/** A round finds, at two addresses, a set that no built-in key signed. */
function unknown(world) {
	world.zone.keys = [world.signers.c.key];
	world.zone.signers = [world.signers.c];
}

describe("late, when no key set will come", () => {
	it("is refused by a stop", async () => {
		const world = createAnchorWorld();
		world.zone.answer = () => null;
		await world.start();
		const out = late(world);
		await world.clock.run(0);
		expect(out.error).toBeUndefined();
		world.made.anchors.stop();
		await world.clock.run(0);
		expect(out.error?.code).toBe("unready");
	});

	it("is refused when the keys are lost, and at once after that", async () => {
		const world = createAnchorWorld();
		unknown(world);
		world.build();
		world.root.start();
		world.made.anchors.start();
		const waiting = late(world);
		await world.clock.run(0);
		expect(world.made.anchors.status().state).toBe("lost");
		expect(waiting.error?.code).toBe("unready");
		const after = late(world);
		await world.clock.run(0);
		expect(after.error?.code).toBe("unready");
	});

	it("gets no ended key set once the keys are lost", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = () => ({ inception: REAL - 20 * DAY, expiration: REAL - 1800 });
		await world.start();
		const before = late(world);
		await world.clock.run(0);
		expect(before.value?.keys.length).toBe(1);
		unknown(world);
		await oneRound(world);
		expect(world.made.anchors.status().state).toBe("lost");
		const after = late(world);
		await world.clock.run(0);
		expect(after.error?.code).toBe("unready");
	});
});

describe("strict, for the first try of a time server's name", () => {
	it("waits as `ready` does while there is no key set at all, and gets the one a round brings", async () => {
		const world = createAnchorWorld();
		world.zone.forged = true;
		await world.start();
		const waiting = [strict(world), ready(world)];
		await world.clock.run(0);
		expect(waiting.map((each) => each.done)).toEqual([false, false]);
		world.zone.forged = false;
		await oneRound(world);
		expect(waiting[0].value?.keys.length).toBe(1);
		expect(waiting[0].value).toEqual(waiting[1].value);
	});

	it("is refused when there is only a set that has ended, at once or after the round that found it, and has one in date later", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = () => ({ inception: REAL - 20 * DAY, expiration: REAL - 1800 });
		world.build();
		world.root.start();
		world.made.anchors.start();
		const waiting = [strict(world), late(world)];
		await world.clock.run(0);
		expect([waiting[0].error?.code, waiting[1].value?.keys.length]).toEqual(["unready", 1]);
		const after = strict(world);
		await world.clock.run(0);
		expect(after.error?.code).toBe("unready");
		world.zone.keyDates = () => ({ inception: REAL - 3600, expiration: REAL + 14 * DAY });
		await oneRound(world);
		const good = strict(world);
		await world.clock.run(0);
		expect(good.value?.keys.length).toBe(1);
	});

	it("starts a round that is far off when the set in hand has ended", async () => {
		const world = createAnchorWorld();
		await world.start();
		world.clock.shift(20 * DAY);
		const before = world.asked(type.DNSKEY).length;
		const out = strict(world);
		await world.clock.run(0);
		expect(out.error?.code).toBe("unready");
		expect(world.asked(type.DNSKEY).length).toBeGreaterThan(before);
	});
});
