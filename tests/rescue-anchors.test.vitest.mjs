/**
 * @fileoverview Who waits for a key set in `late`, when none will come (CLDMV/digby#16).
 */

import { describe, expect, it } from "vitest";
import { createAnchorWorld, DAY, REAL } from "./helpers/anchors.mjs";
import { watch } from "./helpers/root.mjs";

/** `late`, asked with all the time it could want. */
const late = (world) => watch(world.made.anchors.late({ deadline: world.clock.now() + 3_600_000_000 }));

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
