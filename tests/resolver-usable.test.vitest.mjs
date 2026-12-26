/**
 * @fileoverview A list of forwarders that can be used again through `listeners` is checked like one at the start.
 */

import { describe, expect, it } from "vitest";
import { behind, createWorld, forwardTo, FWD, LISTENERS, tree } from "./helpers/resolving.mjs";

/** The test names that went to the forwarder since `mark`. */
const checks = (world, mark) => world.sent(mark).filter((each) => each.startsWith(`${FWD} `) && each.includes(".invalid."));

describe("a list that can be used again", () => {
	it("is asked for a made-up name at once", async () => {
		const world = createWorld({ texts: behind(tree(), FWD) });
		world.listen([...LISTENERS, { address: FWD, port: 53 }]);
		world.apply(forwardTo(FWD));
		await world.clock.run(0);
		expect([world.resolver.status().reason, checks(world, 0)]).toEqual(["forward", []]);

		const mark = world.mark();
		world.listen();
		await world.clock.run(0);
		expect(world.resolver.status().reason).toBe(null);
		expect(checks(world, mark).length).toBeGreaterThan(0);
	});

	it("isn't asked again when the listeners change and it stays usable", async () => {
		const world = await createWorld({ texts: behind(tree(), FWD) }).start(forwardTo(FWD));
		const mark = world.mark();
		world.listen([...LISTENERS, { address: "10.0.10.99", port: 53 }]);
		await world.clock.run(0);
		expect(checks(world, mark)).toEqual([]);
	});
});
