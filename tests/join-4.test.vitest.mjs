/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/join-4.test.vitest.mjs
 *	@Date: 2026-12-26T02:00:00-08:00 (1798279200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T02:00:00-08:00 (1798279200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Where the root key entered by hand (CLDMV/digby#109) meets the second set of parts while the forwarders are down
 * (CLDMV/digby#119): an offered key reaches the set that answers, and the other one too.
 */

import { describe, expect, it } from "vitest";
import { createFallback } from "../src/lib/fallback.mjs";
import { behind, createWorld, forwardTo, FWD, tree } from "./helpers/resolving.mjs";

/** createFallback over two stand-in sets, the chosen one and the own one, each noting what it is offered. */
function standing({ lost, answer }) {
	const offered = [];
	const create = () => {
		const at = offered.push([]) - 1;
		return {
			start() {},
			stop() {},
			own() {},
			lost: () => lost,
			rooted: () => true,
			running: () => 0,
			offer: async (records, by) => (offered[at].push(by), answer)
		};
	};
	const set = createFallback({
		options: { policy: { mode: "forward", forward: { to: [{ address: FWD }], fallback: false } } },
		create,
		entries: () => ({}),
		homes: { holds: () => false },
		apart: (fn) => fn(),
		clock: {},
		time: { wall: () => 0 },
		warn: () => {}
	});
	return { set, offered };
}

const TAKEN = Object.freeze({ taken: { tag: 1, digest: "a" }, reason: null });
const REFUSED = Object.freeze({ taken: null, reason: "absent" });

describe("a key for the root with forwarders", () => {
	it("J1: is answered by the resolver, also in the mode forward", async () => {
		const world = await createWorld({ texts: behind(tree(), FWD) }).start(forwardTo(FWD));
		await world.clock.run(1_000);
		expect(await world.resolver.offer([], "person")).toEqual({ taken: null, reason: "known" });
	});

	it.each([
		["the forwarders are there", false, TAKEN, [["person"]]],
		["Digby looks up itself and takes it", true, TAKEN, [["person"], ["person"]]],
		["Digby looks up itself and refuses it", true, REFUSED, [[], ["person"]]]
	])("J2: goes to the set that answers, and on when it is taken: %s", async (what, lost, answer, expected) => {
		const { set, offered } = standing({ lost, answer });
		set.look();
		expect(await set.offer([], "person")).toBe(answer);
		expect(offered).toEqual(expected);
	});
});
