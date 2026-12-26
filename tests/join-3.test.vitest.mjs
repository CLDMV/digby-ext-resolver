/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/join-3.test.vitest.mjs
 *	@Date: 2026-12-26T00:00:00-08:00 (1798272000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T00:00:00-08:00 (1798272000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The test of own keys (CLDMV/digby#16) beside the names only a forwarder knows (CLDMV/digby#119).
 */

import { expect, it, vi } from "vitest";
import { settle } from "./helpers/asking.mjs";
import { createWorld } from "./helpers/resolving.mjs";
import { createHomes } from "../src/lib/homes.mjs";
import { globalAt } from "../src/lib/servers.mjs";

const wired = vi.hoisted(() => ({ homes: undefined }));

vi.mock("../src/lib/graph.mjs", async (original) => {
	const real = await original();
	return { ...real, createGraph: (options) => real.createGraph({ ...options, homes: wired.homes, held: true }) };
});

it("the test of keys for a name of the house answers, and asks nobody", async () => {
	wired.homes = createHomes();
	for (const [name, address] of [["tv.home.example.", "10.0.20.5"], ["nas.home.example.", "10.0.20.6"]]) {
		const message = { answers: [{ name, type: 1, class: 1, ttl: 300, data: { address } }] };
		wired.homes.told({ server: globalAt({ address: "10.0.10.1", port: 53 }), name, message });
	}
	const world = await createWorld().start();
	const since = world.mark();
	const out = await settle(world, world.resolver.check({ name: "home.example.", keys: [`12345 13 2 ${"ab".repeat(32)}`] }));
	expect(out).toEqual({ value: { ok: false, reason: "silent" } });
	expect(world.sent(since).filter((line) => line.split(" ")[1].endsWith("home.example."))).toEqual([]);
});
