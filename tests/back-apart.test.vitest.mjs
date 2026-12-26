/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/back-apart.test.vitest.mjs
 *	@Date: 2026-12-25T19:56:35-08:00 (1798257395)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:56:35-08:00 (1798257395)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A packet that arrives comes in nobody's call: the test name it makes the resolver send is sent as the package's own
 * work (CLDMV/digby#13).
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { behind, createWorld, FWD, forwardTo, INTERFACES, LISTENERS, SECOND, tree, watched } from "./helpers/resolving.mjs";
import { createResolver } from "../src/lib/resolver.mjs";

describe("a packet of ours that comes back", () => {
	it("has its test name sent apart from the call it arrived in", async () => {
		const flow = new AsyncLocalStorage();
		const sent = [];
		const world = createWorld({
			texts: behind(tree(), FWD),
			tree: { drop: [{ at: FWD, type: "A" }] },
			exchange: (stand) => {
				const through = (send) => (options) => {
					sent.push({ data: options.data, name: wire.decode(options.data).questions[0].name.toLowerCase(), flow: flow.getStore() });
					return send.call(stand, options);
				};
				return { udp: through(stand.udp), tcp: through(stand.tcp) };
			}
		});
		const resolver = createResolver({ ...world.options, apart: (fn) => flow.run("own", fn) });
		resolver.listeners({ listeners: LISTENERS });
		resolver.apply({ policy: forwardTo(FWD), ranges: ["10.0.0.0/8"], interfaces: INTERFACES });
		await world.clock.run(0);
		watched(resolver.resolve({ name: "www.example.com.", type: 1, class: 1 }, world.asking("www.example.com.")));
		await world.clock.run(0);
		const packet = sent.find((each) => each.name === "www.example.com.");
		expect(packet).toBeDefined();

		sent.length = 0;
		expect(flow.run("packet", () => resolver.own(packet.data, { address: SECOND }))).toBe(true);
		await world.clock.run(0);
		expect(sent.filter((each) => each.name.endsWith(".invalid.")).map((each) => each.flow)).toEqual(["own"]);
		resolver.stop();
	});
});
