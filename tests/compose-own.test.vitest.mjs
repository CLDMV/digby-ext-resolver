/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/compose-own.test.vitest.mjs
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
 * @fileoverview The composed `resolver.listeners.own` is a plain function (CLDMV/digby#13): the server's engine needs the answer
 * before its receive returns.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN, compose, FWD, LISTEN, standIn } from "./helpers/composed.mjs";

const PACKET = new Uint8Array(12);

describe("resolver.listeners.own, composed", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
	}, 300_000);
	afterAll(() => t?.close());

	it("answers false, not a promise of it, before anything was told", () => {
		expect(t.api.resolver.listeners.own(PACKET, { address: LISTEN })).toBe(false);
	});

	it("answers true and back for Digby's own packets, at once", async () => {
		await t.started();
		const tree = standIn();
		const said = [];
		const through = (send) => (options) => {
			said.push(t.api.resolver.listeners.own(options.data, { address: "10.0.10.99" }));
			return send.call(tree, options);
		};
		await t.live(({ use }) => use({ udp: through(tree.udp), tcp: through(tree.tcp) }));
		await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		expect([...new Set(said)].sort()).toEqual(["back", true]);
	});

	it("answers false while nothing runs", async () => {
		const { own } = await import("../src/api/resolver/listeners/own.mjs");
		expect(await t.setEnabled("digby.resolver", false)).toMatchObject({ ok: true });
		expect(own(PACKET, { address: LISTEN })).toBe(false);
	});
});
