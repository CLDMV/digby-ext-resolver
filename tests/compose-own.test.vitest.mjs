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
 * @fileoverview The composed `resolver.listeners.own` hands over a plain function (CLDMV/digby#13): the server's engine needs the
 * answer before its receive returns.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ADMIN, compose, FWD, LISTEN, standIn } from "./helpers/composed.mjs";

const PACKET = new Uint8Array(12);

describe("resolver.listeners.own, composed", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
	}, 300_000);
	afterAll(() => t?.close());

	it("answers false, not a promise of it, before anything was told", () => {
		expect(t.api.resolver.listeners.own()(PACKET, { address: LISTEN })).toBe(false);
	});

	// The packets are kept and shown to the leaf from the row, not from inside the resolver's own call of the way to send.
	it("answers true and back for Digby's own packets, at once", async () => {
		await t.started();
		const tree = standIn();
		const sent = [];
		let holding = false;
		const through = (send) => (options) =>
			new Promise((resolve, reject) => {
				const go = () => send.call(tree, options).then(resolve, reject);
				sent.push({ data: options.data, go });
				if (!holding) go();
			});
		await t.live(({ use }) => use({ udp: through(tree.udp), tcp: through(tree.tcp) }));
		const own = t.api.resolver.listeners.own();
		const said = (data) => own(data, { address: "10.0.10.99" });

		// The test names of a forwarder's test are remembered for a while after it.
		await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		expect(sent.map((each) => said(each.data))).toContain("back");

		// A question that is still out is one of ours.
		holding = true;
		sent.length = 0;
		const asked = t.api.resolver.resolve({ name: "www.example.com.", type: 1, class: 1 }, {}).catch(() => null);
		await vi.waitFor(() => expect(sent.length).toBeGreaterThan(0));
		expect(said(sent[0].data)).toBe(true);
		holding = false;
		for (const each of sent) each.go();
		await asked;
	}, 60_000);

	it("answers false while nothing runs", async () => {
		const own = t.api.resolver.listeners.own();
		expect(own(PACKET, { address: LISTEN })).toBe(false);
		expect(await t.deactivate("digby.resolver")).toMatchObject({ ok: true });
		expect(own(PACKET, { address: LISTEN })).toBe(false);
	});
});
