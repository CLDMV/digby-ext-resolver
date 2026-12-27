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
import { wire } from "./helpers/codec.mjs";
import { ADMIN, compose, FWD, LISTEN, standIn } from "./helpers/composed.mjs";

const PACKET = new Uint8Array(12);
/** What the server gives with a question of somebody inside: a name of the public DNS, and none of its own zones. */
const ASKING = Object.freeze({ lan: true, route: null, address: () => undefined, stop: () => false });
const question = (name) => ({ name, type: 1, class: 1 });
/** Does this packet ask for `name`? The resolver mixes capital letters in. */
const asksFor = (name) => (each) => wire.decode(each.data).questions[0].name.toLowerCase() === name;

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

		// Names go to the forwarder: the stand-in has nobody at the real root's addresses, so without one every name waits for the root.
		// Checking is off, since the built-in keys don't sign the stand-in's tree.
		await t.save({ mode: "forward", forward: { to: [{ address: FWD }] }, validation: "off" });
		// The news of a save may come after a turn that already runs, and is read at the next one.
		await vi.waitFor(async () => {
			await t.tick();
			expect(await t.status()).toMatchObject({ mode: "forward", reason: null });
		});
		const { answers } = await t.api.resolver.resolve(question("www.example.com."), ASKING);
		expect(answers.map((record) => record.data.address)).toEqual(["203.0.113.80"]);

		// A question that is still out is one of ours. That it comes back ends it, so its own outcome says nothing.
		holding = true;
		sent.length = 0;
		const asked = t.api.resolver.resolve(question("mail.example.com."), ASKING).catch(() => null);
		const out = () => sent.find(asksFor("mail.example.com."));
		await vi.waitFor(() => expect(out()).toBeDefined());
		expect(said(out().data)).toBe(true);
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
