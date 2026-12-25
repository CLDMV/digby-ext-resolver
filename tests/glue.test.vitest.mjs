/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/glue.test.vitest.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Which addresses of the root's reply to `. NS` are taken: the glue of any referral, `glueOf`'s to say. A reply whose
 * addresses are all refused is no set, and is still the root's.
 */

import { describe, expect, it } from "vitest";
import { createRootWorld, serveAll, primingReply, packet, watch, rootServer, HINTED, HOSTS, addressesOf } from "./helpers/root.mjs";
import { record, types } from "./helpers/asking.mjs";

/** A world whose built-in addresses answer with `fn`, started. */
async function started(fn) {
	const world = createRootWorld();
	serveAll(world, HINTED, fn);
	world.root.start();
	await world.clock.run(100);
	return world;
}

const taken = (world) => world.root.cut()?.glue.map((each) => each.address);

describe("the glue of the root's reply", () => {
	it("leaves out a private address", async () => {
		const hosts = [{ host: "ns1.example.net.", addresses: ["203.0.113.1"] }, { host: "ns2.example.net.", addresses: ["10.0.10.9"] }];
		const world = await started((query) => primingReply(query, { hosts }));
		expect(taken(world), "private glue").toEqual(["203.0.113.1"]);
	});

	it("leaves out a record of class CH", async () => {
		const answers = ["ns1.example.net.", "ns2.example.net."].map((target) => record(".", types.NS, { target }));
		const additionals = [record("ns1.example.net.", types.A, { address: "203.0.113.1" }), { ...record("ns2.example.net.", types.A, { address: "203.0.113.2" }), class: 3 }];
		const world = await started((query) => packet(query, { answers, additionals }));
		expect(taken(world), "class CH").toEqual(["203.0.113.1"]);
	});

	it("reads 13 of 14 names", async () => {
		const hosts = Array.from({ length: 14 }, (_, i) => ({ host: `ns${i + 1}.example.net.`, addresses: [`203.0.113.${i + 1}`] }));
		const world = await started((query) => primingReply(query, { hosts }));
		expect([world.root.cut().names.length, taken(world).length], "13 of 14").toEqual([13, 13]);
	});

	it("takes a root that names only private addresses for the root all the same: IPv4 stays open", async () => {
		const world = await started(primingReply);
		const hidden = HOSTS.map(({ host }, i) => ({ host, addresses: [`10.0.10.${i + 1}`] }));
		const addresses = [...HINTED, ...addressesOf(HOSTS)].filter((address) => !address.includes(":"));
		serveAll(world, addresses, (query) => primingReply(query, { hosts: hidden }));
		const tld = "203.0.113.200";
		serveAll(world, [tld], (query) => packet(query, { aa: false, ra: true }));
		const asks = world.exchange.calls.length;
		watch(world.ask.one(world.call(), { name: "nas.example.com.", type: types.A, server: rootServer(tld), cut: "com." }));
		await world.clock.run(10_000);
		expect(world.exchange.calls.length - asks, "a check ran").toBeGreaterThan(1);
		expect([world.root.status().redirected, world.root.family.shut(4)], "IPv4 open").toEqual([[], false]);
	});
});
