/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/proof-forward.test.vitest.mjs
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
 * @fileoverview Kept proofs where a forwarder answers (design 9.11 and 10): one for every name gives proofs of the root like the
 * root's own servers, and one for a zone gives none, whatever it says of names outside its zone.
 */

import { describe, expect, it } from "vitest";
import { createOwned, EXAMPLE, signedTree, STUB } from "./helpers/owned.mjs";
import { proofs } from "./helpers/proving.mjs";
import { type } from "./helpers/trusting.mjs";

const FWD = "10.0.10.1";
const ZONE = "lan.example.com.";
const INTRANET = `intranet.${ZONE}`;
const NX = "nx.example.com.";
const NY = "ny.example.com.";

const said = (out) => [out.value?.rcode, out.value?.authenticated];

describe("kept proofs and forwarders", () => {
	it("N1: behind a forwarder for every name, a proof of the root answers for the other names in its stretch", async () => {
		// The servers of the tree at the forwarder's address too: it knows everything the tree does.
		const tree = Object.fromEntries(Object.entries(signedTree()).map(([name, each]) => [name, { ...each, at: [each.at].flat().concat(FWD) }]));
		const site = await createOwned({ zones: [], tree, forwarders: [{ address: FWD }], proofs });
		expect(said(await site.question("foo."))).toEqual([3, true]);
		for (const name of ["foo.", "bar.foo.", "goo."]) {
			const mark = site.mark();
			expect([said(await site.question(name)), site.all(mark)], name).toEqual([[3, true], []]);
		}
		// The walk stands at the root all the way, so only the root's proofs are read.
		expect(said(await site.question(NX))).toEqual([3, true]);
		const mark = site.mark();
		expect(said(await site.question(NY))).toEqual([3, true]);
		expect(site.all(mark)).toContain(`${FWD} ${NY} A`);
	});

	it("N6a: a zone's forwarder that says a target outside its zone doesn't exist leaves no proof, though what it sends is genuine", async () => {
		const plain = await createOwned({ zones: [] });
		const { authorities } = (await plain.question(NX)).value;
		expect(authorities.filter((record) => record.type === type.NSEC).length).toBeGreaterThan(0);

		const cname = { name: INTRANET, type: type.CNAME, class: 1, ttl: 300, data: { target: NX } };
		const change = (message, about) =>
			about.address === STUB && about.name.toLowerCase() === INTRANET && about.type === type.A
				? { ...message, rcode: 3, flags: { ...message.flags, aa: false, ra: true }, answers: [cname], authorities }
				: message;
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }];
		const site = await createOwned({ zones, servers: { change }, proofs });
		const from = site.mark();
		expect(said(await site.question(INTRANET))).toEqual([3, false]);
		expect(site.all(from).filter((each) => each.split(" ")[1] === NX)).toEqual([]);
		expect(site.proofs.status().zones).toEqual({ inside: 0, outside: 0 });

		const mark = site.mark();
		expect(said(await site.question(NX))).toEqual([3, true]);
		expect(site.all(mark)).toContain(`${EXAMPLE} ${NX} A`);
	});
});
