/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-proof.test.vitest.mjs
 *	@Date: 2026-12-25T20:00:00-08:00 (1798257600)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T20:00:00-08:00 (1798257600)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Kept proofs that names don't exist, behind forwarders: what only the two together can get wrong. "Asked" is a packet
 * to any server.
 */

import { describe, expect, it } from "vitest";
import { unsigned } from "./helpers/answering-signed.mjs";
import { came, COM, createOwned, EXAMPLE, ROOT, SIGN, signedTree, STUB } from "./helpers/owned.mjs";
import { proofs } from "./helpers/proving.mjs";
import { delegate, type, wrong } from "./helpers/trusting.mjs";

const FWD = "10.0.10.1";
const SECOND = "10.0.10.2";
const ZONE = "lan.example.com.";

/** The servers of a tree, each at the forwarders' addresses too: a forwarder is then one that knows everything the tree does. */
const behind = (tree, ...addresses) =>
	Object.fromEntries(Object.entries(tree).map(([name, each]) => [name, { ...each, at: [each.at].flat().concat(addresses) }]));
const forwarding = (tree, addresses, more = {}) =>
	createOwned({ zones: [], tree: behind(tree, ...addresses), forwarders: addresses.map((address) => ({ address })), proofs, ...more });
/** `[rcode, authenticated]` */
const said = (out) => [out.value?.rcode, out.value?.authenticated];
const zones = (site) => site.proofs.status().zones;
/** What a name gets, with what was asked for it. */
async function put(site, name, options) {
	const mark = site.mark();
	const out = await site.question(name, options);
	return [said(out), site.all(mark)];
}

const NAS = { name: "nas.lan.", type: type.A, class: 1, ttl: 300, data: { address: "10.0.30.50" } };
/** A forwarder that answers `nas.lan.` by itself, without a signature. */
const home = (message, about) =>
	about.address === FWD && about.name.toLowerCase() === NAS.name && about.type === type.A
		? { ...message, rcode: 0, answers: [NAS], authorities: [] }
		: message;

describe("a kept proof behind a forwarder", () => {
	it("keeps what the second forwarder proves when the first one's proof doesn't hold", async () => {
		const bad = (record) => (record.type === type.RRSIG && record.data.typeCovered === type.NSEC ? wrong(record, 1) : [record]);
		const change = (message, about) =>
			about.address === FWD && about.name.toLowerCase() === "foo." ? { ...message, authorities: message.authorities.flatMap(bad) } : message;
		const site = await forwarding(signedTree(), [FWD, SECOND], { servers: { change } });
		const [answer, sent] = await put(site, "foo.");
		expect([answer, sent.includes(`${FWD} foo. A`), sent.includes(`${SECOND} foo. A`)]).toEqual([[3, true], true, true]);
		expect(await put(site, "goo.")).toEqual([[3, true], []]);
	});

	it("keeps nothing of a proof that there is no DS, the failed one of the first forwarder included", async () => {
		const tree = {
			".": { at: ROOT, zone: delegate("com.", "a.nic.com.", COM), sign: { algorithm: 8 } },
			"com.": {
				at: COM,
				zone: `${delegate("example.com.", "ns1.example.com.", EXAMPLE)}\n${delegate("unsigned.com.", "ns1.unsigned.com.", "203.0.113.7")}`,
				sign: SIGN
			},
			"example.com.": { at: EXAMPLE, zone: "www A 203.0.113.80", sign: SIGN },
			"unsigned.com.": { at: "203.0.113.7", zone: "www A 203.0.113.81" }
		};
		const change = (message, about) =>
			about.address === FWD && about.type === type.DS && about.name.toLowerCase() === "unsigned.com."
				? { ...message, authorities: unsigned(message.authorities) }
				: message;
		const site = await forwarding(tree, [FWD, SECOND], { servers: { change } });
		const out = await site.question("www.unsigned.com.");
		expect(came(out)).toEqual([["203.0.113.81"], false]);
		expect(site.all(0).filter((each) => each.endsWith(" unsigned.com. DS"))).toEqual([`${FWD} unsigned.com. DS`, `${SECOND} unsigned.com. DS`]);
		expect(zones(site)).toEqual({ inside: 0, outside: 0 });
	});

	it("in permissive a forwarder's own name is still answered, though the root's proof is kept", async () => {
		const site = await forwarding(signedTree(), [FWD], { servers: { change: home }, validation: "permissive" });
		expect(said(await site.question("foo."))).toEqual([3, true]);
		expect(zones(site)).toEqual({ inside: 1, outside: 0 });
		const mark = site.mark();
		expect(came(await site.question("nas.lan."))).toEqual([["10.0.30.50"], false]);
		expect(site.all(mark)).toContain(`${FWD} nas.lan. A`);
	});

	it("with checking on a forwarder's own name isn't handed out, with the root's proof or without", async () => {
		const site = await forwarding(signedTree(), [FWD], { servers: { change: home } });
		expect(came(await site.question("nas.lan."))).toEqual(["bogus", "missing"]);
		expect(said(await site.question("foo."))).toEqual([3, true]);
		expect(await put(site, "nas.lan.")).toEqual([[3, true], []]);
	});

	it("the root's proof outlives a change of the forwarders both ways, and a zone's isn't used behind them", async () => {
		const there = { mode: "forward", to: [{ address: FWD }] };
		const first = await forwarding(signedTree(), [FWD]);
		expect(said(await first.question("foo."))).toEqual([3, true]);
		first.forward.set({ mode: "recursive" });
		expect(await put(first, "goo.")).toEqual([[3, true], []]);

		const second = await forwarding(signedTree(), [FWD]);
		second.forward.set({ mode: "recursive" });
		for (const name of ["foo.", "nx.example.com."]) expect(said(await second.question(name)), name).toEqual([3, true]);
		expect(await put(second, "ny.example.com.")).toEqual([[3, true], []]);
		second.forward.set(there);
		expect(await put(second, "goo.")).toEqual([[3, true], []]);
		const [answer, sent] = await put(second, "ny.example.com.");
		expect([answer, sent.includes(`${FWD} ny.example.com. A`)]).toEqual([[3, true], true]);
	});

	it("a target from a zone's forwarder is asked for, though a proof is kept, and keeps nothing", async () => {
		const tree = signedTree({ parent: "ds", more: "away CNAME foo." });
		const site = await createOwned({
			zones: [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }],
			tree: behind(tree, FWD),
			forwarders: [{ address: FWD }],
			proofs
		});
		expect((await site.question(`away.${ZONE}`)).value?.rcode).toBe(3);
		expect(zones(site)).toEqual({ inside: 0, outside: 0 });
		await site.question("foo.");
		const mark = site.mark();
		expect((await site.question(`away.${ZONE}`)).value?.rcode).toBe(3);
		expect(site.all(mark)).toContain(`${FWD} foo. A`);
	});
});
