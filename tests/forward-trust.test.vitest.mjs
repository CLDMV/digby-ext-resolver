/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-trust.test.vitest.mjs
 *	@Date: 2026-12-25T18:00:00-08:00 (1798250400)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T18:00:00-08:00 (1798250400)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Behind a forwarder (design 10, 5.2): how far its reply is believed, what is checked, where the root's keys come
 * from and what is kept. All times are of the test clock.
 */

import { describe, expect, it } from "vitest";
import { createForwardStatus } from "../src/lib/forward.mjs";
import { wire } from "./helpers/codec.mjs";
import { spoilt, unsigned } from "./helpers/answering-signed.mjs";
import { forwarder, reached } from "./helpers/forwarding.mjs";
import { came, COM, createOwned, EXAMPLE, ROOT, SIGN, signedTree, STUB } from "./helpers/owned.mjs";
import { createSigner } from "./helpers/sign.mjs";
import { delegate, type } from "./helpers/trusting.mjs";
import { serve } from "./helpers/watching.mjs";
import { createSite, got, publicDns } from "./helpers/zones.mjs";

const FWD = "10.0.10.1";
const SECOND = "10.0.10.2";
const ZONE = "lan.example.com.";
const WWW = `www.${ZONE}`;
const INTRANET = `intranet.${ZONE}`;

/** The servers of a tree, each at the forwarders' addresses too: a forwarder is then one that knows everything the tree does. */
const behind = (tree, ...addresses) =>
	Object.fromEntries(Object.entries(tree).map(([name, each]) => [name, { ...each, at: [each.at].flat().concat(addresses) }]));

/** A forwarder that leaves out every signature. */
const stripped = (address) => ({
	change: (message, about) =>
		about.address === address ? { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) } : message
});

/** What status says of the root's keys. */
const dnssec = (site) =>
	createForwardStatus({
		forward: site.forward,
		servers: { down: () => false, away: () => false, brief: () => false },
		watch: { status: () => [] },
		back: { has: () => false, since: () => null },
		anchors: site.anchors
	})().dnssec;

const rcodeOf = (out) => out.value?.rcode;
/** The flags of the exchanges with `name` since `from`: `[cd, do]`. */
const flags = (site, from) =>
	site.exchange.calls.slice(from).map((call) => {
		const message = wire.decode(call.data);
		return [message.flags.cd, message.edns?.dnssecOk === true];
	});

describe("how far a forwarder's reply is believed", () => {
	const chainRecords = {
		"a.example.net.": [
			["CNAME", "www.home.example."],
			["CNAME", "b.example.org.", "www.home.example."],
			["A", "203.0.113.81", "b.example.org."]
		]
	};
	const names = (out) => out.value.answers.map((record) => [record.name, record.data.target ?? record.data.address]);

	it("F3: ends the chain at a target that is ours, whatever the forwarder followed after it", async () => {
		const zones = [{ name: "home.example.", kind: "hosted", records: ["www A 10.0.30.5"] }];
		const site = createSite({ zones, forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, FWD, { records: chainRecords });
		const out = await site.question("a.example.net.");
		expect([names(out), out.value.next]).toEqual([[["a.example.net.", "www.home.example."]], "www.home.example."]);
	});

	it("F3: and at one that is hidden with a refusal", async () => {
		const zones = [{ name: "home.example.", kind: "hosted", hidden: true, records: ["www A 10.0.30.5"] }];
		const site = createSite({ zones, forwarders: { mode: "forward", to: [{ address: FWD, outside: true }] } });
		forwarder(site, FWD, { records: chainRecords });
		const out = await site.question("a.example.net.", { client: "outside" });
		expect(out.error?.code).toBe("address");
	});

	it("P19: believes a zone's forwarder beyond the zone for a client inside, and only in the zone for one outside", async () => {
		const zones = [{ name: "mixed.example.net.", kind: "forward", to: ["203.0.113.53", "10.0.20.53"] }];
		const records = {
			"www.mixed.example.net.": [
				["CNAME", "x.example.org."],
				["A", "203.0.113.99", "x.example.org."]
			]
		};
		const site = createSite({ zones, tree: publicDns({ org: "x.example A 203.0.113.70" }) });
		forwarder(site, "203.0.113.53", { records });
		forwarder(site, "10.0.20.53", { records });
		const inside = await site.question("www.mixed.example.net.");
		const from = site.exchange.calls.length;
		const outside = await site.question("www.mixed.example.net.", { client: "outside" });
		expect([got(inside), got(outside)]).toEqual([["203.0.113.99"], ["203.0.113.70"]]);
		expect(site.exchange.calls.slice(from).some((call) => call.to.address === "10.0.20.53")).toBe(false);
	});

	/** A forward zone whose server answers `intranet` with a chain that leaves the zone, unsigned, `extra` records beside the CNAME. */
	async function leaving({ follows = true, extra = () => [] } = {}) {
		let clock;
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }];
		const cname = { name: INTRANET, type: type.CNAME, class: 1, ttl: 300, data: { target: "www.example.com." } };
		const address = { name: "www.example.com.", type: type.A, class: 1, ttl: 300, data: { address: "10.0.66.6" } };
		const change = (message, about) =>
			about.address === STUB && about.name.toLowerCase() === INTRANET && about.type === type.A
				? {
						...message,
						rcode: 0,
						flags: { ...message.flags, aa: false, ra: true },
						answers: [cname, ...(follows ? [address] : []), ...extra(clock, cname)],
						authorities: []
					}
				: message;
		const site = await createOwned({ zones, servers: { change } });
		clock = site.clock;
		return site;
	}
	const asksPublic = (site) => site.outside().filter((each) => each.split(" ")[1].toLowerCase() === "www.example.com.");

	it("F8: a zone's forwarder that follows a chain out of its zone: inside takes it, unchecked, and nothing is asked", async () => {
		const site = await leaving();
		expect(came(await site.question(INTRANET))).toEqual([["10.0.66.6"], false]);
		expect(asksPublic(site)).toEqual([]);
	});

	it("F8: and for a client outside the target is asked in public", async () => {
		const site = await leaving();
		expect(came(await site.question(INTRANET, { client: "outside" }))).toEqual([["203.0.113.80"], false]);
		expect(asksPublic(site).length > 0).toBe(true);
	});

	it("F8: a signature from above the zone doesn't send the check of the zone there", async () => {
		const forged = (clock, record) => [createSigner({ zone: "example.com.", algorithm: 13, clock, id: "forger" }).sign([record])];
		const site = await leaving({ extra: forged });
		expect(came(await site.question(INTRANET))).toEqual([["10.0.66.6"], false]);
	});

	it("F8b: without the target's records the target goes the ordinary way", async () => {
		const site = await leaving({ follows: false });
		expect(came(await site.question(INTRANET))).toEqual([["203.0.113.80"], false]);
		expect(asksPublic(site).length > 0).toBe(true);
	});

	it("F8b: a target in the zone is asked of the same forwarder, and so is any target of a global one", async () => {
		const zones = [{ name: "home.example.", kind: "forward", to: [SECOND] }];
		const site = createSite({ zones, forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, SECOND, { records: { "intranet.home.example.": [["CNAME", "www.home.example."]] } });
		forwarder(site, FWD, { records: { "a.example.net.": [["CNAME", "b.example.org."]] } });
		await site.question("intranet.home.example.");
		await site.question("a.example.net.");
		expect(reached(site)).toEqual([
			`${SECOND} intranet.home.example.`,
			`${SECOND} www.home.example.`,
			`${FWD} a.example.net.`,
			`${FWD} b.example.org.`
		]);
	});

	it("T2: nothing at all, without a SOA, is handed on as it is", async () => {
		const site = createSite({ forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, FWD, { records: { "empty.example.net.": [] } });
		const out = await site.question("empty.example.net.");
		expect([out.error?.code, out.value?.rcode, out.value?.answers, out.value?.authorities]).toEqual([undefined, 0, [], []]);
	});

	it.each([
		["with checking", { wanted: true }, [true, true]],
		["without", {}, [false, false]],
		["for a client with CD and without DO", { unchecked: true }, [true, false]]
	])("F2b: sets CD and DO %s", async (_, options, expected) => {
		const site = createSite({ forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, FWD);
		await site.question("a.example.net.", options);
		expect(flags(site, 0)).toEqual([expected]);
	});
});

describe("what is checked behind a forwarder", () => {
	const tree = () => ({
		".": { at: ROOT, zone: delegate("com.", "a.nic.com.", COM), sign: { algorithm: 8 } },
		"com.": {
			at: COM,
			zone: [
				delegate("example.com.", "ns1.example.com.", EXAMPLE),
				delegate("unsigned.com.", "ns1.unsigned.com.", "203.0.113.7"),
				delegate("bogus.com.", "ns1.bogus.com.", "203.0.113.8")
			].join("\n"),
			sign: SIGN
		},
		"example.com.": { at: EXAMPLE, zone: "www A 203.0.113.80", sign: SIGN },
		"unsigned.com.": { at: "203.0.113.7", zone: "www A 203.0.113.81" },
		"bogus.com.": {
			at: "203.0.113.8",
			zone: "www A 203.0.113.82",
			sign: { ...SIGN, after: (records) => spoilt(records, type.A, "www.bogus.com.") }
		}
	});

	it("T1: signed, unsigned, broken and a name that doesn't exist, each as from the servers themselves", async () => {
		const site = await createOwned({ zones: [], tree: behind(tree(), FWD), forwarders: [{ address: FWD }] });
		const secure = came(await site.question("www.example.com.", { wanted: false }));
		const insecure = came(await site.question("www.unsigned.com."));
		const bogus = came(await site.question("www.bogus.com."));
		const missing = await site.question("nx.example.com.");
		expect([secure, insecure, bogus]).toEqual([
			[["203.0.113.80"], true],
			[["203.0.113.81"], false],
			["bogus", "signature"]
		]);
		expect([rcodeOf(missing), missing.value?.authenticated]).toEqual([3, true]);
		expect(site.all(0).every((each) => each.startsWith(`${FWD} `))).toBe(true);
		expect(site.all(0).filter((each) => each === `${FWD} www.bogus.com. A`).length).toBe(2);
		// Also with a client that asked without DO: what is checked here mustn't be kept back by the forwarder.
		expect(flags(site, 0).every(([cd, wanted]) => cd && wanted)).toBe(true);
	});

	it("F5: a forwarder without the signatures: nothing can be checked, and status says so", async () => {
		const made = { zones: [], tree: behind(signedTree(), FWD), servers: stripped(FWD), forwarders: [{ address: FWD }] };
		const site = await createOwned(made);
		const out = await site.question("www.example.com.");
		expect([out.error?.code, dnssec(site)]).toEqual(["unready", false]);
		const off = await createOwned({ ...made, validation: "off" });
		expect(came(await off.question("www.example.com."))).toEqual([["203.0.113.80"], false]);
	});

	it("F5: and one that is silent says nothing about DNSSEC", async () => {
		const made = { zones: [], tree: behind(signedTree(), FWD), forwarders: [{ address: FWD }] };
		const site = await createOwned({ ...made, servers: { change: (message, about) => (about.address === FWD ? null : message) } });
		await site.clock.run(30_000);
		expect([site.anchors.status().state, dnssec(site)]).toEqual(["none", null]);
	});

	it("F5b: the first leaves them out and the second doesn't: the keys come from the second", async () => {
		const site = await createOwned({
			zones: [],
			tree: behind(signedTree(), FWD, SECOND),
			servers: stripped(FWD),
			forwarders: [{ address: FWD }, { address: SECOND }]
		});
		expect([site.anchors.status().state, dnssec(site)]).toEqual(["known", true]);
		expect(came(await site.question("www.example.com."))).toEqual([["203.0.113.80"], true]);
		// Nothing went to the root itself.
		expect(site.exchange.calls.every((call) => call.to.address !== ROOT)).toBe(true);
	});

	it("F5b: both leave them out below the root: it fails closed, after one more question for the DS", async () => {
		// The root's keys come through, so that there is something to check against.
		const change = (message, about) =>
			about.name === "." ? message : { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) };
		const forwarders = [{ address: FWD }, { address: SECOND }];
		const site = await createOwned({ zones: [], tree: behind(signedTree(), FWD, SECOND), servers: { change }, forwarders });
		expect(came(await site.question("www.example.com."))[0]).toBe("bogus");
		expect(site.all(0).filter((each) => each.endsWith(" com. DS"))).toEqual([`${FWD} com. DS`, `${SECOND} com. DS`]);
	});

	it("F5b: when it is the zone above that fails, no second one is asked for the DS", async () => {
		const tree = signedTree();
		const after = (records) => spoilt(records, type.DNSKEY, "com.");
		const broken = { ...tree, "com.": { ...tree["com."], sign: { ...SIGN, after } } };
		const site = await createOwned({ zones: [], tree: behind(broken, FWD, SECOND), forwarders: [{ address: FWD }, { address: SECOND }] });
		expect(came(await site.question("www.example.com."))[0]).toBe("bogus");
		const asked = (what) => site.all(0).filter((each) => each.endsWith(` ${what}`));
		// The keys that don't hold are asked of the second one too, what lies below them isn't.
		expect(asked("com. DNSKEY")).toEqual([`${FWD} com. DNSKEY`, `${SECOND} com. DNSKEY`]);
		expect(asked("example.com. DS")).toEqual([`${FWD} example.com. DS`]);
	});

	it("F5b: a zone's own forwarder whose keys don't hold isn't asked once more", async () => {
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }];
		const tree = signedTree({ parent: "ds" });
		const after = (records) => spoilt(records, type.DNSKEY, ZONE);
		const broken = { ...tree, [ZONE]: { ...tree[ZONE], sign: { ...tree[ZONE].sign, after } } };
		const site = await createOwned({ zones, tree: broken });
		expect(came(await site.question(WWW))[0]).toBe("bogus");
		// Once more would be over TCP, as it is the only one.
		expect(site.exchange.calls.filter((call) => call.to.address === STUB && call.transport === "tcp")).toEqual([]);
	});

	it("K1f: the root's keys come from the forwarders, over UDP where TCP brings nothing", async () => {
		const change = (message, about) => (about.address === FWD && about.transport === "tcp" ? null : message);
		const site = await createOwned({ zones: [], tree: behind(signedTree(), FWD), servers: { change }, forwarders: [{ address: FWD }] });
		await site.clock.run(60_000);
		expect(site.anchors.status().state).toBe("known");
		expect(site.exchange.calls.every((call) => call.to.address === FWD)).toBe(true);
		expect([...new Set(site.exchange.calls.map((call) => call.transport))]).toEqual(["tcp", "udp"]);
	});

	it.each([
		["public", ["bogus", "missing"]],
		["none", [["10.0.30.7"], false]]
	])("F7: a forward zone that is visible and lost its signatures, above %s", async (above, expected) => {
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above }];
		const change = (message, about) =>
			about.address === STUB && about.type === type.A ? { ...message, answers: unsigned(message.answers) } : message;
		const site = await createOwned({ zones, tree: signedTree({ parent: "ds" }), servers: { change } });
		expect(came(await site.question(WWW))).toEqual(expected);
	});

	it.each([
		["signed: it is refused", "ds", ["bogus", "missing"]],
		["not signed: it is taken", "nods", [["10.0.66.6"], false]]
	])("a DNAME above a forward zone that is %s", async (_, parent, expected) => {
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }];
		const dname = { name: "example.com.", type: type.DNAME, class: 1, ttl: 300, data: { target: "example.org." } };
		const target = "www.lan.example.org.";
		const answers = [
			dname,
			{ name: WWW, type: type.CNAME, class: 1, ttl: 300, data: { target } },
			{ name: target, type: type.A, class: 1, ttl: 300, data: { address: "10.0.66.6" } }
		];
		const change = (message, about) =>
			about.address === STUB && about.name.toLowerCase() === WWW && about.type === type.A
				? { ...message, rcode: 0, answers, authorities: [] }
				: message;
		const site = await createOwned({ zones, tree: signedTree({ parent }), servers: { change } });
		expect(came(await site.question(WWW))).toEqual(expected);
	});

	it.each([
		["private: its names fail outside, since nobody may be asked for the DS", false, "address"],
		["told to answer outside: answered", true, undefined]
	])("a forward zone with `above: public` and a forwarder %s", async (_, outside, code) => {
		const zones = [{ name: ZONE, kind: "forward", to: [STUB], above: "public" }];
		const site = await createOwned({ zones, tree: behind(signedTree(), FWD), forwarders: [{ address: FWD, outside }] });
		expect((await site.question(WWW, { client: "outside" })).error?.code).toBe(code);
	});
});

describe("what is kept", () => {
	it("keeps neither that a forwarder says a name server has no address", async () => {
		const zones = [{ name: "home.example.", kind: "hosted", records: ["sub NS ns1.example.net."] }];
		const site = createSite({ zones, forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, FWD).nodata.add("ns1.example.net.");
		await site.question("x.sub.home.example.");
		const from = site.exchange.calls.length;
		await site.question("y.sub.home.example.");
		expect(reached(site, from).includes(`${FWD} ns1.example.net.`)).toBe(true);
	});

	it("keeps no address that a forwarder gave for a name server", async () => {
		const zones = [{ name: "home.example.", kind: "hosted", records: ["sub NS ns1.example.net."] }];
		const site = createSite({ zones, forwarders: { mode: "forward", to: [{ address: FWD }] } });
		forwarder(site, FWD, { records: { "ns1.example.net.": [["A", "10.0.10.40"]] } });
		serve(site, "10.0.10.40");
		await site.question("x.sub.home.example.");
		await site.question("y.sub.home.example.");
		expect(reached(site).filter((each) => each === `${FWD} ns1.example.net.`).length).toBe(2);
	});
});
