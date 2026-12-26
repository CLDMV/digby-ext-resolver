/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-routes.test.vitest.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *

/**
 * @fileoverview Zones of our own behind a route (design 9.6): when the public parent is asked for their DS, what goes out for it,
 * what is kept of it and what the client gets. Every row but the random ones runs three times: as built, with the two sides of the
 * memory joined and with the origin rule off. With the origin rule off a route's own words count as public, so nothing of a zone
 * behind one is kept for the route but its verdict: the rows about kept keys say what comes then. Every row lists what went to a
 * public address.
 */

import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { came, createOwned, EXAMPLE, COM, ORG, ROOT, STUB, SIGN, signedTree, RECORDS } from "./helpers/owned.mjs";
import { spoilt, unsigned } from "./helpers/answering-signed.mjs";
import { createRandom } from "./helpers/random.mjs";
import { showsSigned } from "./helpers/shape.mjs";
import { RUNS, takeDown } from "./helpers/walls.mjs";
import { types } from "./helpers/zones.mjs";
import { type } from "./helpers/trusting.mjs";

vi.mock("../src/lib/origin.mjs", async (importOriginal) => {
	const { originWall } = await import("./helpers/walls.mjs");
	return originWall(await importOriginal());
});

const ZONE = "lan.example.com.";
const WWW = `www.${ZONE}`;
const DEEP = `a.b.c.d.e.${ZONE}`;

const stub = (above, more) => [{ name: ZONE, kind: "stub", to: [STUB], ...(above !== undefined && { above }), ...more }];

/** The DS of the zone, and the keys above it: what a private zone makes go out when nothing public is kept. */
const PRIVATE = [
	`${ROOT} ${ZONE} DS`,
	`${COM} ${ZONE} DS`,
	`${EXAMPLE} ${ZONE} DS`,
	`${ROOT} com. DNSKEY`,
	`${COM} com. DNSKEY`,
	`${ROOT} example.com. DNSKEY`,
	`${COM} example.com. DNSKEY`,
	`${EXAMPLE} example.com. DNSKEY`
].sort();

/** Signatures taken out of the A replies of our own server, when `on()` says so. */
const strip = (on) => ({
	change: (message, about) =>
		about.address === STUB && about.type === type.A && on() ? { ...message, answers: unsigned(message.answers) } : message
});

/** What a public question may name: nothing longer than the zone. */
const longer = (list) => list.filter((each) => each.split(" ")[1].toLowerCase().endsWith(`.${ZONE}`));
const publicOnly = (kept) => kept.filter((each) => each.endsWith(" public"));

// Each row starts with both walls up; the runs that take one down do it after this.
beforeEach(() => takeDown(null));
afterAll(() => takeDown(null));

describe.each(RUNS)("%s", (_, wall) => {
	beforeEach(() => takeDown(wall));

	it.each([
		["nothing said", undefined, {}],
		["private", "signed", {}],
		["below a hosted zone, signed", "none", { signs: true }]
	])("P8: a private stub zone with DO, %s, is insecure and nothing goes outside", async (_, above, { signs }) => {
		const zones = [...stub(above), ...(signs ? [{ name: "example.com.", kind: "hosted" }] : [])];
		const site = await createOwned({ zones, servers: signs ? {} : strip(() => true) });
		expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], false]);
		expect(site.outside()).toEqual([]);
	});

	it("P8b: behind a delegation the inside answers, though the public zone of that name is signed and says otherwise", async () => {
		const tree = signedTree({ others: { "k8s.example.com.": { at: "10.0.20.60", zone: "app A 10.0.30.11", sign: SIGN } } });
		const zones = [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "ns1.k8s A 10.0.20.60"] }];
		// An engine that wrongly says "public" for the delegation: the parent's DS is that of the zone inside, so asking would show.
		const site = await createOwned({ zones, tree, claim: "public" });
		expect(came(await site.question("app.k8s.example.com."))).toEqual([["10.0.30.11"], false]);
		expect([site.outside(), site.all()]).toEqual([[], ["10.0.20.60 app.k8s.example.com. A"]]);
	});

	it("P9: the parent proves there is no such name: insecure, one walk for the zone's own name, nothing public kept", async () => {
		const site = await createOwned({ zones: stub("signed") });
		const first = await site.question(WWW);
		expect(came(first)).toEqual([["10.0.30.7"], false]);
		// The proof that there is no such name is good for a while, and so is the answer.
		expect(first.value.answers[0].ttl).toBeGreaterThan(0);
		expect(site.outside()).toEqual(PRIVATE);
		expect(publicOnly(site.zonesKept())).toEqual([]);
		const mark = site.mark();
		expect(came(await site.question(`www2.${ZONE}`))).toEqual([["10.0.30.8"], false]);
		expect([site.outside(mark), site.all(mark)]).toEqual([[], [`${STUB} www2.${ZONE} A`]]);
	});

	it("P26: the zone is hidden while its DS question is held back: the call ends by its deadline, a new one asks nothing", async () => {
		const site = await createOwned({ zones: stub("signed"), servers: { drop: [{ at: EXAMPLE, type: "DS" }] } });
		const start = site.clock.now();
		site.clock.timers.set(() => (site.engine.findZone(ZONE, true).hidden = true), 100);
		const out = await site.question(WWW, { client: "outside", deadline: start + 3000 });
		expect([out.error !== undefined, site.clock.now() - start <= 3000]).toEqual([true, true]);
		// The call that was running goes on with the zones it began with; the next one doesn't.
		const mark = site.mark();
		expect((await site.question(WWW, { client: "outside" })).error?.code).toBe("address");
		expect(site.all(mark)).toEqual([]);
	});

	it("P28: a name server's host in a signed private zone is looked up unchecked", async () => {
		const tree = signedTree({
			more: "ns1.hosts AAAA 2001:db8::60\nns2.hosts A 10.0.20.60",
			others: { "k8s.example.com.": { at: "10.0.20.60", zone: "app A 10.0.30.7" } }
		});
		const zones = [...stub("signed"), { name: "example.com.", kind: "hosted", records: [`k8s NS ns1.hosts.${ZONE}`, `k8s NS ns2.hosts.${ZONE}`] }];
		const site = await createOwned({ zones, tree });
		expect(came(await site.question("app.k8s.example.com."))).toEqual([["10.0.30.7"], false]);
		expect(site.all()).toContain(`${STUB} ns1.hosts.${ZONE} AAAA`);
		expect(site.all()).toContain(`${STUB} ns2.hosts.${ZONE} A`);
		expect([site.outside(), site.all().filter((each) => /(?: DS| DNSKEY)$/.test(each))]).toEqual([[], []]);
	});

	it.each([
		["nothing said", undefined, []],
		["private", "signed", [`${EXAMPLE} ${ZONE} DS`]]
	])("P30: a cold name eight labels deep, shortened and judged, %s: no name of it goes outside", async (_, above, out) => {
		const site = await createOwned({ zones: stub(above) });
		expect(came(await site.question(DEEP, { shortened: true }))).toEqual([["10.0.30.10"], false]);
		expect(longer(site.outside())).toEqual([]);
		expect(site.outside().filter((each) => each.includes(ZONE))).toEqual(out);
		expect(site.outside().length === 0).toBe(out.length === 0);
	});

	describe("a public zone behind a forwarder", () => {
		const ZONE_ORG = "example.org.";
		const NAME = `www.${ZONE_ORG}`;
		const zones = [{ name: ZONE_ORG, kind: "forward", to: [STUB], above: "public" }];
		const PARENTS = [`${ORG} ${ZONE_ORG} DS`, `${ORG} org. DNSKEY`, `${ROOT} ${ZONE_ORG} DS`].sort();

		it("is bogus when the forwarder leaves the signatures out", async () => {
			const change = (message, about) =>
				about.address === STUB ? { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) } : message;
			const site = await createOwned({ zones, servers: { change } });
			expect(came(await site.question(NAME))).toEqual(["bogus", "missing"]);
			expect(site.outside()).toEqual(PARENTS);
		});

		it("is authenticated with them: the DS is kept as public, the keys for the route", async () => {
			const site = await createOwned({ zones });
			expect(came(await site.question(NAME))).toEqual([["10.0.30.7"], true]);
			expect(site.outside()).toEqual(PARENTS);
			const kept = site.zonesKept();
			expect(kept).toContain(`ds ${ZONE_ORG} public`);
			if (wall !== "origin") {
				expect(kept).toContain(`keys ${ZONE_ORG} route`);
				expect(kept).not.toContain(`keys ${ZONE_ORG} public`);
			}
			expect(kept).not.toContain(`ds ${ZONE_ORG} route`);
		});

		it("rests for the route when its DS doesn't hold, and asks nobody while it rests", async () => {
			const change = (message, about) =>
				about.address === ORG && about.type === type.DS ? { ...message, answers: spoilt(message.answers, type.DS, ZONE_ORG) } : message;
			const site = await createOwned({ zones, servers: { change } });
			expect(came(await site.question(NAME))).toEqual(["bogus", "signature"]);
			expect(site.zonesKept()).toContain(`bad ${ZONE_ORG} route`);
			const mark = site.mark();
			expect(came(await site.question(`www2.${ZONE_ORG}`))).toEqual(["bogus", "signature"]);
			expect(site.all(mark)).toEqual([`${STUB} www2.${ZONE_ORG} A`]);
		});

		it("asks for its keys over the route though the public ones are kept", async () => {
			const site = await createOwned({ zones });
			expect(came(await site.question(NAME, { route: null }))).toEqual([["10.0.30.7"], true]);
			const mark = site.mark();
			expect(came(await site.question(`www2.${ZONE_ORG}`))).toEqual([["10.0.30.8"], true]);
			expect(site.all(mark)).toContain(`${STUB} ${ZONE_ORG} DNSKEY`);
			expect(site.outside(mark)).toEqual([]);
		});
	});

	describe("a private zone that signs, with its keys kept", () => {
		const CHILD = `sub.${ZONE}`;
		const NAME = `www.${CHILD}`;
		/** A signed private zone with an unsigned zone below it on the same server. */
		const warm = async ({ servers, stripped = { on: false } } = {}) => {
			const tree = signedTree({ parent: "ds", more: "sub NS ns1.sub\nns1.sub A 10.0.10.53", others: { [CHILD]: { at: STUB, zone: RECORDS } } });
			const own = strip(() => stripped.on);
			const change = (message, about) => (servers?.change ?? ((each) => each))(own.change(message, about), about);
			return createOwned({ zones: stub("signed"), tree, servers: { ...servers, change } });
		};

		it("is authenticated, and nothing public is kept", async () => {
			const site = await warm();
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			expect(site.outside()).toEqual(PRIVATE);
			expect(publicOnly(site.zonesKept())).toEqual([]);
		});

		it.each([
			["at once", 0],
			["when the keys are no longer young", 11_000]
		])("an unsigned reply of its own is bogus and nothing goes outside, %s; with the keys run out it is insecure", async (_, later) => {
			const stripped = { on: false };
			const site = await warm({ stripped });
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			stripped.on = true;
			site.clock.advance(later);
			const mark = site.mark();
			// No keys were kept for the route: as cold.
			const then = wall === "origin" ? [["10.0.30.8"], false] : ["bogus", "missing"];
			expect(came(await site.question(`www2.${ZONE}`))).toEqual(then);
			expect(site.outside(mark)).toEqual([]);
			site.clock.advance(4_000_000);
			const last = site.mark();
			expect(came(await site.question(`a.b.${ZONE}`))).toEqual([["10.0.30.9"], false]);
			expect(site.outside(last)).toEqual([]);
		});

		/** The keys, no longer young, meet a forged reply and keys that don't hold either: the zone rests. Then its A replies go unsigned. */
		const shaken = async () => {
			const stripped = { on: false };
			const forged = { on: false };
			const wrong = { [type.A]: `www2.${ZONE}`, [type.DNSKEY]: ZONE };
			const change = (message, about) =>
				forged.on && about.address === STUB && wrong[about.type] !== undefined
					? { ...message, answers: spoilt(message.answers, about.type, wrong[about.type]) }
					: message;
			const site = await warm({ stripped, servers: { change } });
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			site.clock.advance(11_000);
			forged.on = true;
			expect(came(await site.question(`www2.${ZONE}`))).toEqual(["bogus", "signature"]);
			forged.on = false;
			stripped.on = true;
			return site;
		};
		// With the origin rule off no rest is kept for the route: as cold.
		const resting = (cold) => (wall === "origin" ? cold : ["bogus", "signature"]);

		it("has an unsigned reply bogus while it rests, and asks nothing outside", async () => {
			const site = await shaken();
			const mark = site.mark();
			expect(came(await site.question(`a.b.${ZONE}`))).toEqual(resting([["10.0.30.9"], false]));
			expect(site.outside(mark)).toEqual([]);
		});

		it("is as cold again when the rest has ended with nothing known", async () => {
			const site = await shaken();
			site.clock.advance(6_000);
			const mark = site.mark();
			expect(came(await site.question(DEEP))).toEqual([["10.0.30.10"], false]);
			expect(site.outside(mark)).toEqual([]);
		});

		it("holds the unsigned zone below it no longer than the rest itself", async () => {
			const site = await shaken();
			const mark = site.mark();
			expect(came(await site.question(NAME))).toEqual(resting([["10.0.30.7"], false]));
			site.clock.advance(6_000);
			expect(came(await site.question(`www2.${CHILD}`))).toEqual([["10.0.30.8"], false]);
			expect(site.outside(mark)).toEqual([]);
		});

		it("has the unsigned zone below it insecure, cold and warm the same", async () => {
			const cold = await warm();
			expect(came(await cold.question(NAME))).toEqual([["10.0.30.7"], false]);
			expect(cold.outside()).toEqual([]);
			const site = await warm();
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			const mark = site.mark();
			expect(came(await site.question(NAME))).toEqual([["10.0.30.7"], false]);
			expect(site.outside(mark)).toEqual([]);
			if (wall !== "origin") expect(site.all(mark)).toContain(`${STUB} ${CHILD} DS`);
		});

		it("has it bogus without the proof that it is unsigned", async () => {
			// The SOA stays; the NSEC that would prove it, and every signature, go.
			const change = (message, about) =>
				about.address === STUB && about.type === type.DS
					? { ...message, authorities: message.authorities.filter((each) => each.type === types.SOA) }
					: message;
			const site = await warm({ servers: { change } });
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			const mark = site.mark();
			expect((await site.question(NAME)).error?.code).toBe(wall === "origin" ? undefined : "bogus");
			expect(site.outside(mark)).toEqual([]);
		});

		it("passes the code on when the DS question below it gets no answer", async () => {
			const site = await warm({ servers: { drop: [{ at: STUB, type: "DS" }] } });
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			const mark = site.mark();
			expect((await site.question(NAME)).error?.code).toBe(wall === "origin" ? undefined : "timeout");
			expect(site.outside(mark)).toEqual([]);
		});

		it("keeps with keys fetched again what the verdict depended on", async () => {
			const tree = signedTree({ parent: "ds" });
			tree[ZONE].sign.after = (records) => records.map((each) => (each.type === type.DNSKEY ? { ...each, ttl: 60 } : each));
			const site = await createOwned({ zones: stub("signed"), tree });
			// The name servers the public walk asked `address` about.
			const hosts = () => site.store.entries().find((each) => each.kind === "keys" && each.key === ZONE)?.said.map((each) => each.host) ?? [];
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], true]);
			if (wall !== "origin") expect(hosts()).toContain("ns1.example.com.");
			site.clock.advance(120_000);
			const mark = site.mark();
			expect(came(await site.question(`www2.${ZONE}`))).toEqual([["10.0.30.8"], true]);
			expect(site.all(mark)).toContain(`${STUB} ${ZONE} DNSKEY`);
			expect(site.outside(mark)).toEqual([]);
			if (wall !== "origin") expect(hosts()).toContain("ns1.example.com.");
		});
	});

	it.each([
		["a private zone that signs", stub("signed"), ZONE, true],
		[
			"a public zone behind a forwarder that leaves the signatures out",
			[{ name: "example.org.", kind: "forward", to: [STUB], above: "public" }],
			"example.org.",
			false
		]
	])("hands on what %s says of its own DS, unchecked and never bogus", async (_, zones, name, signs) => {
		const change = (message, about) =>
			about.address === STUB && !signs ? { ...message, authorities: unsigned(message.authorities) } : message;
		const site = await createOwned({ zones, tree: signedTree({ parent: "ds" }), servers: { change } });
		const mark = site.mark();
		const out = await site.question(name, { type: "DS" });
		expect(came(out)).toEqual([[], false]);
		// The engine looks for the zone's own signature here, and then asks above by itself.
		expect(showsSigned(out.value, name)).toBe(signs);
		expect(site.all(mark)).toEqual([`${STUB} ${name} DS`]);
	});

	describe("a client outside", () => {
		// A client inside sees this zone, so it has to name the host of the public server of the same name.
		const hidden = [{ name: "example.com.", kind: "hosted", hidden: true, records: [`ns1 A ${EXAMPLE}`] }];

		it("gets nothing asked outside for a zone below a hidden one; inside goes by what is said", async () => {
			const site = await createOwned({ zones: [...stub("signed"), ...hidden] });
			expect(came(await site.question(WWW, { client: "outside" }))).toEqual([["10.0.30.7"], false]);
			expect(site.outside()).toEqual([]);
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], false]);
			expect(site.outside()).toEqual(PRIVATE);
		});

		it("gets none checked where nothing tells what is hidden", async () => {
			const site = await createOwned({ zones: stub("signed"), connected: false });
			expect(came(await site.question(WWW, { client: "outside" }))).toEqual([["10.0.30.7"], false]);
			expect(site.outside()).toEqual([]);
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], false]);
			expect(site.outside()).toEqual(PRIVATE);
		});
	});

	describe("what `above` may say", () => {
		it.each([
			["nothing", stub(undefined)],
			["another word", stub("Public")],
			[
				"anything on a delegation",
				[{ name: "example.com.", kind: "hosted", records: ["lan NS ns1.lan.example.com.", "ns1.lan A 10.0.10.53"] }]
			]
		])("is none with %s", async (_, zones) => {
			const site = await createOwned({ zones, ...(zones[0].kind === "hosted" && { claim: "public" }) });
			expect(came(await site.question(WWW))).toEqual([["10.0.30.7"], false]);
			expect(site.outside()).toEqual([]);
		});
	});
});

describe("at random", () => {
	const ABOVE = ["public", "signed", "none", undefined, "Signed"];
	const KINDS = ["stub", "forward", "delegation"];
	const PARENT = ["ds", "nods", "nx"];
	const NAMES = [`www.${ZONE}`, `a.b.${ZONE}`, `a.b.c.d.e.${ZONE}`];
	const ADDRESS = { [NAMES[0]]: "10.0.30.7", [NAMES[1]]: "10.0.30.9", [NAMES[2]]: "10.0.30.10" };

	const draw = (seed) => {
		const random = createRandom({ seed });
		const pick = (list) => list[random.int(list.length)];
		return {
			above: pick(ABOVE),
			kind: pick(KINDS),
			parent: pick(PARENT),
			signs: random.int(3) !== 0,
			client: pick(["inside", "outside"]),
			hidden: random.int(3) === 0,
			name: pick(NAMES)
		};
	};

	/** What has to come of a case, without looking at the code. */
	function model({ above, kind, parent, signs, client, hidden, name }) {
		const shielded = client === "outside" && hidden && kind !== "delegation";
		const said = kind === "delegation" || shielded || !["public", "signed"].includes(above) ? "none" : above;
		const answer = [[ADDRESS[name]], false];
		if (said === "none" || (said === "signed" && !signs)) return { said: "none", came: answer };
		if (parent !== "ds") return { said, came: answer };
		return { said, came: signs ? [[ADDRESS[name]], true] : ["bogus", "missing"] };
	}

	async function check(seed, claim) {
		const one = draw(seed);
		// A delegation lies in a zone of ours, so a client outside couldn't reach it below a hidden one.
		const client = one.kind === "delegation" && one.hidden ? "inside" : one.client;
		const zones =
			one.kind === "delegation"
				? [{ name: "example.com.", kind: "hosted", records: [`lan NS ns1.${ZONE}`, "ns1.lan A 10.0.10.53"], above: one.above }]
				: [
						{ name: ZONE, kind: one.kind, to: [STUB], ...(one.above !== undefined && { above: one.above }) },
						...(one.hidden ? [{ name: "example.com.", kind: "hosted", hidden: true, records: [`ns1 A ${EXAMPLE}`] }] : [])
					];
		if (one.kind === "delegation" && claim === undefined && one.above !== undefined) claim = one.above;
		const change = (message, about) =>
			about.address === STUB && !one.signs
				? { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) }
				: message;
		const site = await createOwned({ zones, tree: signedTree({ parent: one.parent }), servers: { change }, claim, seed });
		const want = model({ ...one, client });
		const got = came(await site.question(one.name, { client }));
		const out = site.outside();
		const wrong = [];
		if (JSON.stringify(got) !== JSON.stringify(want.came)) wrong.push(`came ${JSON.stringify(got)}`);
		if (longer(out).length > 0) wrong.push(`named ${longer(out)}`);
		if (want.said === "none" && out.length > 0) wrong.push(`asked ${out}`);
		return { key: `${one.kind} ${one.above} ${one.parent} ${one.signs} ${client} ${one.hidden}`, said: want.said, wrong };
	}

	it(
		"sends no name below the zone outside, nothing at all for none, and gives what the model gives",
		async () => {
			takeDown(null);
			const cases = new Set();
			const said = { public: 0, signed: 0, none: 0 };
			const wrong = [];
			for (let seed = 1; seed <= 300; seed++) {
				const one = await check(seed);
				cases.add(one.key);
				said[one.said]++;
				if (one.wrong.length > 0) wrong.push(`${seed} ${one.key}: ${one.wrong.join("; ")}`);
			}
			console.log(`trust-routes random: ${cases.size} different cases, ${JSON.stringify(said)}`);
			expect(wrong).toEqual([]);
		},
		600_000
	);

	it(
		"finds an engine that says public for everything",
		async () => {
			takeDown(null);
			let found = 0;
			for (let seed = 1; seed <= 40; seed++) found += (await check(seed, "public")).wrong.length > 0 ? 1 : 0;
			console.log(`trust-routes random: the built-in fault showed in ${found} of 40`);
			expect(found).toBeGreaterThan(0);
		},
		600_000
	);
});
