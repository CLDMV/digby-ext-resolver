/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/routes.test.vitest.mjs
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
 * @fileoverview Walks that begin at a route, and those that leave it, with the whole resolver behind the stand-in engine: delegations,
 * name servers below the route's zone or behind another route, what is kept, Digby's own address and the limits on the work.
 */

import { describe, expect, it } from "vitest";
import { a, ns, record } from "./helpers/referrals.mjs";
import { respond, qname } from "./helpers/walking.mjs";
import { settle } from "./helpers/asking.mjs";
import { asked, createSite, got, holding, kept, OURS, publicDns, since, types } from "./helpers/zones.mjs";

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const ORG = "198.51.100.3";
const STUB = "10.0.20.53";
const cname = (name, target) => record(name, types.CNAME, { target });

/** The zones of design 8.5, without the hidden one: a delegation whose only name server lies in a stub zone. */
const DELEGATED = () => [
	{ name: "corp.example.net.", kind: "stub", hidden: true, to: [STUB] },
	{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.corp.example.net."] }
];
const delegatedTree = (more = {}) =>
	publicDns({
		more: { "corp.example.net.": { at: STUB, zone: "ns1 A 10.0.20.60" }, "k8s.example.com.": { at: "10.0.20.60", zone: "app A 10.0.30.7" }, ...more }
	});

/** A server that says what `reply` gives for a name, in small letters. */
function serve(site, address, reply) {
	const answer = (query) => respond(query, reply(qname(query)));
	site.exchange.udp.answer(address, answer);
	site.exchange.tcp.answer(address, answer);
}

describe("a delegation as a route (rule 7)", () => {
	it("asks the names it has, over the route that address gives", async () => {
		const site = createSite({ zones: DELEGATED(), tree: delegatedTree() });
		expect(got(await site.question("app.k8s.example.com."))).toEqual(["10.0.30.7"]);
		expect(asked(site)).toEqual([`${STUB} ns1.corp.example.net. A`, "10.0.20.60 app.k8s.example.com. A"]);
	});

	it("asks them for the DS of its own zone too", async () => {
		const site = createSite({ zones: DELEGATED(), tree: delegatedTree() });
		const route = site.engine.route(true, "k8s.example.com.");
		const out = await site.question("k8s.example.com.", { type: "DS", route });
		expect([out.error?.code, got(out)]).toEqual([undefined, []]);
		expect(asked(site)).toEqual([`${STUB} ns1.corp.example.net. A`, "10.0.20.60 k8s.example.com. DS"]);
	});

	const BOTH = [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "k8s NS ns.example.org.", "ns1.k8s A 203.0.113.55"] }];
	const bothTree = () =>
		publicDns({
			org: "ns.example.org. A 203.0.113.58",
			more: { "k8s.example.com.": { at: ["203.0.113.55", "203.0.113.58"], zone: "app A 203.0.113.90" } }
		});
	const LOOKUP = [`${ROOT} org. A`, `${ORG} example.org. A`, `${ORG} ns.example.org. A`];

	it("asks those with an address first and looks the others up when those give nothing, for a name", async () => {
		const site = createSite({ zones: BOTH, tree: bothTree(), servers: { lame: ["203.0.113.55"] } });
		expect(got(await site.question("app.k8s.example.com."))).toEqual(["203.0.113.90"]);
		expect(asked(site)).toEqual(["203.0.113.55 app.k8s.example.com. A", ...LOOKUP, "203.0.113.58 app.k8s.example.com. A"]);
	});

	it("does the same for the DS of its own zone", async () => {
		const site = createSite({ zones: BOTH, tree: bothTree(), servers: { lame: ["203.0.113.55"] } });
		const route = site.engine.route(true, "k8s.example.com.");
		const out = await site.question("k8s.example.com.", { type: "DS", route });
		expect([out.error?.code, got(out)]).toEqual([undefined, []]);
		expect(asked(site)).toEqual(["203.0.113.55 k8s.example.com. DS", ...LOOKUP, "203.0.113.58 k8s.example.com. DS"]);
	});
});

describe("a name server at or below the route's zone (rule 8)", () => {
	const zones = (records) => [{ name: "example.com.", kind: "hosted", records }];
	const refused = { rcode: 5, aa: false };

	it("is looked up over the route, at the server that has an address, and never in public", async () => {
		const site = createSite({ zones: zones(["k8s NS ns1.k8s.example.com.", "k8s NS ns2.k8s.example.com.", "ns2.k8s A 203.0.113.55"]) });
		serve(site, "203.0.113.55", (name) => (name === "ns1.k8s.example.com." ? { answers: [a(name, "203.0.113.56")] } : refused));
		serve(site, "203.0.113.56", (name) => ({ answers: [a(name, "203.0.113.90")] }));
		expect(got(await site.question("app.k8s.example.com."))).toEqual(["203.0.113.90"]);
		expect(asked(site)).toEqual([
			"203.0.113.55 app.k8s.example.com. A",
			"203.0.113.55 ns1.k8s.example.com. A",
			"203.0.113.56 app.k8s.example.com. A"
		]);
	});

	it("waits for itself when it is the only server: the call ends at once, with nobody asked", async () => {
		const site = createSite({ zones: zones(["k8s NS ns1.k8s.example.com."]) });
		expect(got(await site.question("app.k8s.example.com."))).toBe("address");
		expect(asked(site)).toEqual([]);
	});

	it("holds one cut further down too", async () => {
		const site = createSite({ zones: zones(["k8s NS ns2.k8s.example.com.", "ns2.k8s A 203.0.113.55"]) });
		serve(site, "203.0.113.55", () => ({
			aa: false,
			authorities: [ns("sub.k8s.example.com.", "ns1.sub.k8s.example.com."), ns("sub.k8s.example.com.", "ns2.sub.k8s.example.com.")],
			additionals: [a("ns2.sub.k8s.example.com.", "203.0.113.56")]
		}));
		serve(site, "203.0.113.56", (name) => (name === "ns1.sub.k8s.example.com." ? { answers: [a(name, "203.0.113.57")] } : refused));
		serve(site, "203.0.113.57", (name) => ({ answers: [a(name, "203.0.113.90")] }));
		expect(got(await site.question("app.sub.k8s.example.com."))).toEqual(["203.0.113.90"]);
		expect(asked(site)).toEqual([
			"203.0.113.55 sub.k8s.example.com. A",
			"203.0.113.56 app.sub.k8s.example.com. A",
			"203.0.113.56 ns1.sub.k8s.example.com. A",
			"203.0.113.57 app.sub.k8s.example.com. A"
		]);
	});

	it("answers a call with the route and one without it at once, each on its own way", async () => {
		const site = createSite({
			zones: [
				{ name: "corp.example.net.", kind: "stub", to: [STUB] },
				{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.corp.example.net."] }
			],
			tree: delegatedTree({ "corp.example.net.": { at: STUB, zone: "ns1 A 10.0.20.60" } })
		});
		site.exchange.udp.answer(NET, (query) => respond(query, { answers: [a(qname(query), "203.0.113.99")] }));
		const route = site.engine.route(true, "app.k8s.example.com.");
		const one = site.resolve({ name: "app.k8s.example.com.", type: 1, class: 1 }, site.optionsFor("inside", "app.k8s.example.com.", { route }));
		const two = site.resolve(
			{ name: "ns1.corp.example.net.", type: 1, class: 1 },
			site.optionsFor("inside", "ns1.corp.example.net.", { route: null, address: () => null })
		);
		const out = await settle(site, Promise.all([one, two]));
		expect(out.value?.map((value) => got({ value }))).toEqual([["10.0.30.7"], ["203.0.113.99"]]);
	});
});

describe("a name server behind another route (rule 9)", () => {
	const zones = (kind, to) => [
		{ name: "corp.example.net.", kind, to: [to] },
		{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.corp.example.net."] }
	];
	const tree = (at, host = "10.0.20.60") =>
		publicDns({ more: { "corp.example.net.": { at, zone: `ns1 A ${host}` }, "k8s.example.com.": { at: host, zone: "app A 10.0.30.7" } } });

	for (const kind of ["stub", "forward"]) {
		it(`asks a ${kind} zone for its address, and keeps nothing about it`, async () => {
			const site = createSite({ zones: zones(kind, STUB), tree: tree(STUB) });
			expect(got(await site.question("app.k8s.example.com."))).toEqual(["10.0.30.7"]);
			expect(asked(site)).toEqual([`${STUB} ns1.corp.example.net. A`, "10.0.20.60 app.k8s.example.com. A"]);
			expect(kept(site)).toEqual([]);
		});
	}

	it("asks a route that is refused from outside, when the administrator made it visible", async () => {
		// A server outside the nine ranges can't send Digby to a private address, so the name server is at a public one here.
		const site = createSite({ zones: zones("stub", "198.51.100.200"), tree: tree("198.51.100.200", "203.0.113.60"), list: ["198.51.100.128/25"] });
		expect(got(await site.question("app.k8s.example.com.", { client: "outside" }))).toEqual(["10.0.30.7"]);
		expect(asked(site)).toEqual(["198.51.100.200 ns1.corp.example.net. A", "203.0.113.60 app.k8s.example.com. A"]);
	});

	it("takes a route that may not be asked for a host without addresses", async () => {
		const site = createSite({ zones: zones("stub", "224.0.0.1"), tree: tree(STUB) });
		expect(got(await site.question("app.k8s.example.com."))).toBe("address");
		expect(asked(site)).toEqual([]);
	});

	it("ends when the route's own lookup leads back to it", async () => {
		const site = createSite({
			zones: [
				{ name: "a.example.com.", kind: "delegation", servers: ["ns.b.example.com."] },
				{ name: "b.example.com.", kind: "delegation", servers: ["ns.a.example.com."] },
				{ name: "example.com.", kind: "hosted", records: [] }
			]
		});
		expect(got(await site.question("app.a.example.com."))).toBe("address");
		expect(asked(site)).toEqual([]);
	});
});

describe("a walk that leaves the route (rules 3 and 10)", () => {
	const zones = () => [{ name: "corp.example.net.", kind: "stub", to: [STUB] }];
	const tree = () =>
		publicDns({
			org: "www.example.org. A 203.0.113.80",
			more: { "corp.example.net.": { at: STUB, zone: "x CNAME www.example.org." } }
		});
	const CHAIN = [`${STUB} x.corp.example.net. A`, `${ROOT} org. A`, `${ORG} example.org. A`, `${ORG} www.example.org. A`];

	it("answers a target of the chain from the public DNS, leaves nothing and notes nothing", async () => {
		const site = createSite({ zones: zones(), tree: tree() });
		expect(got(await site.question("x.corp.example.net."))).toEqual(["203.0.113.80"]);
		expect(asked(site)).toEqual(CHAIN);
		expect(kept(site)).toEqual([]);
		expect([...holding(site, "198.51.100"), ...holding(site, "203.0.113")]).toEqual([]);
	});

	it("notes no health of the public servers that stay silent", async () => {
		const site = createSite({ zones: zones(), tree: tree() });
		site.exchange.silent(ORG);
		expect(got(await site.question("x.corp.example.net."))).toBe("timeout");
		expect(holding(site, ORG)).toEqual([]);
		expect(kept(site)).toEqual([]);
	});

	it("notes nothing against a public server whose address had to be looked up", async () => {
		const site = createSite({
			zones: zones(),
			tree: publicDns({
				org: "other.org. NS ns.example.net.",
				net: "ns.example.net. A 203.0.113.66",
				more: {
					"corp.example.net.": { at: STUB, zone: "x CNAME www.other.org." },
					"other.org.": { at: "203.0.113.66", zone: "www A 203.0.113.80" }
				}
			}),
			servers: { lame: ["203.0.113.66"] }
		});
		expect(got(await site.question("x.corp.example.net."))).toBe("failed");
		expect(asked(site)).toContain("203.0.113.66 www.other.org. A");
		expect(holding(site, "203.0.113.66")).toEqual([]);
	});

	it("keeps under the route the address of a host that the route's server named, and nothing else", async () => {
		const site = createSite({
			zones: zones(),
			tree: publicDns({
				org: "ns.example.org. A 203.0.113.55",
				more: { "sub.corp.example.net.": { at: "203.0.113.55", zone: "www A 203.0.113.80\nftp A 203.0.113.81" } }
			})
		});
		serve(site, STUB, () => ({ aa: false, authorities: [ns("sub.corp.example.net.", "ns.example.org.")] }));
		expect(got(await site.question("www.sub.corp.example.net."))).toEqual(["203.0.113.80"]);
		expect(kept(site)).toEqual([
			"inside address ns.example.org. 4 route#stub#corp.example.net.#10.0.20.53",
			"inside cut sub.corp.example.net. route#stub#corp.example.net.#10.0.20.53"
		]);
		const before = asked(site).length;
		expect(got(await site.question("ftp.sub.corp.example.net."))).toEqual(["203.0.113.81"]);
		expect(since(site, before)).toEqual(["203.0.113.55 ftp.sub.corp.example.net. A"]);
	});

	it("says loop for a route that is Digby itself, and asks it at another port", async () => {
		const zones = (to) => [{ name: "corp.example.net.", kind: "stub", to: [to] }];
		const own = createSite({ zones: zones(OURS) });
		for (const client of ["inside", "outside"]) expect(got(await own.question("x.corp.example.net.", { client }))).toBe("loop");
		expect(asked(own)).toEqual([]);
		const other = createSite({ zones: zones(`${OURS}:5353`) });
		other.exchange.udp.answer({ address: OURS, port: 5353 }, (query) => respond(query, { answers: [a(qname(query), "10.0.10.80")] }));
		expect(got(await other.question("x.corp.example.net."))).toEqual(["10.0.10.80"]);
		expect(asked(other)).toEqual([`${OURS}:5353 x.corp.example.net. A`]);
	});

	it("says loop for a name server that a route's server names at Digby's address", async () => {
		const site = createSite({ zones: zones() });
		serve(site, STUB, () => ({
			aa: false,
			authorities: [ns("sub.corp.example.net.", "ns.example.org.")],
			additionals: []
		}));
		const out = await site.question("www.sub.corp.example.net.", { address: (host) => (host === "ns.example.org." ? { addresses: [OURS] } : null) });
		expect(got(out)).toBe("loop");
		expect(asked(site)).toEqual([`${STUB} sub.corp.example.net. A`]);
	});
});

describe("the work", () => {
	it("asks address once for each owner of what a client outside gets, however many records it has", async () => {
		// Each at its own name below org., so that no question is asked twice in the call.
		const links = Array.from({ length: 10 }, (_, i) => `n${i}.org.`);
		const addresses = Array.from({ length: 20 }, (_, i) => `203.0.113.${100 + i}`);
		const site = createSite({ tree: publicDns() });
		serve(site, ORG, (name) => {
			const at = links.indexOf(name);
			if (at >= 0 && at < links.length - 1) return { answers: [cname(name, links[at + 1])] };
			return name === links.at(-1) ? { answers: addresses.map((address) => a(name, address)) } : {};
		});
		const seen = [];
		const address = (host, from) => {
			if (from?.kind === "hidden") seen.push(host);
			return null;
		};
		const out = await site.question(links[0], { client: "outside", address });
		expect(out.value?.answers).toHaveLength(29);
		for (const name of links) expect(seen.filter((host) => host === name), name).toEqual([name]);
	});
});
