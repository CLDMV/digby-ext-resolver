/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/mixed.test.vitest.mjs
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
 * @fileoverview Which servers of a route a client outside may be sent to: the best of a route that Digby knows whole, else only
 * public ones (design 7.2, 8.3 rule 3); a zone below the route with name servers inside itself; and what the rows of privacy.test and
 * routes.test don't say: what the two sides keep of a mixed route, the origin `find` gives, and which running lookups are one.
 */

import { describe, expect, it } from "vitest";
import { a, ns } from "./helpers/referrals.mjs";
import { respond, qname } from "./helpers/walking.mjs";
import { settle } from "./helpers/asking.mjs";
import { asked, createSite, got, kept, publicDns, since, types } from "./helpers/zones.mjs";
import { createRanges } from "../src/lib/ranges.mjs";
import { createWhere } from "../src/lib/where.mjs";

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const ORG = "198.51.100.3";
const STUB = "10.0.20.53";
const PUBLIC = "203.0.113.55";
const PRIVATE = "10.0.20.61";

/** A server that says what `reply` gives for a name, in small letters. */
function serve(site, address, reply) {
	const answer = (query) => respond(query, reply(qname(query)));
	site.exchange.udp.answer(address, answer);
	site.exchange.tcp.answer(address, answer);
}
const to = (site, address) => asked(site).filter((line) => line.startsWith(`${address} `));

describe("the choice from the whole list, for a client outside", () => {
	const ZONE = "corp.example.net.";
	const FULL = Array.from({ length: 13 }, (_, i) => `10.0.20.${i + 1}`);
	/** The addresses a walk may start with, for a stub zone and for a delegation, or the code of the rejection. */
	function starts(list, lan) {
		const where = createWhere({ ranges: createRanges({ list: ["198.51.100.128/25"] }), question: () => () => null });
		where.own.set({ listeners: [], outside: ["203.0.113.80"], interfaces: [] });
		const routes = [
			{ kind: "stub", id: "s", zone: ZONE, to: list },
			{ kind: "delegation", id: "d", zone: ZONE, servers: list.map((address, i) => ({ name: `ns${i}.example.org.`, addresses: [address] })) }
		];
		return routes.map((route) => {
			try {
				return where.start(`app.${ZONE}`, { route, lan, isolated: false, address: () => null }).start.list.map((server) => server.address);
			} catch (err) {
				return err.code;
			}
		});
	}

	it("finds a public server behind thirteen private ones", () => {
		expect(starts([...FULL, PUBLIC], false)).toEqual([[PUBLIC], [PUBLIC]]);
		expect(starts([...FULL, PUBLIC], true)).toEqual([FULL, FULL]);
	});

	it("asks no private one of a list that is too long to be read, or has an entry that can't be read", () => {
		const long = Array.from({ length: 65 }, (_, i) => `10.0.21.${i + 1}`);
		expect(starts(long, false)).toEqual(["address", "address"]);
		expect(starts(long.slice(0, 64), false)).toEqual([long.slice(0, 13), long.slice(0, 13)]);
		expect(starts(["203.0.113.555", PRIVATE], false)).toEqual(["address", "address"]);
		expect(starts(["203.0.113.555", PUBLIC, PRIVATE], false)).toEqual([[PUBLIC], [PUBLIC]]);
		expect(starts(["203.0.113.555", PRIVATE], true)).toEqual([[PRIVATE], [PRIVATE]]);
	});

	it("counts a public server that is Digby itself: the private ones aren't asked in its place", () => {
		expect(starts(["203.0.113.80", PRIVATE], false)).toEqual(["address", "address"]);
		expect(starts(["203.0.113.80", PRIVATE], true)).toEqual([[PRIVATE], [PRIVATE]]);
		expect(starts(["203.0.113.80"], false)).toEqual(["loop", "loop"]);
	});

	it("counts the addresses our own zones give for a name server, and takes everything else for a server nobody knows", () => {
		const HOST = "ns2.example.com.";
		const where = createWhere({ ranges: createRanges({ list: ["198.51.100.128/25"] }), question: () => () => null });
		where.own.set({ listeners: [], outside: [], interfaces: [] });
		/** The addresses of a delegation with one server at `listed`, and those `address` gives for the other one, or its name. */
		const chosen = (listed, answer) => {
			const servers = [
				{ name: "ns1.example.org.", addresses: [listed] },
				{ name: HOST, addresses: [] }
			];
			const address = (_, from) => (from.kind === "hidden" ? null : answer());
			const route = { kind: "delegation", id: "d", zone: ZONE, servers };
			const { start } = where.start(`app.${ZONE}`, { route, lan: false, isolated: false, address });
			return [...start.list.map((server) => server.address), ...start.names.flatMap(({ host, given }) => given?.addresses ?? [host])];
		};
		const gives = (...addresses) => () => ({ addresses });
		expect(chosen(PRIVATE, gives("10.0.20.60"))).toEqual([PRIVATE, "10.0.20.60"]);
		expect(chosen(PRIVATE, gives("10.0.20.60", "2001:db8::60"))).toEqual(["2001:db8::60"]);
		expect(chosen(PRIVATE, gives("198.51.100.200"))).toEqual(["198.51.100.200"]);
		expect(chosen(PUBLIC, gives("10.0.20.60"))).toEqual([PUBLIC]);
		const fails = () => {
			throw new Error("not now");
		};
		const late = async () => ({ addresses: [PRIVATE] });
		const nobody = [gives(), gives("nonsense"), () => null, () => undefined, () => ({}), () => ({ route: {} }), late, fails];
		for (const answer of nobody) {
			expect(chosen(PRIVATE, answer), String(answer)).toEqual([HOST]);
			expect(chosen(PUBLIC, answer), String(answer)).toEqual([PUBLIC, HOST]);
		}
	});
});

describe("servers that have to be looked up, for a client outside", () => {
	const APP = "app.k8s.example.com.";
	/** A delegation with one server at `listed` and one, `second`, without an address in our zones. */
	const site = ({ listed, second, org = "", host = "ns1 A 10.0.20.60" }) =>
		createSite({
			zones: [
				{ name: "corp.example.net.", kind: "stub", to: [STUB] },
				{ name: "example.com.", kind: "hosted", records: [...(listed ? ["k8s NS ns1.k8s.example.com.", `ns1.k8s A ${listed}`] : []), `k8s NS ${second}`] }
			],
			tree: publicDns({
				org,
				more: {
					"corp.example.net.": { at: STUB, zone: host },
					"k8s.example.com.": { at: [PUBLIC, PRIVATE, "10.0.20.60", "203.0.113.58", "2001:db8::60"], zone: "app A 203.0.113.90" }
				}
			})
		});
	const LOOKUP = [`${ROOT} org. A`, `${ORG} example.org. A`, `${ORG} ns.example.org. A`];

	it("doesn't go to a looked-up private one while the public one is silent", async () => {
		const mixed = site({ listed: PUBLIC, second: "ns1.corp.example.net." });
		mixed.exchange.silent(PUBLIC);
		expect(got(await mixed.question(APP, { client: "outside" }))).toBe("timeout");
		expect([to(mixed, STUB)[0], to(mixed, "10.0.20.60")]).toEqual([`${STUB} ns1.corp.example.net. A`, []]);
	});

	it("asks the public one that is looked up, and never the private one that is listed", async () => {
		const mixed = site({ listed: PRIVATE, second: "ns.example.org.", org: "ns.example.org. A 203.0.113.58" });
		expect(got(await mixed.question(APP, { client: "outside" }))).toEqual(["203.0.113.90"]);
		expect(asked(mixed)).toEqual([...LOOKUP, `203.0.113.58 ${APP} A`]);
	});

	it("doesn't ask the private one when the other couldn't be looked up", async () => {
		const mixed = site({ listed: PRIVATE, second: "ns.example.org.", org: "ns.example.org. A 203.0.113.58" });
		mixed.exchange.silent(ORG);
		expect(got(await mixed.question(APP, { client: "outside" }))).toBe("timeout");
		expect(to(mixed, PRIVATE)).toEqual([]);
	});

	it("doesn't ask the private one when the engine can't say where the other is", async () => {
		const mixed = site({ listed: PRIVATE, second: "ns.example.org." });
		const address = (host, from) => {
			if (host === "ns.example.org.") throw new Error("not now");
			return mixed.engine.address(false, host, from);
		};
		expect(got(await mixed.question(APP, { client: "outside", address }))).toBe("address");
		expect(asked(mixed)).toEqual([]);
	});

	it("asks no private one when a name server had to be looked up, also when it has no address or a private one", async () => {
		const none = site({ listed: PRIVATE, second: "ns.example.org." });
		expect(got(await none.question(APP, { client: "outside" }))).toBe("address");
		expect(to(none, PRIVATE)).toEqual([]);
		const found = site({ second: "ns1.corp.example.net." });
		expect(got(await found.question(APP, { client: "outside" }))).toBe("address");
		expect(asked(found)).toEqual([`${STUB} ns1.corp.example.net. A`, `${STUB} ns1.corp.example.net. AAAA`]);
	});

	it("asks the public IPv6 address of a name server whose IPv4 address is private", async () => {
		const found = site({ second: "ns1.corp.example.net.", host: "ns1 A 10.0.20.60\nns1 AAAA 2001:db8::60" });
		expect(got(await found.question(APP, { client: "outside" }))).toEqual(["203.0.113.90"]);
		expect(asked(found)).toEqual([`${STUB} ns1.corp.example.net. A`, `${STUB} ns1.corp.example.net. AAAA`, `2001:db8::60 ${APP} A`]);
	});

	it("asks the private ones when our own zones know them all, and looks none of them up", async () => {
		const known = site({ listed: PRIVATE, second: "ns.example.org." });
		const address = (host, from) => (host === "ns.example.org." ? { addresses: ["10.0.20.60"] } : known.engine.address(false, host, from));
		expect(got(await known.question(APP, { client: "outside", address }))).toEqual(["203.0.113.90"]);
		expect([to(known, PRIVATE).length + to(known, "10.0.20.60").length, asked(known).length]).toEqual([1, 1]);
	});

	it("asks nobody when the other's name lies in the zone and has no address", async () => {
		const own = site({ listed: PRIVATE, second: "ns2.k8s.example.com." });
		expect(got(await own.question(APP, { client: "outside" }))).toBe("address");
		expect(asked(own)).toEqual([]);
	});
});

describe("a zone below the route whose name server lies in that zone", () => {
	const stub = [{ name: "corp.example.net.", kind: "stub", to: [STUB] }];

	it("is reached at the address the stub zone's server sends along, and the way there is kept", async () => {
		const site = createSite({
			zones: stub,
			tree: publicDns({
				more: {
					"corp.example.net.": { at: STUB, zone: "sub NS ns1.sub.corp.example.net.\nns1.sub A 10.0.20.54" },
					"sub.corp.example.net.": { at: "10.0.20.54", zone: "www A 10.0.30.7\nftp A 10.0.30.8" }
				}
			})
		});
		expect(got(await site.question("www.sub.corp.example.net."))).toEqual(["10.0.30.7"]);
		expect(asked(site)).toEqual([`${STUB} sub.corp.example.net. A`, "10.0.20.54 www.sub.corp.example.net. A"]);
		expect(kept(site)).toEqual(["inside cut sub.corp.example.net. route#stub#corp.example.net.#10.0.20.53"]);
		expect(got(await site.question("ftp.sub.corp.example.net."))).toEqual(["10.0.30.8"]);
		expect(since(site, 2)).toEqual(["10.0.20.54 ftp.sub.corp.example.net. A"]);
	});

	it("is reached from outside too, below a route whose servers are all known and private", async () => {
		const site = createSite({
			zones: [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", `ns1.k8s A ${PRIVATE}`] }],
			tree: publicDns({
				more: {
					"k8s.example.com.": { at: PRIVATE, zone: "dev NS ns1.dev.k8s.example.com.\nns1.dev A 10.0.20.62" },
					"dev.k8s.example.com.": { at: "10.0.20.62", zone: "app A 203.0.113.90" }
				}
			})
		});
		expect(got(await site.question("app.dev.k8s.example.com.", { client: "outside" }))).toEqual(["203.0.113.90"]);
		expect(asked(site)).toEqual([`${PRIVATE} dev.k8s.example.com. A`, "10.0.20.62 app.dev.k8s.example.com. A"]);
	});

	it("ends when no address came along, and asks nobody but the zone's server", async () => {
		const site = createSite({ zones: stub });
		serve(site, STUB, () => ({ aa: false, authorities: [ns("sub.corp.example.net.", "ns1.sub.corp.example.net.")] }));
		expect(got(await site.question("www.sub.corp.example.net."))).toBe("address");
		expect(asked(site).filter((line) => !line.startsWith(`${STUB} `))).toEqual([]);
	});

	it("is reached below a delegation whose own server was found over another route", async () => {
		const site = createSite({
			zones: [...stub, { name: "example.com.", kind: "hosted", records: ["k8s NS ns1.corp.example.net."] }],
			tree: publicDns({
				more: {
					"corp.example.net.": { at: STUB, zone: "ns1 A 10.0.20.60" },
					"k8s.example.com.": { at: "10.0.20.60", zone: "dev NS ns1.dev.k8s.example.com.\nns1.dev A 10.0.20.62" },
					"dev.k8s.example.com.": { at: "10.0.20.62", zone: "app A 10.0.30.7" }
				}
			})
		});
		expect(got(await site.question("app.dev.k8s.example.com."))).toEqual(["10.0.30.7"]);
		expect(asked(site)).toEqual([
			`${STUB} ns1.corp.example.net. A`,
			"10.0.20.60 dev.k8s.example.com. A",
			"10.0.20.62 app.dev.k8s.example.com. A"
		]);
	});
});

describe("what the other privacy rows leave open", () => {
	it("P19: a referral that the inside got from the private server of a mixed route is nowhere for the outside", async () => {
		const site = createSite({
			zones: [
				{
					name: "example.com.",
					kind: "hosted",
					records: ["k8s NS ns1.k8s.example.com.", "k8s NS ns2.k8s.example.com.", `ns1.k8s A ${PUBLIC}`, `ns2.k8s A ${PRIVATE}`]
				}
			]
		});
		const APP = "app.dev.k8s.example.com.";
		serve(site, PUBLIC, () => ({ rcode: 5, aa: false }));
		serve(site, PRIVATE, () => ({
			aa: false,
			authorities: [ns("dev.k8s.example.com.", "ns.dev.k8s.example.com.")],
			additionals: [a("ns.dev.k8s.example.com.", "10.0.20.54")]
		}));
		serve(site, "10.0.20.54", (name) => ({ answers: [a(name, "10.0.30.9")] }));
		expect(got(await site.question(APP))).toEqual(["10.0.30.9"]);
		const inside = kept(site);
		expect(inside.map((line) => line.split(" ").slice(0, 3).join(" "))).toEqual(["inside cut dev.k8s.example.com."]);
		serve(site, PUBLIC, (name) => (name === APP ? { answers: [a(name, "203.0.113.80")] } : {}));
		const before = asked(site).length;
		expect(got(await site.question(APP, { client: "outside" }))).toEqual(["203.0.113.80"]);
		expect(since(site, before)).toEqual([`${PUBLIC} dev.k8s.example.com. A`, `${PUBLIC} ${APP} A`]);
		expect(kept(site)).toEqual(inside);
	});

	it("P22: a CNAME into a hidden zone leaves only the public way to it", async () => {
		const site = createSite({
			zones: [
				{ name: "home.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.10.20"] },
				{ name: "stub.example.net.", kind: "stub", to: ["203.0.113.54"] }
			],
			tree: publicDns({
				org: "x.example.org. CNAME nas.home.com.",
				more: { "stub.example.net.": { at: "203.0.113.54", zone: "x CNAME nas.home.com." } }
			})
		});
		for (const name of ["x.stub.example.net.", "x.example.org."]) {
			await site.question(name);
			expect(got(await site.question(name, { client: "outside" })), name).toBe("address");
		}
		expect(kept(site)).toEqual(["inside cut org. public", "outside cut org. public"]);
	});

	it("asks nobody for a name server whose own zone failed to load", async () => {
		const site = createSite({
			zones: [
				{ name: "home.net.", kind: "hosted", failed: true, records: ["ns1 A 10.0.20.60"] },
				{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.home.net."] }
			]
		});
		expect(got(await site.question("app.k8s.example.com."))).toBe("address");
		expect(asked(site)).toEqual([]);
	});

	it("gives the origin none for a walk apart, and the true one for any other", async () => {
		const site = createSite({ tree: publicDns({ org: "www.example.org. A 203.0.113.80" }) });
		const find = async (apart) => {
			const run = site.walk.run({ lan: true, address: () => null }, (call) =>
				site.walk.find(call, { name: "www.example.org.", type: types.A, apart })
			);
			return (await settle(site, run)).value?.origin;
		};
		expect([await find(true), await find(false)]).toEqual(["none", "public"]);
	});

	it("keeps apart, in one call, the lookup of a host over a route and that of the same host in public", async () => {
		const HOST = "h.example.net.";
		const over = { kind: "stub", id: "over", zone: "example.net.", to: [STUB] };
		const route = {
			kind: "delegation",
			id: "k8s",
			zone: "k8s.example.com.",
			servers: [HOST, "g.other.org."].map((name) => ({ name, addresses: [] }))
		};
		const site = createSite({
			tree: publicDns({
				net: `${HOST} A 203.0.113.66`,
				org: `other.org. NS ${HOST}`,
				more: {
					"other.org.": { at: "203.0.113.66", zone: "g A 203.0.113.67" },
					"k8s.example.com.": { at: "203.0.113.67", zone: "app A 203.0.113.90" }
				}
			})
		});
		// The route's own name for the host is still being looked up, at a silent server, when the public DNS names the same host.
		site.exchange.silent(STUB);
		const address = (host, from) => (host === HOST && from?.kind === "delegation" ? { route: over } : null);
		expect(got(await site.question("app.k8s.example.com.", { route, address }))).toEqual(["203.0.113.90"]);
		expect([to(site, STUB)[0], to(site, NET).at(-1), to(site, "203.0.113.66")]).toEqual([
			`${STUB} ${HOST} A`,
			`${NET} ${HOST} A`,
			["203.0.113.66 g.other.org. A"]
		]);
	});
});
