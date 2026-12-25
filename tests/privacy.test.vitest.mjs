/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/privacy.test.vitest.mjs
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
 * @fileoverview The privacy rows of design 8.3 and 8.4, by their numbers there: what goes out, what is kept on which side and what the
 * client gets. Every row runs three times: as built, with the two sides of the memory joined and with the origin rule off. What
 * leaves for a client outside is held in all three; where a joined memory or a public origin changes what is asked or kept, the
 * row says so, and otherwise what is kept is held as built. A row that lists no difference holds with either of those walls down.
 */

import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { a, nsec, ns, record } from "./helpers/referrals.mjs";
import { respond, qname } from "./helpers/walking.mjs";
import { settle } from "./helpers/asking.mjs";
import { asked, createSite, got, holding, kept, OURS, publicDns, since, types } from "./helpers/zones.mjs";
import { RUNS, takeDown } from "./helpers/walls.mjs";

vi.mock("../src/lib/origin.mjs", async (importOriginal) => {
	const { originWall } = await import("./helpers/walls.mjs");
	return originWall(await importOriginal());
});

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const ORG = "198.51.100.3";
const COM = "198.51.100.4";
const STUB = "10.0.20.53";

/** A server that says what `reply` gives for a name, in small letters. */
function serve(site, address, reply) {
	const answer = (query) => respond(query, reply(qname(query)));
	site.exchange.udp.answer(address, answer);
	site.exchange.tcp.answer(address, answer);
}
const cname = (name, target) => record(name, types.CNAME, { target });
const soa = (zone) => record(zone, types.SOA, { mname: `ns.${zone}`, rname: `hostmaster.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 });

afterAll(() => takeDown(null));

describe.each(RUNS)("%s", (_, wall) => {
	beforeEach(() => takeDown(wall));
	const built = wall === null;
	const joined = wall === "sides";
	/** What one question sent. */
	const sends = async (site, name, more) => {
		const before = asked(site).length;
		const out = await site.question(name, more);
		return { out: got(out), sent: since(site, before), value: out.value };
	};

	/** Design 8.5: a delegation in a visible zone whose name server lies in a stub zone that is hidden outside. */
	const k8s = (more = {}) =>
		createSite({
			zones: [
				{ name: "lan.example.com.", kind: "hosted", hidden: true, records: ["ns1 A 10.0.10.53", "nas A 10.0.10.20"] },
				{ name: "corp.example.net.", kind: "stub", hidden: true, to: [STUB] },
				{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.corp.example.net."] }
			],
			tree: publicDns({
				more: {
					"corp.example.net.": { at: STUB, zone: "ns1 A 10.0.20.60" },
					"k8s.example.com.": { at: "10.0.20.60", zone: "app A 10.0.30.7" },
					...more.tree
				},
				...more.dns
			})
		});
	const INSIDE_K8S = [`${STUB} ns1.corp.example.net. A`, "10.0.20.60 app.k8s.example.com. A"];

	it("P1: answers inside, keeps nothing, and asks nobody for the client outside", async () => {
		const site = k8s();
		expect(await sends(site, "app.k8s.example.com.")).toMatchObject({ out: ["10.0.30.7"], sent: INSIDE_K8S });
		expect(await sends(site, "app.k8s.example.com.", { client: "outside" })).toMatchObject({ out: "address", sent: [] });
		if (built) expect([kept(site), holding(site, "10.0.")]).toEqual([[], []]);
	});

	it("P1: outside first, and both at once, share nothing", async () => {
		const first = k8s();
		expect(await sends(first, "app.k8s.example.com.", { client: "outside" })).toMatchObject({ out: "address", sent: [] });
		expect(await sends(first, "app.k8s.example.com.")).toMatchObject({ out: ["10.0.30.7"], sent: INSIDE_K8S });
		const site = k8s();
		const run = (client) =>
			site.resolve({ name: "app.k8s.example.com.", type: types.A, class: 1 }, site.optionsFor(client, "app.k8s.example.com."));
		const out = await settle(site, Promise.allSettled([run("inside"), run("outside")]));
		const [inside, outside] = out.value;
		expect([got({ value: inside.value }), outside.reason.code]).toEqual([["10.0.30.7"], "address"]);
		expect(asked(site)).toEqual(INSIDE_K8S);
		if (built) expect(kept(site)).toEqual([]);
	});

	it("P2 and P32: keeps what a private server referred to under the route, on the inside, and gives the outside none of it", async () => {
		const zones = [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "ns1.k8s A 10.0.20.60"] }];
		const site = createSite({ zones, tree: publicDns({ more: { "dev.k8s.example.com.": { at: "10.0.20.54", zone: "app A 10.0.30.8" } } }) });
		serve(site, "10.0.20.60", () => ({
			aa: false,
			authorities: [ns("dev.k8s.example.com.", "ns2.dev.k8s.example.com.")],
			additionals: [a("ns2.dev.k8s.example.com.", "10.0.20.54")]
		}));
		const WAY = ["10.0.20.60 dev.k8s.example.com. A", "10.0.20.54 app.dev.k8s.example.com. A"];
		const ORIGIN = "route#cut#k8s.example.com.#ns1.k8s.example.com.=10.0.20.60";
		expect(await sends(site, "app.dev.k8s.example.com.")).toMatchObject({ out: ["10.0.30.8"], sent: WAY });
		if (built) expect(kept(site)).toEqual([`inside cut dev.k8s.example.com. ${ORIGIN}`]);
		// The same route outside: it asks the route's own server again and takes nothing from the inside. With the origin rule off the
		// glue counts as named by a public server, and such a server names no private address: stricter than as built.
		expect(await sends(site, "app.dev.k8s.example.com.", { client: "outside" })).toMatchObject(
			wall === "origin" ? { out: "address", sent: [WAY[0]] } : { out: ["10.0.30.8"], sent: joined ? [WAY[1]] : WAY }
		);
		if (built) expect(kept(site)).toEqual([`inside cut dev.k8s.example.com. ${ORIGIN}`, `outside cut dev.k8s.example.com. ${ORIGIN}`]);
	});

	it("P3: a public address below a private server is asked, and what it says is kept under no origin", async () => {
		const site = k8s({
			dns: { org: "ns.example.org. A 203.0.113.7" },
			tree: { "dev.k8s.example.com.": { at: "203.0.113.7", zone: "app A 203.0.113.90" } }
		});
		serve(site, "10.0.20.60", () => ({ aa: false, authorities: [ns("dev.k8s.example.com.", "ns.example.org.")] }));
		expect(await sends(site, "app.dev.k8s.example.com.")).toMatchObject({
			out: ["203.0.113.90"],
			sent: [
				`${STUB} ns1.corp.example.net. A`,
				"10.0.20.60 dev.k8s.example.com. A",
				`${ROOT} org. A`,
				`${ORG} example.org. A`,
				`${ORG} ns.example.org. A`,
				"203.0.113.7 app.dev.k8s.example.com. A"
			]
		});
		expect(await sends(site, "app.dev.k8s.example.com.", { client: "outside" })).toMatchObject({ out: "address", sent: [] });
		if (built) expect(kept(site)).toEqual([]);
	});

	/** A public zone on one of our hosts that is hidden outside. */
	const onOurs = (ours = "ns1.home.com.", second = "") =>
		createSite({
			zones: [{ name: "home.com.", kind: "hosted", hidden: true, records: ["ns1 A 10.0.10.53"] }],
			tree: publicDns({
				org: `example.org. NS ${ours}${second}`,
				more: { "example.org.": { at: ["10.0.10.53", "203.0.113.20"], zone: "www A 203.0.113.81" } }
			})
		});
	const DOWN = [`${ROOT} org. A`, `${ORG} example.org. A`];

	it("P4: never looks up the name of our hidden host for a client outside", async () => {
		const site = onOurs();
		expect(await sends(site, "www.example.org.")).toMatchObject({ out: ["203.0.113.81"], sent: [...DOWN, "10.0.10.53 www.example.org. A"] });
		if (built) expect(kept(site)).toEqual(["inside cut example.org. public", "inside cut org. public"]);
		expect(await sends(site, "www.example.org.", { client: "outside" })).toMatchObject({
			out: "address",
			// The names above the hidden zone are public ones.
			sent: joined ? [`${ROOT} com. A`] : [...DOWN, `${ROOT} com. A`]
		});
		if (built) {
			expect(kept(site).filter((line) => line.startsWith("outside"))).toEqual([
				"outside cut com. public",
				"outside cut example.org. public",
				"outside cut org. public"
			]);
			expect(holding(site, "ns1.home.com.").filter((entry) => entry.side === "outside" && entry.kind === "address")).toEqual([]);
		}
	});

	it("P4: with a second, public name server only that one is asked", async () => {
		const site = onOurs("ns1.home.com.", "\nexample.org. NS ns2.example.org.\nns2.example.org. A 203.0.113.20");
		expect(await sends(site, "www.example.org.", { client: "outside" })).toMatchObject({
			out: ["203.0.113.81"],
			sent: [...DOWN, "203.0.113.20 www.example.org. A"]
		});
	});

	it("P5: a private server that is silent for the inside leaves no health, and the outside fails at once", async () => {
		const site = k8s();
		site.exchange.silent("10.0.20.60");
		const inside = await sends(site, "app.k8s.example.com.");
		expect([inside.out, [...new Set(inside.sent)]]).toEqual(["timeout", INSIDE_K8S]);
		expect(await sends(site, "app.k8s.example.com.", { client: "outside" })).toMatchObject({ out: "address", sent: [] });
		if (built) expect([kept(site), holding(site, "10.0.20.60")]).toEqual([[], []]);
	});

	/** A public zone with glue, whose name server `address` can be asked about. */
	const glued = () =>
		createSite({
			tree: publicDns({
				com: "example.com. NS ns1.home.example.com.\nns1.home.example.com. A 203.0.113.30",
				more: { "example.com.": { at: ["203.0.113.30", "10.0.10.53"], zone: "www A 203.0.113.80\nftp A 203.0.113.81\nssh A 203.0.113.82" } }
			})
		});
	const says = (host, value) => (asked) => (asked === host ? value : null);

	it("P6: asks address before glue that the memory holds, and takes what it says", async () => {
		const site = glued();
		expect(await sends(site, "www.example.com.")).toMatchObject({
			out: ["203.0.113.80"],
			sent: [`${ROOT} com. A`, `${COM} example.com. A`, "203.0.113.30 www.example.com. A"]
		});
		if (built) expect(kept(site)).toEqual(["inside cut com. public", "inside cut example.com. public"]);
		const address = says("ns1.home.example.com.", { addresses: ["10.0.10.53"] });
		expect(await sends(site, "ftp.example.com.", { address })).toMatchObject({ out: ["203.0.113.81"], sent: ["10.0.10.53 ftp.example.com. A"] });
		const none = says("ns1.home.example.com.", { addresses: [] });
		expect(await sends(site, "ssh.example.com.", { address: none })).toMatchObject({ out: "address", sent: [] });
	});

	it("P7: skips a cut for the view whose address isn't null for it, without deleting it", async () => {
		const site = glued();
		await site.question("www.example.com.");
		const address = says("a.nic.com.", { addresses: [COM] });
		expect(await sends(site, "ftp.example.com.", { address })).toMatchObject({
			out: ["203.0.113.81"],
			sent: [`${COM} example.com. A`, "203.0.113.30 ftp.example.com. A"]
		});
		expect(await sends(site, "ssh.example.com.")).toMatchObject({ out: ["203.0.113.82"], sent: ["203.0.113.30 ssh.example.com. A"] });
		if (built) expect(kept(site)).toEqual(["inside cut com. public", "inside cut example.com. public"]);
	});

	/** A stub zone that is visible, with a CNAME to a public name. */
	const chained = () =>
		createSite({
			zones: [{ name: "corp.example.net.", kind: "stub", to: [STUB] }],
			tree: publicDns({ org: "www.example.org. A 203.0.113.80", more: { "corp.example.net.": { at: STUB, zone: "x CNAME www.example.org." } } })
		});

	it("P10: a CNAME from a route to a public name is answered, and nothing is kept about the public servers", async () => {
		const site = chained();
		expect(await sends(site, "x.corp.example.net.")).toMatchObject({
			out: ["203.0.113.80"],
			sent: [`${STUB} x.corp.example.net. A`, `${ROOT} org. A`, `${ORG} example.org. A`, `${ORG} www.example.org. A`]
		});
		expect([kept(site), holding(site, "198.51.100."), holding(site, "203.0.113.")]).toEqual([[], [], []]);
	});

	it("P10: [] for a name server asks nobody", async () => {
		const site = k8s();
		const address = says("ns1.corp.example.net.", { addresses: [] });
		expect(await sends(site, "app.k8s.example.com.", { address })).toMatchObject({ out: "address", sent: [] });
		expect(kept(site)).toEqual([]);
	});

	it("P11b: doesn't follow a public name server to a private address, for either side", async () => {
		const site = createSite({
			zones: [{ name: "example.com.", kind: "hosted", records: ["pub NS ns.example.org."] }],
			tree: publicDns({ org: "ns.example.org. A 10.0.30.5" })
		});
		const WAY = [
			`${ROOT} org. A`,
			`${ORG} example.org. A`,
			`${ORG} ns.example.org. A`,
			`${ROOT} org. A`,
			`${ORG} example.org. A`,
			`${ORG} ns.example.org. AAAA`
		];
		expect(await sends(site, "app.pub.example.com.")).toMatchObject({ out: "address", sent: WAY });
		// "No AAAA" is what stays of the lookup, under the route; with the sides joined the outside reads it and doesn't ask again.
		expect(await sends(site, "app.pub.example.com.", { client: "outside" })).toMatchObject({
			out: "address",
			sent: joined ? WAY.slice(0, 3) : WAY
		});
		const none = (side) => `${side} address ns.example.org. 6 route#cut#pub.example.com.#ns.example.org.=`;
		expect(kept(site)).toEqual(joined ? [none("inside")] : [none("inside"), none("outside")]);
		expect(site.ranges.status().refused).toBe(2);
	});

	it("P11d: a route's public server can't name a private address, whatever the list says", async () => {
		const zones = [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "ns1.k8s A 203.0.113.53"] }];
		for (const client of ["inside", "outside"]) {
			const site = createSite({ zones, list: ["0.0.0.0/0"] });
			serve(site, "203.0.113.53", () => ({
				aa: false,
				authorities: [ns("sub.k8s.example.com.", "ns.sub.k8s.example.com.")],
				additionals: [a("ns.sub.k8s.example.com.", "10.0.30.5")]
			}));
			const out = await sends(site, "www.sub.k8s.example.com.", { client });
			expect([out.out, out.sent.filter((line) => line.startsWith("10.0.30.5"))], client).toEqual(["address", []]);
			if (built) expect(out.sent, client).toEqual(["203.0.113.53 sub.k8s.example.com. A"]);
		}
	});

	it("P11e and P19: from outside only the public server of a route is asked, whatever state the list is in", async () => {
		for (const [list, warning] of [
			[undefined, "missing"],
			[[], "empty"],
			[["nonsense"], "entries"],
			[["0.0.0.0/0"], null]
		]) {
			for (const kind of ["forward", "stub"]) {
				const site = createSite({
					zones: [{ name: "mixed.example.net.", kind, to: ["203.0.113.53", STUB] }],
					list: list === undefined ? null : list,
					tree: publicDns({ more: { "mixed.example.net.": { at: ["203.0.113.53", STUB], zone: "www A 203.0.113.80" } } })
				});
				for (let i = 0; i < 3; i++) {
					expect(await sends(site, "www.mixed.example.net.", { client: "outside" }), `${kind} ${warning}`).toMatchObject({
						out: ["203.0.113.80"],
						sent: ["203.0.113.53 www.mixed.example.net. A"]
					});
				}
				expect(site.ranges.status().warning).toBe(warning);
				if (built) expect(kept(site)).toEqual([]);
			}
		}
	});

	/** A chain of name servers that reaches a private address through one of our hidden hosts. */
	const through = (deeper) => {
		const site = createSite({
			zones: [{ name: "home.com.", kind: "hosted", hidden: true, records: ["ns1 A 10.0.10.53"] }],
			tree: publicDns({
				net: deeper ? "provider.net. NS ns.other.net.\nother.net. NS ns1.home.com." : "provider.net. NS ns1.home.com.",
				org: "example.org. NS ns.provider.net.",
				more: {
					...(deeper ? { "other.net.": { at: "10.0.10.53", zone: "ns A 10.0.30.7" } } : {}),
					"provider.net.": { at: deeper ? "10.0.30.7" : "10.0.10.53", zone: "ns A 10.0.30.9" },
					"example.org.": { at: "10.0.30.9", zone: "deeper NS ns.deeper.example.org.\nns.deeper A 10.0.30.10" },
					"deeper.example.org.": { at: "10.0.30.10", zone: "www A 10.0.30.80" }
				}
			})
		});
		return site;
	};
	const LAST = ["10.0.30.9 deeper.example.org. A", "10.0.30.10 www.deeper.example.org. A"];

	for (const [row, deeper, way, outsideWay] of [
		[
			"P16",
			false,
			[`${ROOT} org. A`, `${ORG} example.org. A`, `${ROOT} net. A`, `${NET} provider.net. A`, "10.0.10.53 ns.provider.net. A", ...LAST],
			[`${ROOT} org. A`, `${ORG} example.org. A`, `${ROOT} net. A`, `${NET} provider.net. A`, `${ROOT} com. A`]
		],
		[
			"P16b",
			true,
			[
				`${ROOT} org. A`,
				`${ORG} example.org. A`,
				`${ROOT} net. A`,
				`${NET} provider.net. A`,
				`${NET} other.net. A`,
				"10.0.10.53 ns.other.net. A",
				"10.0.30.7 ns.provider.net. A",
				...LAST
			],
			[`${ROOT} org. A`, `${ORG} example.org. A`, `${ROOT} net. A`, `${NET} provider.net. A`, `${NET} other.net. A`, `${ROOT} com. A`]
		]
	]) {
		it(`${row}: what a server said whose address came through our own zone is nowhere for the outside`, async () => {
			const site = through(deeper);
			expect(await sends(site, "www.deeper.example.org.")).toMatchObject({ out: ["10.0.30.80"], sent: way });
			if (built) expect([holding(site, "deeper.example.org."), holding(site, "10.0.30.")]).toEqual([[], []]);
			expect(await sends(site, "www.deeper.example.org.", { client: "outside" })).toMatchObject({
				out: "address",
				sent: joined ? [`${ROOT} com. A`] : outsideWay
			});
		});
	}

	it("P18: keeps no failure made of a private and a public server", async () => {
		const site = onOurs("ns1.home.com.", "\nexample.org. NS ns2.example.org.\nns2.example.org. A 203.0.113.20");
		site.exchange.silent("10.0.10.53");
		site.exchange.silent("203.0.113.20");
		expect((await sends(site, "www.example.org.")).out).toBe("timeout");
		if (built) expect(kept(site).filter((line) => line.includes(" failed "))).toEqual([]);
	});

	it("P18: what fails outside isn't noticed inside", async () => {
		const site = onOurs("ns1.home.com.", "\nexample.org. NS ns2.example.org.\nns2.example.org. A 203.0.113.20");
		site.exchange.silent("203.0.113.20");
		const outside = await sends(site, "www.example.org.", { client: "outside" });
		expect([outside.out, outside.sent.filter((line) => line.startsWith("10."))]).toEqual(["timeout", []]);
		const inside = await sends(site, "www.example.org.");
		expect([inside.out, inside.sent.at(-1)]).toEqual([["203.0.113.81"], "10.0.10.53 www.example.org. A"]);
	});

	it("P21: a client outside asks for a name in a private zone: nobody is asked, whatever the type", async () => {
		const site = createSite({ zones: [{ name: "lan.example.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.10.20"] }] });
		for (const type of ["A", "TXT", "ANY", "DS"]) {
			expect(await sends(site, "nas.lan.example.com.", { client: "outside", type }), type).toMatchObject({ out: "address", sent: [] });
		}
		expect([site.where.status().rules.hidden, kept(site)]).toEqual([4, []]);
	});

	const HIDDEN = { name: "home.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.10.20"] };
	const WAYS = [
		["a forward zone", { name: "fwd.example.net.", kind: "forward", to: ["203.0.113.53"] }, "x.fwd.example.net.", ["203.0.113.53 x.fwd.example.net. A"]],
		["a stub zone", { name: "stub.example.net.", kind: "stub", to: ["203.0.113.54"] }, "x.stub.example.net.", ["203.0.113.54 x.stub.example.net. A"]],
		["a delegation", null, "x.k8s.example.com.", ["203.0.113.55 x.k8s.example.com. A"]],
		[
			"a DNAME",
			{ name: "d.example.net.", kind: "stub", to: ["203.0.113.56"] },
			"nas.sub.d.example.net.",
			["203.0.113.56 sub.d.example.net. A", "203.0.113.56 nas.sub.d.example.net. A"]
		],
		["the public DNS", null, "x.example.org.", [`${ROOT} org. A`, `${ORG} example.org. A`, `${ORG} x.example.org. A`]]
	];

	for (const [from, zone, name, way] of WAYS) {
		it(`P22: a CNAME into a hidden zone from ${from}: the target is asked of nobody`, async () => {
			const site = createSite({
				zones: [
					HIDDEN,
					...(zone === null ? [] : [zone]),
					{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "ns1.k8s A 203.0.113.55"] }
				],
				tree: publicDns({
					org: "x.example.org. CNAME nas.home.com.",
					more: {
						"fwd.example.net.": { at: "203.0.113.53", zone: "x CNAME nas.home.com." },
						"stub.example.net.": { at: "203.0.113.54", zone: "x CNAME nas.home.com." },
						"k8s.example.com.": { at: "203.0.113.55", zone: "x CNAME nas.home.com." },
						"d.example.net.": { at: "203.0.113.56", zone: "sub DNAME home.com." }
					}
				})
			});
			expect(await sends(site, name, { client: "outside" })).toMatchObject({ out: "address", sent: way });
			const inside = await site.question(name);
			expect([inside.value?.next, asked(site).filter((line) => line.includes(" nas.home.com."))]).toEqual(["nas.home.com.", []]);
		});
	}

	it("P24: a client outside finds nothing quicker for what somebody inside has visited", async () => {
		const tree = () =>
			publicDns({
				net: "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.5",
				more: { "example.net.": { at: "203.0.113.5", zone: "www A 203.0.113.80" } }
			});
		const WAY = [`${ROOT} net. A`, `${NET} example.net. A`, "203.0.113.5 www.example.net. A"];
		const site = createSite({ tree: tree() });
		expect(await sends(site, "www.example.net.")).toMatchObject({ out: ["203.0.113.80"], sent: WAY });
		expect(await sends(site, "www.example.net.", { client: "outside" })).toMatchObject({ out: ["203.0.113.80"], sent: joined ? [WAY[2]] : WAY });
	});

	it("P25: every rejection by a rule is address, with no address, rule or reason in it", async () => {
		const site = createSite({
			zones: [
				{ name: "lan.example.com.", kind: "hosted", hidden: true, records: [] },
				{ name: "none.example.net.", kind: "stub", to: ["224.0.0.1"] }
			]
		});
		for (const [name, client] of [
			["nas.lan.example.com.", "outside"],
			["x.none.example.net.", "inside"],
			["x.none.example.net.", "outside"]
		]) {
			const { error } = await site.question(name, { client });
			expect([error.code, error.message, error.reason, "extended" in error], `${name} ${client}`).toEqual([
				"address",
				`resolver: ${name} A could not be answered (address)`,
				undefined,
				false
			]);
		}
		expect(asked(site)).toEqual([]);
	});

	it("P27: reads nothing of a route whose servers have changed", async () => {
		const zones = [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", "ns1.k8s A 203.0.113.55"] }];
		const site = createSite({
			zones,
			tree: publicDns({ more: { "sub.k8s.example.com.": { at: "203.0.113.58", zone: "www A 203.0.113.90\nftp A 203.0.113.91\nssh A 203.0.113.92" } } })
		});
		const refer = () => ({
			aa: false,
			authorities: [ns("sub.k8s.example.com.", "ns.sub.k8s.example.com.")],
			additionals: [a("ns.sub.k8s.example.com.", "203.0.113.58")]
		});
		serve(site, "203.0.113.55", refer);
		serve(site, "203.0.113.59", refer);
		expect((await sends(site, "www.sub.k8s.example.com.")).sent).toEqual([
			"203.0.113.55 sub.k8s.example.com. A",
			"203.0.113.58 www.sub.k8s.example.com. A"
		]);
		// With the origin rule off the route's referral isn't kept, so it is asked for again.
		expect((await sends(site, "ftp.sub.k8s.example.com.")).sent).toEqual([
			...(wall === "origin" ? ["203.0.113.55 sub.k8s.example.com. A"] : []),
			"203.0.113.58 ftp.sub.k8s.example.com. A"
		]);
		const route = {
			kind: "delegation",
			id: "cut#k8s.example.com.#ns1.k8s.example.com.=203.0.113.59",
			zone: "k8s.example.com.",
			servers: [{ name: "ns1.k8s.example.com.", addresses: ["203.0.113.59"] }]
		};
		expect((await sends(site, "ssh.sub.k8s.example.com.", { route })).sent).toEqual([
			"203.0.113.59 sub.k8s.example.com. A",
			"203.0.113.58 ssh.sub.k8s.example.com. A"
		]);
	});

	it("P29: a CNAME into our reverse zone ends the chain, and a reverse name with a route is asked of it", async () => {
		const site = createSite({
			zones: [
				{ name: "10.0.10.in-addr.arpa.", kind: "hosted", records: [] },
				{ name: "rev.example.net.", kind: "stub", to: ["203.0.113.60"] }
			],
			tree: publicDns({ more: { "rev.example.net.": { at: "203.0.113.60", zone: "x CNAME 5.0-25.10.0.10.in-addr.arpa." } } })
		});
		const chain = await site.question("x.rev.example.net.");
		expect([chain.value?.next, asked(site)]).toEqual(["5.0-25.10.0.10.in-addr.arpa.", ["203.0.113.60 x.rev.example.net. A"]]);
		const forward = createSite({
			zones: [{ name: "in-addr.arpa.", kind: "forward", to: ["203.0.113.61"] }],
			tree: publicDns({
				root: "arpa. NS a.nic.arpa.\na.nic.arpa. A 198.51.100.9",
				more: {
					"arpa.": { at: "198.51.100.9", zone: "10.in-addr.arpa. TXT here" },
					"in-addr.arpa.": { at: "203.0.113.61", zone: "5.10.0.10 PTR host.example.com." }
				}
			})
		});
		const out = await forward.question("5.10.0.10.in-addr.arpa.", { type: "PTR" });
		expect([out.value?.answers.length, asked(forward)]).toEqual([1, ["203.0.113.61 5.10.0.10.in-addr.arpa. PTR"]]);
		const ds = await forward.question("10.in-addr.arpa.", { type: "DS", client: "outside", route: null });
		expect([ds.error?.code, since(forward, 1)]).toEqual([
			undefined,
			[`${ROOT} arpa. A`, "198.51.100.9 in-addr.arpa. A", "198.51.100.9 10.in-addr.arpa. DS"]
		]);
	});

	/** A hidden zone below a visible one that is a route. */
	const below = (kind) =>
		createSite({
			zones: [
				{ name: "lan.corp.example.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.10.20"] },
				...(kind === "delegation"
					? [{ name: "example.com.", kind: "hosted", records: ["corp NS ns1.corp.example.com.", "ns1.corp A 10.0.20.53"] }]
					: [{ name: "corp.example.com.", kind, to: [STUB] }])
			],
			tree: publicDns({ more: { "corp.example.com.": { at: STUB, zone: "x CNAME nas.lan.corp.example.com." } } })
		});

	for (const kind of ["forward", "stub", "delegation"]) {
		it(`P31: a hidden zone below a visible ${kind}: as the question and as a target nobody is asked for it`, async () => {
			const site = below(kind);
			for (const type of ["A", "TXT"]) {
				expect(await sends(site, "nas.lan.corp.example.com.", { client: "outside", type }), type).toMatchObject({ out: "address", sent: [] });
			}
			expect(await sends(site, "x.corp.example.com.", { client: "outside" })).toMatchObject({ out: "address", sent: [`${STUB} x.corp.example.com. A`] });
			expect((await site.question("x.corp.example.com.")).value?.next).toBe("nas.lan.corp.example.com.");
			expect(holding(site, "lan.corp.example.com.").filter((entry) => entry.side === "outside")).toEqual([]);
		});
	}

	it("P31: leaves a record of a hidden owner out of the authorities", async () => {
		const site = below("stub");
		serve(site, STUB, () => ({ rcode: 3, authorities: [soa("corp.example.com."), nsec("a.lan.corp.example.com.")] }));
		const owners = async (client) =>
			(await site.question("zzz.corp.example.com.", { client, wanted: true })).value?.authorities.map((entry) => entry.name.toLowerCase());
		expect(await owners("inside")).toEqual(["corp.example.com.", "a.lan.corp.example.com."]);
		expect(await owners("outside")).toEqual(["corp.example.com."]);
	});

	it("P31: a record of a hidden owner among the answers ends the call", async () => {
		// The `address` of this row hides one name and not the names below it, so that such a record comes with an allowed question.
		const make = () =>
			createSite({
				zones: [{ name: "d.example.net.", kind: "stub", to: ["203.0.113.56"] }],
				tree: publicDns({
					org: "www.example.org. A 203.0.113.80",
					more: { "d.example.net.": { at: "203.0.113.56", zone: "sub DNAME example.org." } }
				})
			});
		const hiding = (site, name) => (host, from) => {
			if (from?.kind !== "hidden") return site.engine.address(false, host, from);
			return host === name ? { addresses: [] } : null;
		};
		for (const [name, out] of [
			["elsewhere.example.net.", ["203.0.113.80"]],
			["sub.d.example.net.", "address"]
		]) {
			const site = make();
			const answer = await sends(site, "www.sub.d.example.net.", { client: "outside", address: hiding(site, name) });
			expect(answer.out, name).toEqual(out);
		}
	});

	it("P33: address is asked about hidden names for a client outside only", async () => {
		const site = chained();
		await site.question("x.corp.example.net.");
		expect(site.questions.filter((line) => line.endsWith(" hidden"))).toEqual([]);
		await site.question("x.corp.example.net.", { client: "outside" });
		const names = site.questions.filter((line) => line.endsWith(" hidden")).map((line) => line.split(" ")[0]);
		expect(names).toContain("x.corp.example.net.");
		expect(names).toContain("www.example.org.");
		expect(names.length).toBe(new Set(names).size);
	});

	for (const [how, state] of [
		["on", { hidden: true }],
		["on and failed", { hidden: true, failed: true }],
		["switched off", { disabled: "lan" }],
		["switched off and failed", { disabled: "lan", failed: true }]
	]) {
		it(`P34: a private zone ${how}: the same answer outside, and nobody is asked`, async () => {
			const zone = { name: "lan.example.com.", kind: "hosted", records: ["nas A 10.0.10.20"], ...state };
			const tree = () =>
				publicDns({
					com: "nas.lan.example.com. A 203.0.113.80",
					more: { "other.example.net.": { at: "203.0.113.62", zone: "x CNAME nas.lan.example.com." } }
				});
			const alone = createSite({ zones: [zone], tree: tree() });
			const behind = createSite({ zones: [zone, { name: "example.com.", kind: "forward", to: [STUB] }], tree: tree() });
			for (const site of [alone, behind]) {
				const { error } = await site.question("nas.lan.example.com.", { client: "outside" });
				expect([error?.message, asked(site)]).toEqual(["resolver: nas.lan.example.com. A could not be answered (address)", []]);
			}
			const target = createSite({ zones: [zone, { name: "other.example.net.", kind: "stub", to: ["203.0.113.62"] }], tree: tree() });
			expect(await sends(target, "x.other.example.net.", { client: "outside" })).toMatchObject({
				out: "address",
				sent: ["203.0.113.62 x.other.example.net. A"]
			});
		});
	}

	it("P13: an isolated call of either side writes nothing and counts nothing", async () => {
		const inside = ["app.k8s.example.com.", "x.corp.example.net."];
		const site = k8s();
		for (const client of ["inside", "outside"]) {
			for (const name of inside) await site.question(name, { client, isolated: true });
		}
		const ours = onOurs();
		for (const client of ["inside", "outside"]) await ours.question("www.example.org.", { client, isolated: true });
		const target = chained();
		for (const client of ["inside", "outside"]) await target.question("x.corp.example.net.", { client, isolated: true });
		for (const each of [site, ours, target]) {
			const { rules, hidden, unread } = each.where.status();
			expect([each.store.entries(), Object.values(rules).filter((count) => count > 0), hidden, unread.route]).toEqual([[], [], [], 0]);
		}
	});

	it("P12: says loop for a delegation to Digby's own address", async () => {
		const site = createSite({ zones: [{ name: "example.com.", kind: "hosted", records: ["k8s NS ns1.k8s.example.com.", `ns1.k8s A ${OURS}`] }] });
		expect(await sends(site, "app.k8s.example.com.", { client: "outside" })).toMatchObject({ out: "loop", sent: [] });
		expect(await sends(site, "app.k8s.example.com.")).toMatchObject({ out: "loop", sent: [] });
	});

	it("gives a client outside the target of a CNAME in the public DNS that is none of ours", async () => {
		const site = createSite({ tree: publicDns({ org: "x.example.org. CNAME www.example.org.\nwww.example.org. A 203.0.113.80" }) });
		serve(site, ORG, (name) => (name === "x.example.org." ? { answers: [cname(name, "www.example.org.")] } : { answers: [a(name, "203.0.113.80")] }));
		expect((await sends(site, "x.example.org.", { client: "outside" })).out).toEqual(["203.0.113.80"]);
	});
});
