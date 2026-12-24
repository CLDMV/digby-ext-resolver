/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/walk-privacy.test.vitest.mjs
 *	@Date: 2026-12-24T03:51:23-08:00 (1798113083)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T03:51:23-08:00 (1798113083)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What one lookup taught and who may see it, and the addresses nobody is sent to (design 5.5, 7.1, 8.2, 8.3).
 * The rows of P11b, P11d and P11e that need a route come with the routes.
 */

import { describe, expect, it } from "vitest";
import { answered, asked, basic, createWorld, kept, look, qname, respond, route, types } from "./helpers/walking.mjs";

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const EXAMPLE = "203.0.113.5";
const record = (name, type, data, ttl = 300) => ({ name, type, class: 1, ttl, data });
const ns = (name, target) => record(name, types.NS, { target });
const a = (name, address) => record(name, types.A, { address });
const to = (world, address) => asked(world).filter((line) => line.startsWith(`${address} `));

/** corp.example. as the public sees it: its name server's glue is what `glue` says. */
const visible = (glue, more = "") => ({
	".": { at: ROOT, zone: `corp.example. NS ns.corp.example.\n${glue.map((each) => `ns.corp.example. ${each}`).join("\n")}\n${more}` }
});
const REFUSED = ["A 10.0.40.5", "AAAA ::ffff:10.0.40.5", "AAAA 64:ff9b::a00:2805"];

describe("addresses nobody is sent to", () => {
	it("P11: follows no private address in public glue, as written or inside an IPv6 one, and counts them", async () => {
		const world = createWorld(visible(REFUSED));
		expect((await look(world, "www.corp.example.")).error?.code).toBe("address");
		expect(asked(world)).toEqual([`${ROOT} example. A`, `${ROOT} corp.example. A`]);
		expect(world.ranges.status().refused).toBe(3);
	});

	/** The visible delegation whose host has 10.0.30.5 in public DNS. */
	const delegated = () => ({
		...basic({ root: "com. NS a.nic.com.\na.nic.com. A 198.51.100.7", net: "pub.net. NS ns.example.com." }),
		"com.": { at: "198.51.100.7", zone: "example.com. NS ns1.example.com.\nns1.example.com. A 203.0.113.7" },
		"example.com.": { at: "203.0.113.7", zone: "ns A 10.0.30.5" },
		"pub.net.": { at: "10.0.30.5", zone: "www A 10.0.30.80" }
	});

	it("P11b: asks no address that public DNS gives for a private one, for either side", async () => {
		for (const lan of [true, false]) {
			const world = createWorld(delegated());
			expect((await look(world, "www.pub.net.", { lan })).error?.code, `lan ${lan}`).toBe("address");
			expect(to(world, "10.0.30.5"), `lan ${lan}`).toEqual([]);
			// The other family had no record, which may be kept; the refused one may not.
			expect(kept(world, "address").filter((entry) => entry.includes(" 4 ")), `lan ${lan}`).toEqual([]);
		}
	});

	it("P11b: asks it when address itself names it", async () => {
		const world = createWorld(delegated());
		const out = await look(world, "www.pub.net.", { address: (host) => (host === "ns.example.com." ? { addresses: ["10.0.30.5"] } : null) });
		expect(answered(out)).toEqual(["10.0.30.80"]);
		expect(asked(world)).toEqual([`${ROOT} net. A`, `${NET} pub.net. A`, "10.0.30.5 www.pub.net. A"]);
	});

	it("P11c: asks an address in this machine's own network from inside only", async () => {
		const zones = () => ({
			...basic({ net: "home.net. NS ns.home.net.\nns.home.net. A 203.0.113.195" }),
			"home.net.": { at: "203.0.113.195", zone: "www A 203.0.113.80" }
		});
		const own = [{ address: "203.0.113.200", prefix: 28 }];
		const inside = createWorld(zones(), { own });
		expect(answered(await look(inside, "www.home.net.", { lan: true }))).toEqual(["203.0.113.80"]);
		const outside = createWorld(zones(), { own });
		expect((await look(outside, "www.home.net.", { lan: false })).error?.code).toBe("address");
		expect(to(outside, "203.0.113.195")).toEqual([]);
	});

	it("P11e: refuses a private glue address whatever the list says, and goes on", async () => {
		for (const [list, warning] of [
			[undefined, "missing"],
			[[], "empty"],
			[["nonsense"], "entries"]
		]) {
			const world = createWorld({ ...visible(["A 10.0.40.5", "A 203.0.113.20"]), "corp.example.": { at: "203.0.113.20", zone: "www A 203.0.113.80" } }, { list });
			expect(answered(await look(world, "www.corp.example.")), warning).toEqual(["203.0.113.80"]);
			expect(to(world, "10.0.40.5"), warning).toEqual([]);
			expect([world.ranges.status().warning, world.ranges.status().refused], warning).toEqual([warning, 1]);
		}
	});

	it("A7: keeps nothing that a server said whose address came through one of our own entries", async () => {
		const world = createWorld({
			".": { at: ROOT, zone: "example. NS a.nic.example.\na.nic.example. A 198.51.100.2\norg. NS a.nic.org.\na.nic.org. A 198.51.100.3" },
			"example.": { at: NET, zone: "provider.example. NS ns1.lan.example.com." },
			"org.": { at: "198.51.100.3", zone: "example.org. NS ns.provider.example." },
			"provider.example.": { at: "10.0.10.53", zone: "ns A 10.0.30.9" },
			"example.org.": { at: "10.0.30.9", zone: "deeper NS ns.deeper.example.org.\nns.deeper A 10.0.30.10" },
			"deeper.example.org.": { at: "10.0.30.10", zone: "www A 10.0.30.80" }
		});
		const address = (host) => (host === "ns1.lan.example.com." ? { addresses: ["10.0.10.53"] } : null);
		const inside = await look(world, "www.deeper.example.org.", { address });
		expect(answered(inside)).toEqual(["10.0.30.80"]);
		expect(inside.value?.origin).toBe("none");
		expect(kept(world, "cut").filter((entry) => entry.startsWith("deeper."))).toEqual([]);
		expect(kept(world, "address")).toEqual([]);
		const before = asked(world).length;
		await look(world, "www.deeper.example.org.", { lan: false });
		expect(asked(world).slice(before).filter((line) => line.startsWith("10."))).toEqual([]);
	});

	it("keeps no address whose way went through a server of origin none, whatever the last server was", async () => {
		const world = createWorld({
			".": { at: ROOT, zone: "example. NS a.nic.example.\na.nic.example. A 198.51.100.2\norg. NS a.nic.org.\na.nic.org. A 198.51.100.3" },
			"example.": {
				at: NET,
				zone: "provider.example. NS ns1.lan.example.com.\nprovider.example. NS ns2.provider.example.\nns2.provider.example. A 203.0.113.60"
			},
			"org.": { at: "198.51.100.3", zone: "example.org. NS ns.provider.example." },
			"provider.example.": { at: "203.0.113.60", zone: "ns A 203.0.113.61" },
			"example.org.": { at: "203.0.113.61", zone: "www A 203.0.113.80" }
		});
		world.exchange.silent("10.0.10.53");
		const address = (host) => (host === "ns1.lan.example.com." ? { addresses: ["10.0.10.53"] } : null);
		expect(answered(await look(world, "www.example.org.", { address }))).toEqual(["203.0.113.80"]);
		expect(kept(world, "address")).toEqual([]);
	});
});

/** corp.example. as the public sees it and as a route's server does. */
const split = () => ({
	...basic({ root: "example. NS a.nic.example.\na.nic.example. A 198.51.100.4" }),
	"example.": { at: "198.51.100.4", zone: "corp.example. NS ns.corp.example.\nns.corp.example. A 203.0.113.30" },
	"corp.example.": { at: "203.0.113.30", zone: "www.sub A 203.0.113.80" },
	"sub.corp.example.": { at: "10.0.10.54", zone: "www A 10.0.10.80" }
});
/** The route's server of corp.example. refers to sub.corp.example. */
function inside(world) {
	world.exchange.udp.answer("10.0.10.53", (query) =>
		respond(query, { aa: false, authorities: [ns("sub.corp.example.", "ns.sub.corp.example.")], additionals: [a("ns.sub.corp.example.", "10.0.10.54")] })
	);
}
const NAME = "www.sub.corp.example.";
const START = () => route("10.0.10.53", "corp.example.");

describe("who sees what was learnt", () => {
	it("keeps what a route taught under the route, and gives none of it to a lookup without it", async () => {
		const world = createWorld(split());
		inside(world);
		expect(answered(await look(world, NAME, { start: START() }))).toEqual(["10.0.10.80"]);
		expect(kept(world, "cut")).toEqual(["sub.corp.example. route#a"]);
		const before = asked(world).length;
		expect(answered(await look(world, NAME))).toEqual(["203.0.113.80"]);
		expect(asked(world).slice(before).filter((line) => line.startsWith("10."))).toEqual([]);
	});

	it("takes nothing the public DNS taught for a lookup that starts at a route", async () => {
		const world = createWorld(split());
		inside(world);
		await look(world, NAME);
		const before = asked(world).length;
		expect(answered(await look(world, NAME, { start: START() }))).toEqual(["10.0.10.80"]);
		expect(asked(world).slice(before)).toEqual(["10.0.10.53 sub.corp.example. A", `10.0.10.54 ${NAME} A`]);
	});

	it("keeps the two sides apart", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.", { lan: true });
		const before = asked(world).length;
		await look(world, "www.example.net.", { lan: false });
		expect(asked(world).slice(before)).toEqual([`${ROOT} net. A`, `${NET} example.net. A`, `${EXAMPLE} www.example.net. A`]);
	});

	it("keeps nothing for an isolated call and shows it nothing to write to", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.", { isolated: true });
		expect(world.store.entries()).toEqual([]);
	});

	it("keeps a cut under an origin that covers its silent servers too", async () => {
		const world = createWorld({
			...basic({ root: "com. NS a.nic.com.\na.nic.com. A 198.51.100.7" }),
			"net.": { at: NET, zone: "example.net. NS ns.example.com." },
			"com.": { at: "198.51.100.7", zone: "example.com. NS ns1.example.com.\nns1.example.com. A 203.0.113.7" },
			"example.com.": { at: "203.0.113.7", zone: `ns A ${EXAMPLE}` }
		});
		await look(world, "www.example.net.");
		expect(kept(world, "address")).toEqual(["ns.example.com. 4 public"]);
		// An address the public DNS gave, for a server of a route's zone: of origin none. It stays silent.
		world.exchange.silent(EXAMPLE);
		const refer = (cut, address) => (query) =>
			respond(query, { aa: false, authorities: [ns(cut, `ns.${cut}`)], additionals: [a(`ns.${cut}`, address)] });
		world.exchange.udp.answer("10.0.10.53", (query) =>
			respond(query, {
				aa: false,
				authorities: [ns("sub.corp.example.", "ns.sub.corp.example."), ns("sub.corp.example.", "ns.example.com.")],
				additionals: [a("ns.sub.corp.example.", "10.0.10.54")]
			})
		);
		world.exchange.udp.answer("10.0.10.54", refer("deeper.sub.corp.example.", "10.0.10.55"));
		world.exchange.udp.answer("10.0.10.55", (query) => respond(query, { answers: [a(qname(query), "10.0.10.80")] }));
		expect(answered(await look(world, "www.deeper.sub.corp.example.", { start: START() }))).toEqual(["10.0.10.80"]);
		expect(kept(world, "cut").filter((entry) => entry.includes("corp."))).toEqual(["sub.corp.example. route#a"]);
	});
});
