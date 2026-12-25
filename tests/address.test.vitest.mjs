/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/address.test.vitest.mjs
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
 * @fileoverview Which addresses the name servers of a cut have: `address` first, then the glue, the memory and a lookup, the
 * lookups' limits, and what is kept of them (design 5.5, 8.2).
 */

import { describe, expect, it } from "vitest";
import { settle } from "./helpers/asking.mjs";
import { wire } from "./helpers/codec.mjs";
import { answered, asked, basic, createWorld, kept, look, qname, respond, route, types } from "./helpers/walking.mjs";

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const EXAMPLE = "203.0.113.5";
const COM = "198.51.100.7";
const HOSTS = "203.0.113.7";
const record = (name, type, data, ttl = 300) => ({ name, type, class: 1, ttl, data });
const a = (name, address) => record(name, types.A, { address });
const soa = (zone) => record(zone, types.SOA, { mname: `ns.${zone}`, rname: `hostmaster.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 });
const to = (world, address) => asked(world).filter((line) => line.startsWith(`${address} `));
const asksA = (query) => wire.decode(query).questions[0].type === types.A;
const COMS = "com. NS a.nic.com.\na.nic.com. A 198.51.100.7";
/** example.net. has one name server without glue, ns.example.com. */
const glueless = ({ hosts = `ns A ${EXAMPLE}`, net = "example.net. NS ns.example.com." } = {}) => ({
	...basic({ root: COMS }),
	"net.": { at: NET, zone: net },
	"com.": { at: COM, zone: `example.com. NS ns1.example.com.\nns1.example.com. A ${HOSTS}` },
	"example.com.": { at: HOSTS, zone: hosts }
});
const recorded = () => {
	const seen = [];
	const address = (host) => (seen.push(host), null);
	return { seen, address };
};
const WWW = `${EXAMPLE} www.example.net. A`;

/** d1.net. to d<count>.net., the name server of each in the next one; only the last has glue. */
function chain(count, more = "") {
	const served = (i) => `203.0.113.${10 + i}`;
	const net = [];
	const zones = { ...basic() };
	for (let i = 1; i <= count; i++) {
		const last = i === count;
		net.push(last ? `d${i}.net. NS own.d${i}.net.\nown.d${i}.net. A ${served(i)}` : `d${i}.net. NS ns.d${i + 1}.net.`);
		zones[`d${i}.net.`] = { at: served(i), zone: [i === 1 ? "www A 203.0.113.80" : "", i > 1 ? `ns A ${served(i - 1)}` : ""].join("\n") };
	}
	zones["net."] = { at: NET, zone: [...net, more].join("\n") };
	return createWorld(zones);
}

describe("address first", () => {
	it("is asked for every name before glue and memory, each time, and never for the root's", async () => {
		const world = createWorld(basic());
		const { seen, address } = recorded();
		await look(world, "www.example.net.", { address });
		await look(world, "www.example.net.", { address });
		// The second time the kept cut is looked at first, which asks about what it hung on, and then its own name.
		expect(seen).toEqual(["a.nic.net.", "ns1.example.net.", "a.nic.net.", "ns1.example.net."]);
	});

	it("wins over glue with its addresses, and what they answer is of origin none and named by that host", async () => {
		const world = createWorld(basic());
		world.exchange.udp.answer("203.0.113.99", (query) => respond(query, { answers: [a("www.example.net.", "203.0.113.81")] }));
		const address = (host) => (host === "ns1.example.net." ? { addresses: ["203.0.113.99"] } : null);
		const out = await look(world, "www.example.net.", { address });
		expect(answered(out)).toEqual(["203.0.113.81"]);
		expect(to(world, EXAMPLE)).toEqual([]);
		expect([out.value?.origin, out.value?.from]).toEqual(["none", { kind: "server", name: "ns1.example.net." }]);
	});

	it("leaves a host out for an empty list, a route or a throw, and asks nobody for its address", async () => {
		const says = {
			empty: () => ({ addresses: [] }),
			route: () => ({ route: { kind: "stub", zone: "example.com." } }),
			throws: () => {
				throw new Error("no");
			}
		};
		for (const [what, say] of Object.entries(says)) {
			const world = createWorld(basic());
			const out = await look(world, "www.example.net.", { address: (host) => (host === "ns1.example.net." ? say() : null) });
			expect(out.error?.code, what).toBe("address");
			expect(asked(world), what).toEqual([`${ROOT} net. A`, `${NET} example.net. A`]);
		}
	});

	it("doesn't rest a cut for silence as soon as address said something about one of its names", async () => {
		const world = createWorld(basic({ net: "two.net. NS ns1.two.net.\ntwo.net. NS ns2.two.net.\nns2.two.net. A 203.0.113.66" }));
		world.exchange.silent("203.0.113.66");
		const address = (host) => (host === "ns1.two.net." ? { addresses: [] } : null);
		await look(world, "a.two.net.", { address });
		await look(world, "b.two.net.", { address });
		const before = asked(world).length;
		await look(world, "c.two.net.", { address });
		expect(asked(world).length).toBeGreaterThan(before);
		expect(kept(world, "failed")).toEqual([]);
	});

	it("asks a cut that rests for the others when address says something about one of its names", async () => {
		const net = "two.net. NS ns1.two.net.\nns1.two.net. A 203.0.113.67\ntwo.net. NS ns2.two.net.\nns2.two.net. A 203.0.113.66";
		const world = createWorld(basic({ net }));
		for (const address of ["203.0.113.66", "203.0.113.67"]) world.exchange.silent(address);
		for (const name of ["a.two.net.", "b.two.net."]) await look(world, name);
		expect(kept(world, "failed")).toHaveLength(1);
		const before = asked(world).length;
		await look(world, "c.two.net.", { address: (host) => (host === "ns1.two.net." ? { addresses: [] } : null) });
		expect(asked(world).length).toBeGreaterThan(before);
	});
});

describe("lookups", () => {
	it("finds a server without glue, keeps its address and needs it from nobody the next time", async () => {
		const world = createWorld(glueless());
		const out = await look(world, "www.example.net.");
		expect(answered(out)).toEqual(["203.0.113.80"]);
		expect(asked(world)).toEqual([
			`${ROOT} net. A`,
			`${NET} example.net. A`,
			`${ROOT} com. A`,
			`${COM} example.com. A`,
			`${HOSTS} ns.example.com. A`,
			WWW
		]);
		expect(kept(world, "address")).toEqual(["ns.example.com. 4 public"]);
		const before = asked(world).length;
		const { seen, address } = recorded();
		await look(world, "www.example.net.", { address });
		expect(asked(world).slice(before)).toEqual([WWW]);
		expect(seen).toContain("ns.example.com.");
	});

	it("looks a host up only when no server with a known address gave a usable reply", async () => {
		const world = createWorld(glueless({ net: `example.net. NS ns1.example.net.\nns1.example.net. A ${EXAMPLE}\nexample.net. NS ns.example.com.` }));
		for (let i = 0; i < 4; i++) await look(world, "www.example.net.");
		expect(to(world, HOSTS)).toEqual([]);
	});

	it("asks for the AAAA record only when the A record gave nothing", async () => {
		const world = createWorld(glueless({ hosts: "ns AAAA 2001:db8::5" }));
		await look(world, "www.example.net.");
		expect(to(world, HOSTS)).toEqual([`${HOSTS} ns.example.com. A`, `${HOSTS} ns.example.com. AAAA`]);
	});

	it("keeps that a host has no address only for a reply with an SOA and without a CNAME, and never a failed lookup", async () => {
		const cases = {
			"with an SOA": [(query) => respond(query, { authorities: [soa("example.com.")] }), 0],
			"without an SOA": [(query) => respond(query), 2],
			"a CNAME": [
				(query) =>
					respond(query, {
						answers: [record("ns.example.com.", types.CNAME, { target: "other.example.org." })],
						authorities: [soa("example.com.")]
					}),
				1
			],
			failed: [(query) => respond(query, { rcode: 2, aa: false }), 2]
		};
		for (const [what, [reply, again]] of Object.entries(cases)) {
			const world = createWorld(glueless());
			world.exchange.udp.answer(HOSTS, reply);
			expect((await look(world, "www.example.net.")).error?.code, what).toBe("address");
			const before = to(world, HOSTS).length;
			await look(world, "www.example.net.");
			const more = to(world, HOSTS).slice(before);
			expect(more.length > 0, what).toBe(again > 0);
		}
	});

	it("takes no address that the server which said it may not name", async () => {
		const world = createWorld(glueless({ hosts: "ns A 10.0.30.5" }));
		const out = await look(world, "www.example.net.");
		expect(out.error?.code).toBe("address");
		expect(to(world, "10.0.30.5")).toEqual([]);
		expect(kept(world, "address").filter((entry) => entry.includes(" 4 "))).toEqual([]);
	});

	it("runs two at once", async () => {
		const world = createWorld(
			glueless({ net: ["n1", "n2", "n3", "n4"].map((host) => `example.net. NS ${host}.example.com.`).join("\n") })
		);
		const hold = world.exchange.hold(HOSTS);
		const run = world.walk.run({ lan: true, address: () => null }, (call) =>
			world.walk.find(call, { name: "www.example.net.", type: types.A })
		);
		const settled = run.catch((error) => error.code);
		await world.clock.run(0);
		expect(hold.count()).toBe(2);
		hold.release();
		expect((await settle(world, settled)).value).toBe("address");
	});

	/** `count` zones z1.net. and so on, each with `hosts` name servers that don't exist, below example.com. */
	function hostless(count, hosts) {
		const lines = [];
		for (let i = 1; i <= count; i++) {
			for (let j = 1; j <= hosts; j++) lines.push(`z${i}.net. NS h${i}-${j}.example.com.`);
		}
		return createWorld(glueless({ hosts: "", net: lines.join("\n") }));
	}
	const looked = (world) => new Set(to(world, HOSTS).map((line) => line.split(" ")[1]));

	it("W7: looks up 4 of 100 name servers without glue for one cut", async () => {
		const world = hostless(1, 100);
		expect((await look(world, "www.z1.net.")).error?.code).toBe("address");
		expect(looked(world).size).toBe(4);
	});

	it("W7: looks up 12 name servers in one call", async () => {
		const world = hostless(4, 6);
		const codes = await world.walk.run({ lan: true, address: () => null }, async (call) => {
			const out = [];
			for (let i = 1; i <= 4; i++) {
				out.push(await world.walk.find(call, { name: `www.z${i}.net.`, type: types.A }).then(() => "answer", (error) => error.code));
			}
			return out;
		});
		expect(codes).toEqual(["address", "address", "address", "address"]);
		expect(looked(world).size).toBe(12);
	});

	it("W8: ends two cuts that need each other with address, in under 20 exchanges", async () => {
		const world = createWorld(basic({ net: "a.net. NS ns.b.net.\nb.net. NS ns.a.net." }));
		const out = await look(world, "www.a.net.");
		// Without an end there is no result at all.
		expect(out?.error?.code).toBe("address");
		expect(asked(world).length).toBeLessThan(20);
	});

	it("goes four lookups deep and no further", async () => {
		expect(answered(await look(chain(5), "www.d1.net."))).toEqual(["203.0.113.80"]);
		expect((await look(chain(6), "www.d1.net.")).error?.code).toBe("address");
	});

	it("uses no kept address once address says something about a name asked on the way to it", async () => {
		const world = createWorld(glueless());
		expect(answered(await look(world, "www.example.net."))).toEqual(["203.0.113.80"]);
		const out = await look(world, "www.example.net.", { address: (host) => (host === "ns1.example.com." ? { addresses: [] } : null) });
		expect(out.error?.code).toBe("address");
		expect(to(world, EXAMPLE)).toHaveLength(1);
	});

	it("rests no cut while servers are still looked up, and rests it after two names when all of them are silent", async () => {
		for (const dead of [false, true]) {
			const hosts = ["n1", "n2", "n3"].map((host, i) => `${host} A ${dead ? `203.0.113.${67 + i}` : EXAMPLE}`).join("\n");
			const names = ["n1", "n2", "n3"].map((host) => `example.net. NS ${host}.example.com.`).join("\n");
			const world = createWorld(glueless({ hosts, net: `example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\n${names}` }));
			for (const address of ["203.0.113.66", "203.0.113.67", "203.0.113.68", "203.0.113.69"]) world.exchange.silent(address);
			// Two calls at the same moment.
			const one = (name) => world.walk.run({ lan: true, address: () => null }, (call) => world.walk.find(call, { name, type: types.A }));
			const { value } = await settle(world, Promise.allSettled([one("www.example.net."), one("ftp.example.net.")]));
			expect(value.map((each) => each.reason?.code)).toEqual(dead ? ["timeout", "timeout"] : [undefined, undefined]);
			expect(kept(world, "failed")).toHaveLength(dead ? 1 : 0);
		}
	});

	it("counts nothing against a cut when address said something on the way to one of its servers", async () => {
		const net = "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns.example.com.";
		const world = createWorld(glueless({ hosts: "", net }));
		world.exchange.silent("203.0.113.66");
		// The server of example.com. is one that `address` gave, and it says that the host doesn't exist.
		const address = (host) => (host === "ns1.example.com." ? { addresses: [HOSTS] } : null);
		for (const name of ["www.example.net.", "ftp.example.net."]) expect((await look(world, name, { address })).error?.code).toBe("timeout");
		expect(kept(world, "failed")).toEqual([]);
	});

	it("counts nothing against a cut when a name server of it was left unasked", async () => {
		const names = [1, 2, 3, 4, 5].map((i) => `example.net. NS h${i}.example.com.`).join("\n");
		const world = createWorld(glueless({ hosts: "", net: `example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\n${names}` }));
		world.exchange.silent("203.0.113.66");
		expect((await look(world, "www.example.net.")).error?.code).toBe("timeout");
		expect(kept(world, "failed")).toEqual([]);
	});

	it("waits for a lookup that another one has started", async () => {
		const world = createWorld({
			...basic({ root: COMS }),
			"net.": { at: NET, zone: "example.net. NS h1.prov.com.\nexample.net. NS h2.prov.com." },
			"com.": { at: COM, zone: `prov.com. NS g.other.com.\nother.com. NS ns1.other.com.\nns1.other.com. A ${HOSTS}` },
			"other.com.": { at: HOSTS, zone: "g A 203.0.113.9" },
			"prov.com.": { at: "203.0.113.9", zone: "h1 A 203.0.113.66\nh2 A 203.0.113.67" }
		});
		for (const address of ["203.0.113.66", "203.0.113.67"]) world.exchange.silent(address);
		expect((await look(world, "www.example.net.")).error?.code).toBe("timeout");
		expect([to(world, "203.0.113.66").length > 0, to(world, "203.0.113.67").length > 0]).toEqual([true, true]);
	});

	it("asks for the family with the better rank first", async () => {
		const world = createWorld(glueless());
		world.servers.families.addresses(["2001:db8::9"]);
		await look(world, "www.example.net.");
		expect(to(world, HOSTS)).toEqual([`${HOSTS} ns.example.com. AAAA`, `${HOSTS} ns.example.com. A`]);
	});

	it("takes four addresses of a looked-up host at most", async () => {
		const hosts = [5, 81, 82, 83, 84, 85].map((i) => `ns A 203.0.113.${i}`).join("\n");
		const world = createWorld(glueless({ hosts }));
		await look(world, "www.example.net.");
		expect(world.store.entries().find((entry) => entry.kind === "address")?.value.addresses).toHaveLength(4);
	});

	it("keeps that a host has no address for as long as the SOA's minimum says", async () => {
		const world = createWorld(glueless());
		const data = { mname: "ns.example.com.", rname: "hostmaster.example.com.", serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 120 };
		world.exchange.udp.answer(HOSTS, (query) => respond(query, { authorities: [record("example.com.", types.SOA, data, 7200)] }));
		await look(world, "www.example.net.");
		const left = world.store.entries().find((entry) => entry.kind === "address")?.end - world.clock.now();
		expect(left).toBeLessThanOrEqual(120_000);
		expect(left).toBeGreaterThan(100_000);
	});

	it("keeps an address under the route when the route's cut named the host", async () => {
		const world = createWorld(glueless());
		world.exchange.udp.answer("10.0.10.53", (query) =>
			respond(query, { aa: false, authorities: [record("sub.corp.example.", types.NS, { target: "ns.example.com." })] })
		);
		world.exchange.udp.answer(EXAMPLE, (query) => respond(query, { answers: [a("www.sub.corp.example.", "10.0.10.80")] }));
		const out = await look(world, "www.sub.corp.example.", { start: route("10.0.10.53", "corp.example.") });
		expect(answered(out)).toEqual(["10.0.10.80"]);
		expect(kept(world, "address")).toEqual(["ns.example.com. 4 route#a"]);
	});

	it("goes on to no other question after busy for a shortened name", async () => {
		const world = createWorld(basic());
		world.exchange.fail(EXAMPLE, "limit");
		expect((await look(world, "a.b.example.net.")).error?.code).toBe("busy");
		expect(to(world, EXAMPLE)).toEqual([`${EXAMPLE} b.example.net. A`]);
	});

	it("notes nothing on a public cut for a shortened name that only a server address gave failed", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.");
		world.exchange.udp.answer("203.0.113.99", (query) =>
			qname(query) === "b.example.net."
				? respond(query, { rcode: 5, aa: false })
				: respond(query, { answers: [a("a.b.example.net.", "203.0.113.81")] })
		);
		const address = (host) => (host === "ns1.example.net." ? { addresses: ["203.0.113.99"] } : null);
		expect(answered(await look(world, "a.b.example.net.", { address }))).toEqual(["203.0.113.81"]);
		const before = to(world, EXAMPLE).length;
		await look(world, "c.d.example.net.");
		expect(to(world, EXAMPLE)[before]).toBe(`${EXAMPLE} d.example.net. A`);
	});

	it("counts nothing against a cut when the lookup of a name server of it got no answer", async () => {
		const world = createWorld(glueless({ net: "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns.example.com." }));
		for (const address of ["203.0.113.66", HOSTS]) world.exchange.silent(address);
		for (const name of ["www.example.net.", "ftp.example.net."]) expect((await look(world, name)).error?.code).toBe("timeout");
		expect(kept(world, "failed").filter((entry) => entry.includes("net"))).toEqual([]);
	});

	it("counts nothing and keeps no address when one family of a name server got no answer", async () => {
		const world = createWorld(glueless({ net: "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns.example.com." }));
		for (const address of ["203.0.113.66", "2001:db8::5"]) world.exchange.silent(address);
		world.exchange.udp.answer(HOSTS, (query) =>
			asksA(query) ? null : respond(query, { answers: [record("ns.example.com.", types.AAAA, { address: "2001:db8::5" })] })
		);
		const out = await look(world, "www.example.net.", { deadline: world.clock.now() + 60_000 });
		expect(out.error?.code).toBe("timeout");
		expect(to(world, "2001:db8::5").length).toBeGreaterThan(0);
		expect(kept(world, "address")).toEqual([]);
		expect(kept(world, "failed").filter((entry) => entry.includes("net"))).toEqual([]);
	});

	it("waits for a lookup that runs already, where no other lookup may start", async () => {
		const world = chain(6, "x.net. NS ns.d6.net.");
		// The name server of d6.net. answers late, so the lookup for x.net. still runs when the other walk reaches the limit.
		world.exchange.delay("203.0.113.16", 500);
		const run = world.walk.run({ lan: true, address: () => null }, (call) =>
			Promise.allSettled(["www.x.net.", "www.d1.net."].map((name) => world.walk.find(call, { name, type: types.A })))
		);
		const out = await settle(world, run);
		expect(out.value?.[1].value?.reply.message.answers.map((each) => each.data.address)).toEqual(["203.0.113.80"]);
	});

	it("doesn't note a cut for whole names after a shortened one that it never sent", async () => {
		const world = createWorld(basic());
		let dead = false;
		world.exchange.udp.answer(EXAMPLE, (query) =>
			dead || qname(query) === "held.example.net." ? null : respond(query, { answers: [a("www.example.net.", "203.0.113.80")] })
		);
		await look(world, "www.example.net.");
		dead = true;
		for (const name of ["a.example.net.", "b.example.net."]) await look(world, name);
		expect(kept(world, "failed")).toHaveLength(1);
		await world.clock.run(6_000);
		dead = false;
		// This call holds the trial of the cut that rested.
		const first = world.walk.run({ lan: true, address: () => null }, (call) =>
			world.walk.find(call, { name: "held.example.net.", type: types.A })
		);
		const held = first.catch((error) => error.code);
		await world.clock.run(0);
		expect((await look(world, "c.d.example.net.", { type: "TXT" })).error).toBeUndefined();
		const cut = world.store.entries().find((entry) => entry.kind === "cut" && entry.value.zone === "example.net.");
		expect(cut?.value.whole).toBe(false);
		await settle(world, held);
	});

	it("doesn't wait for a lookup that runs deeper than its own would", async () => {
		// d5.net. has a second name server, which is dead: a walk that may look nothing up waits for it in vain.
		const world = chain(6, "d5.net. NS own.d5.net.\nown.d5.net. A 203.0.113.99\nx.net. NS ns.d5.net.");
		world.exchange.silent("203.0.113.99");
		const later = Promise.withResolvers();
		const run = world.walk.run({ lan: true, address: () => null }, (call) => {
			const find = (name) => world.walk.find(call, { name, type: types.A });
			return Promise.allSettled([find("www.d1.net."), later.promise.then(() => find("www.x.net."))]);
		});
		// The first walk is four lookups deep by now, at the dead server.
		await world.clock.run(100);
		later.resolve();
		await settle(world, run);
		expect(asked(world)).toContain("203.0.113.14 www.x.net. A");
	});

	it("goes on with the servers it has when a lookup ends busy", async () => {
		const world = createWorld(glueless({ net: "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns.example.com." }));
		let seen = 0;
		world.exchange.udp.answer("203.0.113.66", (query) =>
			seen++ === 0 ? null : respond(query, { answers: [a("www.example.net.", "203.0.113.80")] })
		);
		world.exchange.fail(HOSTS, "limit");
		expect(answered(await look(world, "www.example.net."))).toEqual(["203.0.113.80"]);
	});

	it("says what stopped the lookups of a cut that has no other server", async () => {
		for (const [code, stop] of Object.entries({
			busy: (world) => world.exchange.fail(HOSTS, "limit"),
			timeout: (world) => world.exchange.silent(HOSTS)
		})) {
			const world = createWorld(glueless());
			stop(world);
			expect((await look(world, "www.example.net.")).error?.code, code).toBe(code);
		}
	});

	it("says what stopped a lookup when the call may ask none of the cut's other servers", async () => {
		const net = "example.net. NS ns1.example.net.\nns1.example.net. AAAA 2001:db8::5\nexample.net. NS ns.example.com.";
		const world = createWorld(glueless({ net }));
		world.exchange.fail(HOSTS, "limit");
		expect((await look(world, "www.example.net.", { ipv6: "off" })).error?.code).toBe("busy");
	});

	it("W7: counts the lookups of one cut over the whole call", async () => {
		const world = hostless(1, 100);
		await world.walk.run({ lan: true, address: () => null }, async (call) => {
			for (const name of ["www.z1.net.", "ftp.z1.net."]) await world.walk.find(call, { name, type: types.A }).catch(() => {});
		});
		expect(looked(world).size).toBe(4);
	});

	it("W7: looks a host of a cut up again when its address couldn't be kept", async () => {
		const net = "example.net. NS ha.example.com.\nexample.net. NS hb.example.com.";
		const world = createWorld(glueless({ hosts: `ha A ${EXAMPLE}\nhb A ${EXAMPLE}`, net }));
		// What a server says that `address` gave is kept nowhere, so every visit of the cut looks its hosts up anew.
		const address = (host) => (host === "ns1.example.com." ? { addresses: [HOSTS] } : null);
		const codes = await world.walk.run({ lan: true, address }, async (call) => {
			const out = [];
			for (const name of ["www.example.net.", "ftp.example.net.", "mail.example.net."]) {
				out.push(await world.walk.find(call, { name, type: types.A }).then(() => "answer", (error) => error.code));
			}
			return out;
		});
		expect(codes).toEqual(["answer", "answer", "answer"]);
	});

	it("counts a silent cut although one of its name servers can only be found through the cut itself", async () => {
		const net = "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns2.example.net.";
		const world = createWorld(glueless({ net }));
		world.exchange.silent("203.0.113.66");
		expect((await look(world, "www.example.net.", { deadline: world.clock.now() + 60_000 })).error?.code).toBe("timeout");
		expect(kept(world, "failed")).toHaveLength(1);
	});

	it("counts nothing against a cut when the servers of a zone below it kept a name server from being found", async () => {
		const net = "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.66\nexample.net. NS ns.sub.example.net.";
		const world = createWorld({
			...basic(),
			"net.": { at: NET, zone: net },
			"example.net.": { at: "203.0.113.66", zone: "sub NS ns1.sub.example.net.\nns1.sub A 203.0.113.67" },
			"sub.example.net.": { at: "203.0.113.67", zone: "www A 203.0.113.80" }
		});
		expect(answered(await look(world, "www.sub.example.net."))).toEqual(["203.0.113.80"]);
		for (const address of ["203.0.113.66", "203.0.113.67"]) world.exchange.silent(address);
		for (const name of ["www.example.net.", "ftp.example.net."]) {
			expect((await look(world, name, { deadline: world.clock.now() + 60_000 })).error?.code).toBe("timeout");
		}
		expect(to(world, "203.0.113.67").some((line) => line.includes(" ns.sub.example.net. "))).toBe(true);
		const failed = world.store.entries().filter((entry) => entry.kind === "failed");
		expect(failed.filter((entry) => entry.key === wire.domain.key("example.net."))).toEqual([]);
	});

	it("looks a host up whose glue has only addresses of a family that this call can't count on", async () => {
		const net = "example.net. NS ns.other.net.\nns.other.net. AAAA 2001:db8::5\nother.net. NS ns1.other.net.\nns1.other.net. A 203.0.113.7";
		const world = createWorld({ ...basic(), "net.": { at: NET, zone: net }, "other.net.": { at: HOSTS, zone: `ns A ${EXAMPLE}` } });
		expect(answered(await look(world, "www.example.net.", { ipv6: "off" }))).toEqual(["203.0.113.80"]);
		expect(to(world, "2001:db8::5")).toEqual([]);
	});
});
