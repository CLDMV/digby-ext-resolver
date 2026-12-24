/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/cut.test.vitest.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Record sets, what a referral is, what it teaches, and keeping and finding cuts and addresses (design 5.4, 8.2, 8.6).
 */

import { describe, expect, it } from "vitest";
import { referral } from "../src/lib/referral.mjs";
import { sets } from "../src/lib/sets.mjs";
import { a, createWorld, ds, message, nothing, ns, nsec, nsec3, PRIVATE, PUBLIC, rcodes, record, rrsig, says, types, value } from "./helpers/referrals.mjs";

const ZONE = "example.com.";
const CUT = "sub.example.com.";
const NAME = "www.sub.example.com.";
const ASKED = { address: nothing, origins: ["public"] };

/** Read a referral in the zone, from a public server, for a client inside. */
const read = (world, parts, more = {}) => world.cuts.read(message(parts), { name: NAME, zone: ZONE, server: PUBLIC, lan: true, ...more });
const nameServers = (...targets) => targets.map((target) => ns(CUT, target));
const glue = (found) => found.glue.map((each) => `${each.host} ${each.address}`);
const kept = (half, zone, more = {}, under) => half.world.cuts.keep(half.half, value(zone, more), { origin: more.origin ?? "public", said: more.said, under });
/** A world's inside half, as `kept` takes it. */
const inside = (world) => ({ world, half: world.store.for(true) });

describe("record sets", () => {
	it("makes one set of three NS with different TTLs and a double, in mixed case, with its RRSIG, and one of an RRSIG that covers nothing", () => {
		const records = [
			ns("example.com.", "ns1.example.net.", 600),
			ns("EXAMPLE.com.", "ns2.example.net.", 300),
			ns("example.COM.", "ns1.example.net.", 100),
			ns("example.com.", "ns3.example.net.", 900),
			rrsig("Example.com.", types.NS, "com."),
			rrsig("example.com.", types.A, "com.")
		];
		const found = sets(records);
		expect(found.map((set) => [set.name, set.type, set.records.length, set.ttl, set.signatures.length])).toEqual([
			["example.com.", types.NS, 3, 100, 1],
			["example.com.", types.RRSIG, 1, 3600, 0]
		]);
		expect(found[0].records.map((each) => each.data.target)).toEqual(["ns1.example.net.", "ns2.example.net.", "ns3.example.net."]);
		expect(found[1].records[0].data.typeCovered).toBe(types.A);
	});

	it("keeps owners, classes and types apart, in the order they came, an RRSIG before its set included", () => {
		const found = sets([
			rrsig("b.example.com.", types.A, "example.com."),
			a("a.example.com.", "203.0.113.1"),
			a("b.example.com.", "203.0.113.2"),
			a("a.example.com.", "2001:db8::1"),
			{ ...a("a.example.com.", "203.0.113.1"), class: 3 }
		]);
		expect(found.map((set) => [set.name, set.type, set.records.length, set.signatures.length])).toEqual([
			["b.example.com.", types.A, 1, 1],
			["a.example.com.", types.A, 1, 0],
			["a.example.com.", types.AAAA, 1, 0],
			["a.example.com.", types.A, 1, 0]
		]);
	});
});

describe("what a referral is", () => {
	it("W5: takes none upwards, sideways, to the zone itself or with two owners, and keeps nothing", () => {
		const world = createWorld();
		for (const [what, authorities] of [
			["upwards", [ns("com.", "a.example.net.")]],
			["sideways", [ns("other.example.com.", "a.example.net.")]],
			["to the zone", [ns(ZONE, "a.example.net.")]],
			["two owners", [ns(CUT, "a.example.net."), ns(NAME, "a.example.net.")]],
			["no NS", [ds(CUT)]]
		]) {
			expect(referral(message({ authorities }), { name: NAME, zone: ZONE }), what).toBeNull();
			expect(read(world, { authorities }), what).toBeNull();
		}
		expect(world.store.entries()).toEqual([]);
	});

	it("takes one down to the name or above it, whatever AA says, and none but from NOERROR", () => {
		const down = (parts) => referral(message(parts), { name: NAME, zone: ZONE });
		expect(down({ authorities: nameServers("a.example.net.") })).toBe(CUT);
		expect(down({ authorities: [ns(NAME, "a.example.net.")] })).toBe(NAME);
		expect(down({ aa: true, authorities: nameServers("a.example.net.") })).toBe(CUT);
		expect(down({ authorities: [ns("SUB.Example.com.", "a.example.net."), ns(CUT, "b.example.net.")] })).toBe("SUB.Example.com.");
		expect(down({ rcode: rcodes.NXDOMAIN, authorities: nameServers("a.example.net.") })).toBeNull();
		expect(down({ rcode: rcodes.SERVFAIL, authorities: nameServers("a.example.net.") })).toBeNull();
	});

	it("rule 1: asks by labels whether a name lies below another, never by text", () => {
		const zone = "example.org.";
		for (const owner of ["badexample.org.", "a\\.example.org."]) {
			expect(referral(message({ authorities: [ns(owner, "a.example.net.")] }), { name: `www.${owner}`, zone }), owner).toBeNull();
		}
		const parts = { authorities: [ns("bad.example.org.", "ns.badexample.org.")], additionals: [a("ns.badexample.org.", "203.0.113.60")] };
		const found = createWorld().cuts.read(message(parts), { name: "www.bad.example.org.", zone, server: PUBLIC, lan: true });
		expect(found.zone).toBe("bad.example.org.");
		expect(found.glue).toEqual([]);
	});
});

describe("what a referral teaches", () => {
	it("gives the zone and the names in small letters, each with the server's from, and its glue with the server's origin", () => {
		const from = { kind: "server", name: "ns.example.net." };
		const found = read(
			createWorld(),
			{
				authorities: [ns("SUB.Example.COM.", "NS1.Sub.Example.com.", 600), ns(CUT, "ns2.example.net.", 600)],
				additionals: [a("Ns1.SUB.example.com.", "203.0.113.60"), a("ns1.sub.example.com.", "2001:db8::60")]
			},
			{ server: { ...PUBLIC, origin: "route#a", from } }
		);
		expect({ ...found, names: [...found.names].sort((x, y) => x.host.localeCompare(y.host)) }).toEqual({
			zone: CUT,
			names: [
				{ host: "ns1.sub.example.com.", from },
				{ host: "ns2.example.net.", from }
			],
			glue: [
				{ host: "ns1.sub.example.com.", address: "203.0.113.60", origin: "route#a" },
				{ host: "ns1.sub.example.com.", address: "2001:db8::60", origin: "route#a" }
			],
			ds: null,
			whole: false,
			ttl: 600
		});
	});

	it("W6: takes glue only for a name server at or below the speaking zone, and keeps none of it as a host's address", () => {
		const world = createWorld();
		const found = read(world, {
			authorities: nameServers("ns1.example.net.", "ns.example.com.", "ns1.sub.example.com."),
			additionals: [
				a("ns1.example.net.", "203.0.113.61"),
				a("ns.example.com.", "203.0.113.62"),
				a("ns1.sub.example.com.", "203.0.113.63"),
				a("www.example.com.", "203.0.113.64"),
				record("ns.example.com.", types.TXT, { strings: [new Uint8Array([1])] })
			]
		});
		expect(glue(found).sort()).toEqual(["ns.example.com. 203.0.113.62", "ns1.sub.example.com. 203.0.113.63"]);
		const half = world.store.for(true);
		expect(world.cuts.keep(half, found, { origin: "public" })).not.toBeNull();
		for (const host of ["ns1.example.net.", "ns.example.com.", "ns1.sub.example.com."]) {
			expect(world.cuts.address.find(half, host, 4, ASKED), host).toBeNull();
		}
		expect(world.store.entries().map((entry) => entry.kind)).toEqual(["cut"]);
	});

	it("W7: takes 13 of 100 name servers after dropping doubles, and over 200 seeds each gets its turn", () => {
		const many = Array.from({ length: 100 }, (_, i) => `ns${i}.example.net.`);
		const authorities = nameServers(...many, "NS0.Example.NET.");
		const seen = new Set();
		for (let seed = 1; seed <= 200; seed++) {
			const hosts = read(createWorld({ seed }), { authorities }).names.map((each) => each.host);
			expect(new Set(hosts).size).toBe(13);
			expect(hosts).toHaveLength(13);
			for (const host of hosts) seen.add(host);
		}
		expect([...seen].sort()).toEqual([...many].sort());
		expect(read(createWorld(), { authorities: nameServers("ns.example.net.", "NS.EXAMPLE.NET.") }).names).toHaveLength(1);
	});

	it("takes at most 4 addresses of each family for a host", () => {
		const hosts = ["ns1.example.com.", "ns2.example.com."];
		const found = read(createWorld(), {
			authorities: nameServers(...hosts),
			additionals: [
				a(hosts[0], "10.0.40.5"),
				...[1, 2, 3, 4, 5, 6].map((i) => a(hosts[0], `203.0.113.${i}`)),
				...[1, 2, 3, 4, 5, 6].map((i) => a(hosts[0], `2001:db8::${i}`)),
				...[11, 12, 13, 14].map((i) => a(hosts[1], `203.0.113.${i}`))
			]
		});
		const count = (host, colon) => found.glue.filter((each) => each.host === host && each.address.includes(":") === colon).length;
		expect([count(hosts[0], false), count(hosts[0], true), count(hosts[1], false)]).toEqual([4, 4, 4]);
		expect(glue(found)).toContain(`${hosts[0]} 203.0.113.4`);
	});

	it("P11: reads no glue at a refused address from a public server, and all of it from a server in the nine ranges", () => {
		const host = "ns.example.com.";
		const parts = {
			authorities: nameServers(host),
			additionals: [
				...["10.0.40.5", "203.0.113.60"].map((address) => a(host, address)),
				...["::ffff:a00:2805", "64:ff9b::a00:2805", "64:ff9b:1::5"].map((address) => a(host, address))
			]
		};
		for (const lan of [true, false]) {
			const world = createWorld();
			expect(glue(read(world, parts, { lan }))).toEqual([`${host} 203.0.113.60`]);
			expect(world.ranges.status().refused).toBe(4);
			expect(read(world, parts, { server: PRIVATE, lan }).glue).toHaveLength(5);
		}
	});

	it("P11d: reads no private glue from a public server that the list holds, inside or outside", () => {
		const parts = { authorities: nameServers("ns.example.com."), additionals: [a("ns.example.com.", "10.0.30.5")] };
		for (const lan of [true, false]) {
			const world = createWorld({ list: ["0.0.0.0/0"] });
			expect(glue(read(world, parts, { lan }))).toEqual([]);
			expect(glue(read(world, parts, { server: PRIVATE, lan }))).toEqual(["ns.example.com. 10.0.30.5"]);
		}
	});

	it("P11e: reads no private glue from a public server with the list missing, empty or with a bad entry", () => {
		const parts = { authorities: nameServers("ns.example.com."), additionals: [a("ns.example.com.", "10.0.40.5")] };
		for (const list of [null, [], ["bad"]]) {
			const world = createWorld({ list });
			expect(glue(read(world, parts)), String(list)).toEqual([]);
			expect(glue(read(world, parts, { server: PRIVATE })), String(list)).toEqual(["ns.example.com. 10.0.40.5"]);
		}
	});

	it("tells ranges the client's side for glue", () => {
		const world = createWorld({ own: [{ address: "203.0.113.129", prefix: 25 }] });
		const parts = { authorities: nameServers("ns.example.com."), additionals: [a("ns.example.com.", "203.0.113.130")] };
		expect(read(world, parts, { lan: false }).glue).toEqual([]);
		expect(read(world, parts, { lan: true }).glue).toHaveLength(1);
	});

	it("W19: keeps an opt-out proof of three NSEC3 records and their RRSIGs", () => {
		const zone = "com.";
		const owners = ["a", "b", "c"].map((each) => `${each.repeat(32)}.com.`);
		const world = createWorld();
		const found = world.cuts.read(
			message({
				authorities: [ns("example.com.", "ns.example.net."), ...owners.map((owner) => nsec3(owner)), ...owners.map((owner) => rrsig(owner, types.NSEC3, zone))]
			}),
			{ name: "www.example.com.", zone, server: PUBLIC, lan: true }
		);
		expect(found.ds).not.toBeNull();
		expect(found.ds.records.map((each) => `${each.name} ${each.type}`).sort()).toEqual(
			owners.flatMap((owner) => [`${owner} ${types.NSEC3}`, `${owner} ${types.RRSIG}`]).sort()
		);
	});

	it("rule 5: keeps DS and NSEC of the new cut, NSEC3 one label below the zone, and only their RRSIGs signed by the zone", () => {
		const world = createWorld();
		const hash = `${"a".repeat(32)}.example.com.`;
		const found = read(world, {
			authorities: [
				...nameServers("ns.example.net."),
				ds(CUT, 3000),
				ds("other.example.com.", 5),
				nsec(CUT, 1000),
				nsec("other.example.com.", 5),
				nsec3(hash, 1000),
				nsec3(`x.${hash}`, 5),
				nsec3(ZONE, 5),
				rrsig(CUT, types.DS, ZONE, 200),
				rrsig(CUT, types.DS, CUT, 5),
				rrsig("other.example.com.", types.DS, ZONE, 5),
				rrsig(CUT, types.A, ZONE, 5),
				rrsig(CUT, types.NSEC3, ZONE, 5)
			]
		});
		expect(found.ds.records.map((each) => `${each.name} ${each.type}`)).toEqual([
			`${CUT} ${types.DS}`,
			`${CUT} ${types.RRSIG}`,
			`${CUT} ${types.NSEC}`,
			`${hash} ${types.NSEC3}`
		]);
		expect(found.ds.records[1].data.signerName).toBe(ZONE);
		expect(found.ds.until).toBe(world.clock.now() + 200_000);
	});

	it("rule 5: takes no proof at all over 32 records, and none without a record", () => {
		const hashes = Array.from({ length: 17 }, (_, i) => `${"a".repeat(30)}${String(i + 10)}.example.com.`);
		const proof = (count, signatures) => ({
			authorities: [...nameServers("ns.example.net."), ...hashes.slice(0, count).map((hash) => nsec3(hash)), ...hashes.slice(0, signatures).map((hash) => rrsig(hash, types.NSEC3, ZONE))]
		});
		expect(read(createWorld(), proof(16, 16)).ds.records).toHaveLength(32);
		const over = read(createWorld(), proof(17, 16));
		expect([over.zone, over.ds]).toEqual([CUT, null]);
		expect(read(createWorld(), proof(0, 0)).ds).toBeNull();
		expect(read(createWorld(), { authorities: [...nameServers("ns.example.net."), rrsig(CUT, types.DS, ZONE)] }).ds).toBeNull();
	});

	it("rules 6 and 13: the TTL is the lowest of the NS set, and no record of the reply is kept", () => {
		const reply = message({ authorities: [ns(CUT, "a.example.net.", 600), ns(CUT, "b.example.net.", 300), ns(CUT, "c.example.net.", 900), ds(CUT)] });
		const found = createWorld().cuts.read(reply, { name: NAME, zone: ZONE, server: PUBLIC, lan: true });
		expect(found.ttl).toBe(300);
		const [held] = found.ds.records;
		const original = reply.authorities.find((each) => each.type === types.DS);
		const plain = (each) => ({ ...each, data: { ...each.data, digest: [...each.data.digest] } });
		expect(plain(held)).toEqual(plain(original));
		expect(held).not.toBe(original);
		expect(held.data.digest).not.toBe(original.data.digest);
		expect(held.data.digest.buffer.byteLength).toBe(32);
		original.data.digest.fill(0);
		expect([...new Set(held.data.digest)]).toEqual([7]);
	});
});

describe("keeping a cut", () => {
	it("P14: keeps a value with glue only under the origin of all of it", () => {
		const origins = ["public", "route#a", "route#b", "none"];
		for (const of of origins) {
			for (const origin of origins) {
				const world = createWorld();
				const held = value(CUT, { glue: [{ host: "ns1.example.net.", address: "203.0.113.60", origin: of }] });
				const entry = world.cuts.keep(world.store.for(true), held, { origin });
				expect(entry !== null, `${of} under ${origin}`).toBe(of === origin && origin !== "none");
			}
		}
	});

	it("keeps a cut below the one above with its questions, and not when that one wasn't kept", () => {
		const world = createWorld();
		const half = inside(world);
		const above = kept(half, ZONE, { said: [{ host: "ns.example.com.", from: null }] });
		const below = kept(half, CUT, { said: [{ host: "ns1.example.net.", from: null }] }, above);
		expect(below.said.map((each) => each.host)).toEqual(["ns1.example.net.", "ns.example.com."]);
		expect(kept(half, "other.example.com.", {}, null)).toBeNull();
		expect(world.store.entries()).toHaveLength(2);
	});

	it("rule 1: finds com. after a flood of 20,000 invented cuts", () => {
		const world = createWorld({ size: 200_000 });
		const half = inside(world);
		kept(half, "com.");
		for (let i = 0; i < 20_000; i++) kept(half, `x${i}.example.`);
		expect(world.store.entries().length).toBeLessThan(1000);
		expect(world.cuts.find(half.half, "www.x0.example.", types.A, ASKED)).toBeNull();
		expect(world.cuts.find(half.half, "www.com.", types.A, ASKED)).not.toBeNull();
	});
});

describe("finding a cut", () => {
	it("rule 8: starts above a cut that address says something about, and finds it again when it says nothing", () => {
		const world = createWorld();
		const half = inside(world);
		kept(half, "com.");
		kept(half, "sub.example.com.", { said: [{ host: "ns1.example.com.", from: null }] });
		const name = "a.b.sub.example.com.";
		const zone = (address) => world.cuts.find(half.half, name, types.A, { address, origins: ["public"] })?.key;
		expect(zone(nothing)).toBe("sub.example.com.");
		expect(zone(says("ns1.example.com."))).toBe("com.");
		expect(zone(nothing)).toBe("sub.example.com.");
		expect(world.store.entries()).toHaveLength(2);
		expect(world.cuts.find(half.half, "A.B.Sub.Example.COM.", types.A, ASKED).key).toBe("sub.example.com.");
	});

	it("rule 8: asks the store for one origin at a time, so that an entry that doesn't hold hides no other", () => {
		const world = createWorld();
		const half = inside(world);
		kept(half, CUT, { origin: "route#a", said: [{ host: "a.example.net.", from: null }] });
		kept(half, CUT, { said: [{ host: "b.example.net.", from: null }] });
		const found = world.cuts.find(half.half, NAME, types.A, { address: says("a.example.net."), origins: ["route#a", "public"] });
		expect(found?.origin).toBe("public");
	});

	it("rule 8: starts strictly above the name for DS", () => {
		const world = createWorld();
		const half = inside(world);
		kept(half, ZONE);
		kept(half, CUT);
		expect(world.cuts.find(half.half, CUT, types.A, ASKED).key).toBe(CUT);
		expect(world.cuts.find(half.half, CUT, types.DS, ASKED).key).toBe(ZONE);
		expect(world.cuts.find(half.half, ZONE, types.DS, ASKED)).toBeNull();
	});

	it("rule 8: never goes above the floor and never gives the root", () => {
		const world = createWorld();
		const half = inside(world);
		kept(half, ".");
		kept(half, ZONE);
		const found = (name, floor, type = types.A) => world.cuts.find(half.half, name, type, { ...ASKED, floor })?.key ?? null;
		expect(found(NAME, "sub.example.com.")).toBeNull();
		expect(found(NAME, "example.com.")).toBe(ZONE);
		expect(found(NAME, ".")).toBe(ZONE);
		expect(found(NAME, "other.com.")).toBeNull();
		expect(found(ZONE, ZONE, types.DS)).toBeNull();
		expect(found("www.example.org.", null)).toBeNull();
	});
});

describe("noting that a cut wants full names", () => {
	it("rule 10: puts it again for the time it has left, never longer", () => {
		const world = createWorld();
		const half = inside(world);
		const before = kept(half, CUT, { ttl: 600, said: [{ host: "a.example.net.", from: null }], glue: [{ host: "ns1.example.net.", address: "203.0.113.60", origin: "public" }] });
		world.clock.advance(100_000);
		const after = world.cuts.whole(half.half, before);
		expect(after).not.toBe(before);
		expect(after.value).toEqual({ ...before.value, whole: true });
		expect([after.end, after.origin, after.said]).toEqual([before.end, before.origin, before.said]);
		expect(world.cuts.find(half.half, NAME, types.A, ASKED)).toBe(after);
	});

	it("rule 10: never carries a cut over to the other side", () => {
		const world = createWorld();
		const entry = kept(inside(world), CUT);
		expect(() => world.cuts.whole(world.store.for(false), entry)).toThrow(/not a cut of this side/);
		expect(world.store.entries().map((each) => each.side)).toEqual(["inside"]);
	});

	it("rule 10: leaves a cut alone with 59 s left, and one that has the note", () => {
		const world = createWorld();
		const half = inside(world);
		const short = kept(half, "a.example.com.", { ttl: 120 });
		world.clock.advance(61_000);
		expect(world.cuts.whole(half.half, short)).toBe(short);
		const long = kept(half, "b.example.com.", { ttl: 120 });
		world.clock.advance(59_000);
		const noted = world.cuts.whole(half.half, long);
		expect([noted.value.whole, noted.end]).toEqual([true, long.end]);
		expect(world.cuts.whole(half.half, noted)).toBe(noted);
	});
});

describe("a host's addresses", () => {
	const put = (world, more) =>
		world.cuts.address.keep(world.store.for(true), "NS1.Example.net.", 4, { addresses: ["203.0.113.60"], origin: "route#a", found: "public", ttl: 300, ...more });

	it("rule 9: gives back where the address was found, not the route it is filed under", () => {
		const world = createWorld();
		put(world, {});
		const found = world.cuts.address.find(world.store.for(true), "ns1.example.NET.", 4, { address: nothing, origins: ["route#a"] });
		expect([found.addresses, found.origin, found.entry.origin]).toEqual([["203.0.113.60"], "public", "route#a"]);
		expect(world.cuts.address.find(world.store.for(true), "ns1.example.net.", 6, { address: nothing, origins: ["route#a"] })).toBeNull();
	});

	it("rule 9: keeps nothing that was found through a server of origin none", () => {
		const world = createWorld();
		expect(put(world, { found: "none" })).toBeNull();
		expect(world.store.entries()).toEqual([]);
	});

	it("rule 9: files an address only under where it was found, or under a route when it was found in public", () => {
		const origins = ["public", "route#a", "route#b", "none"];
		for (const origin of origins) {
			for (const found of origins) {
				const fits = origin !== "none" && (found === "public" || found === origin);
				expect(put(createWorld(), { origin, found }) !== null, `${found} under ${origin}`).toBe(fits);
			}
		}
	});

	it("skips an address that address says something about, and takes the next origin", () => {
		const world = createWorld();
		put(world, { said: [{ host: "a.example.net.", from: null }] });
		put(world, { origin: "public", addresses: ["203.0.113.61"] });
		const find = (address) => world.cuts.address.find(world.store.for(true), "ns1.example.net.", 4, { address, origins: ["route#a", "public"] });
		expect(find(nothing).addresses).toEqual(["203.0.113.60"]);
		expect(find(says("a.example.net.")).addresses).toEqual(["203.0.113.61"]);
	});
});
