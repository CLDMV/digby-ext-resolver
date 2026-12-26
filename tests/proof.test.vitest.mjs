/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/proof.test.vitest.mjs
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
 * @fileoverview The proof memory by itself (proof.mjs): what it keeps, for how long, what contradicts, and its size. The records are
 * written by hand: it checks no signature.
 */

import { describe, expect, it } from "vitest";
import { createDenial } from "../src/lib/denial.mjs";
import { createProofs, split } from "../src/lib/proof.mjs";
import { createStore } from "../src/lib/store.mjs";
import { wire } from "./helpers/codec.mjs";
import { countOf, nsec } from "./helpers/denial-sets.mjs";
import { type } from "./helpers/sign.mjs";

const ZONE = "example.com.";
const nothing = () => null;

/** A signature as far as the memory looks at one: the record, and when it began. */
const signature = (name, covered, inception) => ({
	name,
	type: type.RRSIG,
	class: 1,
	ttl: 300,
	data: { typeCovered: covered, inception }
});

/** An NSEC set as `trust.denies` gives it. */
const set = (owner, next, { types = [type.A], ttl = 300, inception = 1000, labels = countOf(owner) } = {}) => ({
	...nsec(owner, next, types, labels),
	ttl,
	signature: signature(owner, type.NSEC, inception)
});

function soaOf(zone, { ttl = 300, minimum = ttl, inception = 1000 } = {}) {
	const data = { mname: `ns.${zone}`, rname: `hostmaster.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum };
	const records = [{ name: zone, type: type.SOA, class: 1, ttl, data }];
	return { name: zone, records, ttl, signature: signature(zone, type.SOA, inception), labels: countOf(zone) };
}

function memory({ size = 1_000_000 } = {}) {
	const clock = {
		at: 1_000,
		now() {
			return this.at;
		}
	};
	const proofs = createProofs({ clock, size, denial: createDenial() });
	const call = (lan) => ({ lan, isolated: false });
	const keep = (sets, { zone = ZONE, soa = soaOf(zone), origin = "public", said = [], entry, lan = true } = {}) =>
		proofs.keep(call(lan), { zone, sets, soa, origin, said, entry, address: nothing });
	const known = (name, { zone = ZONE, kind = type.A, lan = true, address = nothing } = {}) =>
		proofs.known(call(lan), { zone, name, type: kind, address });
	const kept = () => proofs.status().zones;
	return { clock, proofs, keep, known, kept };
}

/** The verdict, or null where a server has to be asked. */
const verdict = async (promise) => (await promise)?.verdict ?? null;
/** The one TTL every record of an answer has, or null. */
const left = async (promise) => {
	const out = await promise;
	if (out === null) return null;
	const ttls = [...new Set(out.records.map((record) => record.ttl))];
	expect(ttls.length).toBe(1);
	return ttls[0];
};

/** The apex record: it covers the wildcard and every name before `next`. */
const apex = (next, more) => set(ZONE, next, { types: [type.NS, type.SOA], ...more });
const A = `a.${ZONE}`;
const K = `k.${ZONE}`;
const M = `m.${ZONE}`;
const Z = `z.${ZONE}`;
const C = `c.${ZONE}`;

describe("what is kept", () => {
	it("answers a name in a kept stretch with the SOA, the records used and their signatures", async () => {
		const { keep, known, proofs } = memory();
		keep([apex(A), set(A, Z)]);
		const out = await known(M);
		expect([out.zone, out.verdict]).toEqual([ZONE, "nxdomain"]);
		const names = out.records.map((record) => `${record.name} ${wire.type.mnemonic(record.type)}`).sort();
		expect(names).toEqual(
			[`${ZONE} SOA`, `${ZONE} RRSIG`, `${A} NSEC`, `${A} RRSIG`, `${ZONE} NSEC`, `${ZONE} RRSIG`].sort()
		);
		expect(proofs.status().proven).toEqual({ inside: 1, outside: 0 });
		expect(proofs.status().zones).toEqual({ inside: 1, outside: 0 });
	});

	it("N9: keeps no record that a server made for one question", async () => {
		const { keep, known, kept } = memory();
		keep([set(M, `\\000.${M}`, { types: [type.TXT] })]);
		expect([kept().inside, await known(M)]).toEqual([0, null]);
		// The same owner with any other next name is kept.
		keep([set(M, Z, { types: [type.TXT] })]);
		expect(await verdict(known(M))).toBe("nodata");
	});

	it("N9: keeps no record that a wildcard made", () => {
		const { keep, kept } = memory();
		keep([set(M, Z, { labels: countOf(M) - 1 })]);
		expect(kept().inside).toBe(0);
	});

	it("N9: keeps nothing of a walk whose cut wasn't kept", () => {
		const { keep, kept } = memory();
		keep([set(M, Z)], { entry: null });
		expect(kept().inside).toBe(0);
	});

	it("N14: keeps nothing of an origin none or a route's, on either side", () => {
		const { keep, kept } = memory();
		for (const origin of ["none", "route#a"]) for (const lan of [true, false]) keep([set(M, Z)], { origin, lan });
		expect(kept()).toEqual({ inside: 0, outside: 0 });
	});

	it("reads and keeps each side by itself", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z)], { lan: true });
		expect([await verdict(known(M, { lan: true })), await verdict(known(M, { lan: false }))]).toEqual(["nxdomain", null]);
	});

	it("doesn't use an entry once a name it depended on has become ours", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z)], { said: [{ host: "ns1.example.net.", from: null }] });
		const ours = (host) => (host === "ns1.example.net." ? { addresses: [] } : null);
		expect([await verdict(known(M)), await verdict(known(M, { address: ours }))]).toEqual(["nxdomain", null]);
	});

	it("takes the old entry with it when the new one can't be kept", async () => {
		const { keep, known, kept } = memory();
		keep([apex(A), set(A, Z)]);
		// A record that is too large for an entry, and contradicts what is there.
		keep([set(A, M, { types: Array.from({ length: 20_000 }, (_, i) => i + 1), inception: 2000 })]);
		expect([kept().inside, await known(M)]).toEqual([0, null]);
	});
});

describe("how long", () => {
	const long = (ttl) => ({ soa: soaOf(ZONE, { ttl: 3600, minimum: 300 }), ttl });
	const stretch = (keep, { soa, ttl }) => keep([apex(A, { ttl }), set(A, Z, { ttl })], { soa });

	it("N5: the SOA's MINIMUM ends a long record, and what is left is what goes out", async () => {
		const { clock, keep, known } = memory();
		stretch(keep, long(3600));
		expect(await left(known(M))).toBe(300);
		clock.at += 200_000;
		expect(await left(known(M))).toBe(100);
		clock.at += 101_000;
		expect(await known(M)).toBe(null);
	});

	it("N5: the signature's end ends it first", async () => {
		const { keep, known } = memory();
		// `ttl` of a set is what `life.signed` left of it.
		stretch(keep, long(60));
		expect(await left(known(M))).toBe(60);
	});

	it("N5: nothing lasts longer than three hours", async () => {
		const { clock, keep, known } = memory();
		stretch(keep, { soa: soaOf(ZONE, { ttl: 86_400 }), ttl: 86_400 });
		expect(await left(known(M))).toBe(10_800);
		clock.at += 10_799_000;
		expect(await left(known(M))).toBe(1);
		clock.at += 1_000;
		expect(await known(M)).toBe(null);
	});

	it("N5: under one second is nothing", async () => {
		const { clock, keep, known } = memory();
		stretch(keep, long(60));
		clock.at += 59_001;
		expect(await known(M)).toBe(null);
	});

	it("N5b: asking doesn't move the end", async () => {
		const { clock, keep, known } = memory();
		stretch(keep, long(300));
		const seen = [];
		for (let i = 0; i < 31; i++) {
			seen.push(await left(known(M)));
			clock.at += 10_000;
		}
		expect(seen).toEqual([...Array.from({ length: 30 }, (_, i) => 300 - i * 10), null]);
	});
});

describe("what contradicts", () => {
	it("N6c: a name that appeared splits the old stretch, and a server that lags doesn't bring it back", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z, { inception: 1000 })]);
		expect(await verdict(known(M))).toBe("nxdomain");
		keep([set(A, M, { inception: 2000 })]);
		expect([await verdict(known(M)), await verdict(known(C))]).toEqual([null, "nxdomain"]);
		keep([set(A, Z, { inception: 1000 })]);
		expect([await verdict(known(M)), await verdict(known(C))]).toEqual([null, "nxdomain"]);
	});

	it("N6c: so does a record whose owner lies in the old stretch", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z, { inception: 1000 })]);
		keep([set(K, M, { inception: 2000 })]);
		expect(await verdict(known(M))).toBe(null);
		keep([set(A, Z, { inception: 1000 })]);
		expect(await verdict(known(M))).toBe(null);
	});

	it("N6c: of two that began together the new one stays", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z)]);
		keep([set(A, M)]);
		expect(await verdict(known(M))).toBe(null);
	});

	it("N6c: the beginnings are serial numbers, which go round", async () => {
		const { keep, known } = memory();
		keep([apex(A), set(A, Z, { inception: 4_294_967_000 })]);
		// Later, though a smaller number.
		keep([set(A, M, { inception: 500 })]);
		expect(await verdict(known(M))).toBe(null);
	});

	it("keeps the SOA that began later", async () => {
		const { keep, known } = memory();
		keep([apex(A)], { soa: soaOf(ZONE, { ttl: 100, inception: 2000 }) });
		keep([set(A, Z)], { soa: soaOf(ZONE, { ttl: 300, inception: 1000 }) });
		// Only the record that came with the second one is used here, so what ends the answer is the SOA.
		expect(await left(known(A, { kind: type.AAAA }))).toBe(100);
	});

	it("but not once that one has run out", async () => {
		const { clock, keep, known } = memory();
		const early = { soa: soaOf(ZONE, { inception: 1000 }) };
		keep([apex(A)], { soa: soaOf(ZONE, { inception: 2000 }) });
		clock.at += 200_000;
		// Another signer's: its record lasts longer than the SOA that stays.
		keep([set(A, K)], early);
		clock.at += 101_000;
		expect(await known(A, { kind: type.AAAA })).toBe(null);
		keep([set(A, K)], early);
		expect(await left(known(A, { kind: type.AAAA }))).toBe(300);
	});
});

describe("how much", () => {
	const owner = (i) => `n${String(i).padStart(5, "0")}.z.`;
	/** One record that shows what its owner has not: its next name is just after it. */
	const single = (i) => set(owner(i), `n${String(i).padStart(5, "0")}a.z.`);

	it("N8: 64 records for each zone, the ones that end last", async () => {
		const { clock, keep, known } = memory();
		for (let i = 0; i < 10_000; i++) {
			clock.at += 1;
			keep([single(i)], { zone: "z." });
		}
		const held = [];
		for (let i = 0; i < 10_000; i++) if ((await known(owner(i), { zone: "z.", kind: type.AAAA })) !== null) held.push(i);
		expect(held).toEqual(Array.from({ length: 64 }, (_, i) => 9_936 + i));
	}, 300_000);

	it("N8: never one that has just come, though it ends first", async () => {
		const { keep, known } = memory();
		keep(
			Array.from({ length: 64 }, (_, i) => single(i)),
			{ zone: "z." }
		);
		keep([{ ...single(64), ttl: 10 }], { zone: "z." });
		expect(await verdict(known(owner(64), { zone: "z.", kind: type.AAAA }))).toBe("nodata");
	});

	it("N8: 5,000 zones stay within the size, push out no root, and no cut of the other memory", async () => {
		const clock = { now: () => 1_000 };
		const size = split(8_000_000);
		const proofs = createProofs({ clock, size: size.proofs, denial: createDenial() });
		const store = createStore({ clock, size: size.store });
		for (let i = 0; i < 1_000; i++) store.for(true).put("cut", `c${i}.example.`, { origin: "public", value: { n: i }, ttl: 300 });
		const call = { lan: true, isolated: false };
		const keep = (zone, sets) =>
			proofs.keep(call, { zone, sets, soa: soaOf(zone), origin: "public", said: [], entry: undefined, address: nothing });
		keep(".", [set(".", "com.", { types: [type.NS, type.SOA] })]);
		const many = (zone) => Array.from({ length: 64 }, (_, i) => set(`r${String(i).padStart(2, "0")}.${zone}`, `r${String(i).padStart(2, "0")}a.${zone}`));
		for (let i = 0; i < 5_000; i++) keep(`z${i}.example.`, many(`z${i}.example.`));
		const { limit, size: used, zones } = proofs.status();
		expect([used <= limit, zones.inside > 1, zones.inside < 5_000]).toEqual([true, true, true]);
		expect(await verdict(proofs.known(call, { zone: ".", name: "aaa.", type: type.A, address: nothing }))).toBe("nxdomain");
		expect(store.status().entries.inside.cut).toBe(1_000);
	}, 600_000);

	it("N15: splits a size into two whole numbers that add up to it", () => {
		for (const size of [0, 1, 7, 8, 9, 15, 16, 17, 1_000_003, 33_554_431, 33_554_432]) {
			const { store, proofs } = split(size);
			expect([proofs, store + proofs], `${size}`).toEqual([Math.floor(size / 8), size]);
		}
	});
});

describe("when it is thrown away", () => {
	const filled = () => {
		const world = memory();
		world.keep([apex(A), set(A, Z)]);
		return world;
	};

	it("N10: drop takes one zone on the side of the call", async () => {
		const { keep, known, proofs } = filled();
		keep([apex(A), set(A, Z)], { lan: false });
		proofs.drop({ lan: false, isolated: false }, ZONE);
		expect([await verdict(known(M)), await verdict(known(M, { lan: false }))]).toEqual(["nxdomain", null]);
		proofs.drop({ lan: true, isolated: true }, ZONE);
		expect(await verdict(known(M))).toBe("nxdomain");
	});

	it("N10: flush takes everything", async () => {
		const { known, proofs } = filled();
		proofs.flush();
		expect(await known(M)).toBe(null);
	});

	it("N10: clear since a time takes what came at or after it", async () => {
		const { clock, keep, known, proofs } = filled();
		clock.at += 5_000;
		keep([set("example.net.", "z.example.net.")], { zone: "example.net." });
		proofs.clear({ since: clock.at });
		const other = known("example.net.", { zone: "example.net.", kind: type.AAAA });
		expect([await verdict(known(M)), await verdict(other)]).toEqual(["nxdomain", null]);
	});
});
