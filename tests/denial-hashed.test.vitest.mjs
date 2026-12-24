/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/denial-hashed.test.vitest.mjs
 *	@Date: 2026-12-24T04:01:14-08:00 (1798113674)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T04:01:14-08:00 (1798113674)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/denial.mjs with NSEC3: the lines of RFC 5155 8, its appendix B, opt-out, and the iteration limit.
 */

import { describe, expect, it } from "vitest";
import { covers, createDenial } from "../src/lib/denial.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { createVerify } from "../src/lib/verify.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { SALT, nsec3, octetsOf, printed, withData } from "./helpers/denial-sets.mjs";
import { CHAIN_5155, HASHES } from "./helpers/rfc-zones.mjs";
import { base32, createSigner, prove, signZone, signedSets, type } from "./helpers/sign.mjs";

const { A, NS, CNAME, SOA, MX, TXT, AAAA, DNAME, DS, RRSIG, NSEC3 } = type;
const ANY = 255;
const zone = "example.org.";
const clock = createClock();
const signer = createSigner({ zone, algorithm: 13, clock });
const denial = createDenial();

const judge = (name, kind, sets, more = {}) => denial.judge(denial.begin(), { zone, name, type: kind, sets, ...more });
const wild = (name, labels, sets) => denial.wildcard(denial.begin(), { zone, name, labels, sets });
const verdictOf = async (...args) => (await judge(...args)).verdict;

const record = (name, kind, data) => ({ name, type: kind, class: 1, ttl: 3600, data });
const soa = () => record(zone, SOA, { mname: `ns.${zone}`, rname: `admin.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 });
const address = (name) => record(name, A, { address: "198.51.100.7" });
const text = (name) => record(name, TXT, { strings: [Buffer.from("here")] });

const RECORDS = () => [
	soa(),
	record(zone, NS, { target: `ns.${zone}` }),
	address(`ns.${zone}`),
	address(`www.${zone}`),
	address(`c.b.${zone}`),
	text(`*.w.${zone}`),
	record(`d.${zone}`, NS, { target: `ns.d.${zone}` })
];
const signedWith = (denialOf, records = RECORDS()) => signZone(records, { signer, denial: { salt: SALT, iterations: 0, ...denialOf } });
const signed = signedWith({});

describe("each line of the design's table, NSEC3", () => {
	const rows = [
		["a name that doesn't exist", `nx.${zone}`, A, { verdict: "nxdomain", cut: null, encloser: zone }],
		["a type that isn't there", `www.${zone}`, MX, { verdict: "nodata", cut: null, encloser: null }],
		["an empty non-terminal", `b.${zone}`, A, { verdict: "nodata", cut: null, encloser: null }],
		["no DS at a delegation", `d.${zone}`, DS, { verdict: "nodata", cut: true, encloser: null }],
		["no DS where there is no cut", `www.${zone}`, DS, { verdict: "nodata", cut: false, encloser: null }],
		["a type the wildcard doesn't have", `x.w.${zone}`, AAAA, { verdict: "nodata", cut: null, encloser: `w.${zone}` }]
	];

	it.each(rows)("proves %s with all its records", async (_, name, kind, expected) => {
		const sets = prove(signed, name, kind);
		const result = await judge(name, kind, sets);
		expect(result).toMatchObject({ ...expected, optout: false });
		expect(new Set(result.used)).toEqual(new Set(sets));
	});

	it.each(rows)("does not prove %s with any one record missing", async (_, name, kind) => {
		const sets = prove(signed, name, kind);
		expect(sets.length).toBeGreaterThan(0);
		for (let i = 0; i < sets.length; i++) expect(await verdictOf(name, kind, sets.toSpliced(i, 1)), `without ${sets[i].name}`).toBe("bogus");
	});

	it("proves a wildcard answer by the next closer name, and not without it", async () => {
		const sets = signedSets(signed).filter((set) => set.type === NSEC3);
		expect(await wild(`x.w.${zone}`, 3, sets)).toMatchObject({ verdict: "proven", optout: false, used: [{ type: NSEC3 }] });
		expect((await wild(`x.w.${zone}`, 3, [])).verdict).toBe("bogus");
	});

	it("is not proven by the wildcard's label count when a closer name exists, with every record there is", async () => {
		const sets = signedSets(signedWith({}, [soa(), record(zone, NS, { target: `ns.${zone}` }), text(`*.${zone}`), address(`b.${zone}`)])).filter(
			(set) => set.type === NSEC3
		);
		expect((await wild(`a.b.${zone}`, 2, sets)).verdict).toBe("bogus");
		expect((await wild(`x.${zone}`, 2, sets)).verdict).toBe("proven");
	});

	it("says optout when the wildcard answer rests on an opt-out record", async () => {
		const sets = signedSets(signedWith({ optout: true })).filter((set) => set.type === NSEC3);
		expect(await wild(`x.w.${zone}`, 3, sets)).toMatchObject({ verdict: "proven", optout: true });
	});
});

/** The records of RFC 5155 appendix A by the names they stand for. */
const rfc = (...names) =>
	names.map((name) => {
		const i = CHAIN_5155.findIndex(([owner]) => owner === name);
		const next = CHAIN_5155[(i + 1) % CHAIN_5155.length][0];
		return nsec3({ zone: "example.", owner: HASHES[name], next: HASHES[next], types: CHAIN_5155[i][1], flags: 1, iterations: 12 });
	});
const ask = (name, kind, sets, more) => denial.judge(denial.begin(), { zone: "example.", name, type: kind, sets, ...more });

describe("RFC 5155 appendix B", () => {
	it.each([
		["B.1", "a.c.x.w.example.", A, ["example.", "x.w.example.", "a.example."], {}, { verdict: "nxdomain", optout: true, encloser: "x.w.example." }],
		["B.2", "ns1.example.", MX, ["ns1.example."], {}, { verdict: "nodata", optout: false, cut: null }],
		["B.2.1", "y.w.example.", A, ["y.w.example."], {}, { verdict: "nodata", optout: false }],
		["B.3", "c.example.", DS, ["a.example.", "example."], { referral: true }, { verdict: "insecure", optout: true, encloser: "example." }],
		["B.5", "a.z.w.example.", AAAA, ["w.example.", "ns2.example.", "*.w.example."], {}, { verdict: "nodata", optout: true, encloser: "w.example." }]
	])("%s", async (_, name, kind, owners, more, expected) => {
		const sets = rfc(...owners);
		expect(await ask(name, kind, sets, more)).toMatchObject(expected);
		for (let i = 0; i < sets.length; i++) expect((await ask(name, kind, sets.toSpliced(i, 1), more)).verdict, owners[i]).toBe("bogus");
	});

	it("B.4", async () => {
		const sets = rfc("ns2.example.");
		expect(await denial.wildcard(denial.begin(), { zone: "example.", name: "a.z.w.example.", labels: 2, sets })).toEqual({
			verdict: "proven",
			optout: true,
			used: sets
		});
	});

	it("B.6, a DS question answered by the child itself: the record with SOA says nothing about DS", async () => {
		expect((await ask("example.", DS, rfc("example."))).verdict).toBe("bogus");
		expect((await ask("example.", AAAA, rfc("example."))).verdict).toBe("nodata");
	});
});

/** A record that stands for one name and, its next being itself, covers every other hash. */
const own = (name, types, more = {}) => nsec3({ zone, owner: printed(name), next: printed(name), types, ...more });
const moved = (name, by) => {
	let value = 0n;
	for (const octet of octetsOf(printed(name))) value = (value << 8n) | BigInt(octet);
	value = (value + BigInt(by)) & ((1n << 160n) - 1n);
	return base32(Uint8Array.from({ length: 20 }, (_, i) => Number((value >> BigInt(8 * (19 - i))) & 0xffn)));
};
/** A record that covers the hash of `name` and nothing else. */
const narrow = (name, flags) => nsec3({ zone, owner: moved(name, -1), next: moved(name, 1), types: [A], flags });
/** A record that matches `name` and covers nothing. */
const only = (name, types) => nsec3({ zone, owner: printed(name), next: moved(name, 1), types });

describe("which NSEC3 records count", () => {
	const name = `www.${zone}`;
	const good = own(name, [A, RRSIG]);

	it("takes flags 0 and 1", async () => {
		for (const flags of [0, 1]) expect(await verdictOf(name, MX, [withData(good, { flags })])).toBe("nodata");
	});

	it("ignores flags 2", async () => {
		expect(await verdictOf(name, MX, [withData(good, { flags: 2 })])).toBe("bogus");
	});

	it("ignores a hash algorithm other than 1", async () => {
		expect(await verdictOf(name, MX, [withData(good, { hashAlgorithm: 2 })])).toBe("bogus");
	});

	it("says bogus for two salts, and for two iteration counts", async () => {
		const other = narrow(`q.${zone}`, 0);
		expect(await verdictOf(name, MX, [good, other])).toBe("nodata");
		expect(await verdictOf(name, MX, [good, withData(other, { salt: Uint8Array.from([1]) })])).toBe("bogus");
		expect(await verdictOf(name, MX, [good, withData(other, { iterations: 1 })])).toBe("bogus");
	});

	it("ignores an owner two labels below the zone", async () => {
		const deep = `${printed(name)}.x.${zone}`;
		const set = { ...good, name: deep, records: good.records.map((one) => ({ ...one, name: deep })) };
		expect(await verdictOf(name, MX, [set])).toBe("bogus");
	});

	it("ignores an owner outside the zone", async () => {
		expect(await verdictOf(name, MX, [{ ...good, name: `${printed(name)}.example.net.` }])).toBe("bogus");
	});

	it("ignores a record whose owner is a hash of 19 octets, though it would cover", async () => {
		const wide = nsec3({ zone, owner: base32(new Uint8Array(19)), next: base32(new Uint8Array(20).fill(0xff)), types: [A] });
		expect(await verdictOf(`nx.${zone}`, A, [only(zone, [SOA, NS]), wide])).toBe("bogus");
	});

	it("remembers a hash for its salt and iteration count, not for the name alone", async () => {
		const work = denial.begin();
		for (const more of [{}, { salt: Uint8Array.from([1]) }, { iterations: 1 }]) {
			const owner = printed(name, more);
			const sets = [nsec3({ zone, owner, next: owner, types: [A], ...more })];
			expect(await denial.judge(work, { zone, name, type: MX, sets })).toMatchObject({ verdict: "nodata" });
		}
	});

	it("hashes a name in lower case, whatever its letters are", async () => {
		expect(await verdictOf("WWW.Example.ORG.", MX, [good])).toBe("nodata");
	});

	it.each([
		["a label that isn't base32", (set) => ({ ...set, name: `www.${zone}` })],
		["a label of 19 octets", (set) => ({ ...set, name: `${base32(new Uint8Array(19))}.${zone}` })],
		["a next hash of 19 octets", (set) => withData(set, { nextHashed: new Uint8Array(19) })],
		["no salt", (set) => withData(set, { salt: undefined })],
		["no bitmap", (set) => withData(set, { types: undefined })]
	])("ignores a record with %s", async (_, change) => {
		await expect(judge(name, MX, [change(good)])).resolves.toMatchObject({ verdict: "bogus" });
		await expect(judge(name, MX, [change(good), good])).resolves.toMatchObject({ verdict: "nodata" });
	});
});

describe("what an NSEC3 record covers", () => {
	const hash = (first) => Buffer.alloc(20, first);
	const covered = (owner, next) => [1, 3, 5, 7, 9].map((h) => covers.nsec3(hash(owner), hash(next), hash(h)));

	it("covers what lies between, not the two ends", () => {
		expect(covered(3, 7)).toEqual([false, false, true, false, false]);
	});

	it("covers both sides for the last record", () => {
		expect(covered(7, 3)).toEqual([true, false, false, false, true]);
	});

	it("covers every hash but its own in a zone of one", () => {
		expect(covered(5, 5)).toEqual([true, true, false, true, true]);
	});

	it("proves a name whose hash lies before the first of the zone, and one after the last", async () => {
		const hashes = signed.filter((one) => one.type === NSEC3).map((one) => one.name.split(".")[0]);
		hashes.sort();
		for (const wanted of [(h) => h < hashes[0], (h) => h > hashes.at(-1)]) {
			let name = null;
			for (let i = 0; name === null && i < 100_000; i++) if (wanted(printed(`n${i}.${zone}`))) name = `n${i}.${zone}`;
			expect(name).not.toBeNull();
			expect(await verdictOf(name, A, prove(signed, name, A))).toBe("nxdomain");
		}
	});
});

describe("the closest encloser and the bitmap", () => {
	const below = `x.d.${zone}`;

	it("proves a missing name in a zone of one record", async () => {
		expect(await judge(`nx.${zone}`, A, [own(zone, [SOA, NS])])).toMatchObject({ verdict: "nxdomain", encloser: zone });
		expect(await verdictOf(zone, MX, [own(zone, [SOA, NS])])).toBe("nodata");
	});

	it.each([
		["a DNAME", [DNAME, RRSIG]],
		["NS without SOA", [NS]]
	])("says bogus when the closest encloser has %s", async (_, types) => {
		expect(await verdictOf(below, A, [own(`d.${zone}`, types)])).toBe("bogus");
	});

	it("takes only DS from a record with NS and without SOA at the name", async () => {
		expect(await verdictOf(`d.${zone}`, A, [own(`d.${zone}`, [NS])])).toBe("bogus");
		expect(await judge(`d.${zone}`, DS, [own(`d.${zone}`, [NS])])).toMatchObject({ verdict: "nodata", cut: true });
		expect(await verdictOf(`d.${zone}`, A, [own(`d.${zone}`, [DNAME])])).toBe("nodata");
	});

	it("needs NS at the name in a referral", async () => {
		expect(await verdictOf(`www.${zone}`, DS, [own(`www.${zone}`, [A])])).toBe("nodata");
		expect(await verdictOf(`www.${zone}`, DS, [own(`www.${zone}`, [A])], { referral: true })).toBe("bogus");
		expect(await verdictOf(`nx.${zone}`, DS, [own(zone, [SOA, NS])], { referral: true })).toBe("bogus");
	});

	it("says bogus for a CNAME at the name, and at the wildcard", async () => {
		expect(await verdictOf(`a.${zone}`, A, [own(`a.${zone}`, [CNAME])])).toBe("bogus");
		const sets = [only(zone, [SOA, NS]), narrow(`a.${zone}`, 0), only(`*.${zone}`, [CNAME])];
		expect(await verdictOf(`a.${zone}`, A, sets)).toBe("bogus");
		expect(await verdictOf(`a.${zone}`, A, sets.with(2, only(`*.${zone}`, [TXT])))).toBe("nodata");
	});

	it("proves no NSEC, RRSIG or ANY by a bitmap", async () => {
		for (const kind of [type.NSEC, RRSIG, ANY]) expect(await verdictOf(`a.${zone}`, kind, [own(`a.${zone}`, [])])).toBe("bogus");
		expect(await verdictOf(`a.${zone}`, MX, [own(`a.${zone}`, [])])).toBe("nodata");
	});
});

describe("opt-out", () => {
	const optout = signedWith({ optout: true });

	it("leaves an unsigned delegation insecure for DS", async () => {
		expect(await judge(`d.${zone}`, DS, prove(optout, `d.${zone}`, DS), { referral: true })).toMatchObject({ verdict: "insecure", optout: true });
	});

	it("lets a missing name stand, marked", async () => {
		expect(await judge(`nx.${zone}`, A, prove(optout, `nx.${zone}`, A))).toMatchObject({ verdict: "nxdomain", optout: true });
	});

	it("is of no help over the name itself and not over the next closer name", async () => {
		const name = `a.nx.${zone}`;
		const apex = only(zone, [SOA, NS]);
		expect(await verdictOf(name, DS, [apex, narrow(name, 1)])).toBe("bogus");
		expect(await verdictOf(name, A, [apex, narrow(name, 1)])).toBe("bogus");
		expect(await verdictOf(name, DS, [apex, narrow(`nx.${zone}`, 1)])).toBe("insecure");
		const sets = [apex, narrow(`nx.${zone}`, 0), narrow(name, 1), narrow(`*.${zone}`, 0)];
		expect(await judge(name, DS, sets)).toMatchObject({ verdict: "nxdomain", optout: false });
	});
});

describe("iterations", () => {
	const at = (iterations) => signedWith({ iterations });
	const name = `www.${zone}`;

	it("judges 50", async () => {
		const work = denial.begin();
		const result = await denial.judge(work, { zone, name, type: MX, sets: prove(at(50), name, MX) });
		expect(result.verdict).toBe("nodata");
		expect(work.rounds).toBe(51);
	});

	it("says insecure for 51, without a hash", async () => {
		const sets = prove(at(51), name, MX);
		const work = denial.begin();
		expect(await denial.judge(work, { zone, name, type: MX, sets })).toMatchObject({ verdict: "insecure", optout: false, used: sets });
		expect(await denial.wildcard(work, { zone, name: `x.w.${zone}`, labels: 3, sets })).toEqual({ verdict: "insecure", optout: false, used: sets });
		expect(work.rounds).toBe(0);
		expect(work.hashes.size).toBe(0);
	});

	it("says bogus for 51 when the signature is bad: the set doesn't get in", async () => {
		const [set] = prove(at(51), name, MX);
		const keys = createKeys();
		await keys.prove();
		const verify = createVerify({ clock, keys });
		const [key] = keys.load([signer.key]);
		const check = (signature) => verify.check({}, { owner: set.name, type: NSEC3, records: set.records, signature, zone, key });
		expect((await check(set.signature)).ok).toBe(true);
		const bytes = Uint8Array.from(set.signature.data.signature);
		bytes[0] ^= 1;
		const got = (await check({ ...set.signature, data: { ...set.signature.data, signature: bytes } })).ok ? [set] : [];
		expect(await verdictOf(name, MX, got)).toBe("bogus");
	});
});
