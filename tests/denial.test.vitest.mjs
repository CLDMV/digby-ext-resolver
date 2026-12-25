/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/denial.test.vitest.mjs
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
 * @fileoverview src/lib/denial.mjs with NSEC: is it proven that a name or a type doesn't exist?
 */

import { describe, expect, it } from "vitest";
import { setWire } from "../src/lib/codec.mjs";
import { covers, createDenial } from "../src/lib/denial.mjs";
import { expanded } from "../src/lib/verify.mjs";
import { createClock } from "./helpers/clock.mjs";
import { wire } from "./helpers/codec.mjs";
import { nsec, nsec3, printed } from "./helpers/denial-sets.mjs";
import { CHAIN_4035 } from "./helpers/rfc-zones.mjs";
import { createSigner, prove, signZone, signedSets, type } from "./helpers/sign.mjs";
import { createSurface } from "./helpers/surface.mjs";

const { A, NS, CNAME, SOA, MX, TXT, AAAA, DNAME, DS, RRSIG, NSEC } = type;
const ANY = 255;
const zone = "example.org.";
const clock = createClock();
const signer = createSigner({ zone, algorithm: 13, clock });
const denial = createDenial();

const judge = (name, kind, sets, more = {}) => denial.judge(denial.begin(), { zone, name, type: kind, sets, ...more });
const wild = (name, labels, sets, more = {}) => denial.wildcard(denial.begin(), { zone, name, labels, sets, ...more });
const verdictOf = async (...args) => (await judge(...args)).verdict;

const record = (name, kind, data) => ({ name, type: kind, class: 1, ttl: 3600, data });
const soa = (name) => record(name, SOA, { mname: `ns.${zone}`, rname: `admin.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 });
const address = (name) => record(name, A, { address: "198.51.100.7" });
const text = (name) => record(name, TXT, { strings: [Buffer.from("here")] });

const RECORDS = () => [
	soa(zone),
	record(zone, NS, { target: `ns.${zone}` }),
	address(`ns.${zone}`),
	address(`www.${zone}`),
	address(`c.b.${zone}`),
	text(`*.w.${zone}`),
	record(`d.${zone}`, NS, { target: `ns.d.${zone}` })
];
const signed = signZone(RECORDS(), { signer, denial: "nsec" });
/** What a right server sends, as the judge takes it. */
const sent = (name, kind) => prove(signed, name, kind);

describe("each line of the design's table, NSEC", () => {
	const rows = [
		["a name that doesn't exist", `nx.${zone}`, A, { verdict: "nxdomain", cut: null, encloser: zone }],
		["a type that isn't there", `www.${zone}`, MX, { verdict: "nodata", cut: null, encloser: null }],
		["an empty non-terminal", `b.${zone}`, A, { verdict: "nodata", cut: null, encloser: null }],
		["no DS at a delegation", `d.${zone}`, DS, { verdict: "nodata", cut: true, encloser: null }],
		["no DS where there is no cut", `www.${zone}`, DS, { verdict: "nodata", cut: false, encloser: null }],
		["a type the wildcard doesn't have", `x.w.${zone}`, AAAA, { verdict: "nodata", cut: null, encloser: `w.${zone}` }]
	];

	it.each(rows)("proves %s with all its records", async (_, name, kind, expected) => {
		const sets = sent(name, kind);
		const result = await judge(name, kind, sets);
		expect(result).toMatchObject({ ...expected, optout: false });
		expect(new Set(result.used)).toEqual(new Set(sets));
	});

	it.each(rows)("does not prove %s with any one record missing", async (_, name, kind) => {
		const sets = sent(name, kind);
		expect(sets.length).toBeGreaterThan(0);
		for (let i = 0; i < sets.length; i++) expect(await verdictOf(name, kind, sets.toSpliced(i, 1)), `without ${sets[i].name}`).toBe("bogus");
	});

	it("proves a wildcard answer with its record, and not without it", async () => {
		const sets = sent(`x.w.${zone}`, TXT);
		const proof = sets.filter((one) => one.name === `*.w.${zone}`);
		expect(proof).toHaveLength(1);
		expect(await wild(`x.w.${zone}`, 3, proof)).toEqual({ verdict: "proven", optout: false, used: proof });
		expect(await wild(`x.w.${zone}`, 3, [])).toEqual({ verdict: "bogus", optout: false, used: [] });
	});

	it("says nothing is proven about a type that is there", async () => {
		expect(await verdictOf(`www.${zone}`, A, signedSets(signed))).toBe("bogus");
	});
});

describe("records that count", () => {
	const made = (labels) => [nsec(`a.b.${zone}`, `d.${zone}`, [A, RRSIG, NSEC], labels)];

	it("ignores an NSEC that is a wildcard expansion", async () => {
		expect(await verdictOf(`a.b.${zone}`, MX, made(2))).toBe("bogus");
		expect(await verdictOf(`a.b.${zone}`, MX, made(4))).toBe("nodata");
	});

	it("ignores a set that has no label count", async () => {
		expect(await verdictOf(`a.b.${zone}`, MX, [{ ...made(4)[0], labels: undefined }])).toBe("bogus");
	});

	it("uses the genuine NSEC at *.example.org.", async () => {
		const sets = [nsec(`*.${zone}`, `z.${zone}`, [TXT, RRSIG, NSEC], 2)];
		expect(await judge(`b.${zone}`, A, sets)).toMatchObject({ verdict: "nodata", encloser: zone });
		expect(await verdictOf(`b.${zone}`, TXT, sets)).toBe("bogus");
	});

	it("says expanded for fewer labels than the owner has, a leading * not counted", () => {
		expect([expanded(`*.${zone}`, 2), expanded(`a.${zone}`, 3), expanded(zone, 2), expanded(`a.${zone}`, 2), expanded(`*.${zone}`, 1)]).toEqual([
			false,
			false,
			false,
			true,
			true
		]);
	});

	it("ignores an owner outside the zone", async () => {
		const sets = [nsec(`a.${zone}`, `b.sub.${zone}`, [A, RRSIG, NSEC])];
		const ask = { zone: `sub.${zone}`, name: `a.sub.${zone}`, type: A, sets };
		expect((await denial.judge(denial.begin(), ask)).verdict).toBe("bogus");
		expect((await denial.judge(denial.begin(), { ...ask, zone })).verdict).toBe("nxdomain");
	});

	it("says bogus for a name outside the zone", async () => {
		expect(await verdictOf("example.net.", A, [nsec(zone, zone, [SOA, NS])])).toBe("bogus");
		expect((await wild("x.example.net.", 1, [])).verdict).toBe("bogus");
	});

	it("leaves out what the codec can't read, and throws nothing", async () => {
		const good = nsec(`a.${zone}`, `c.${zone}`, [A, RRSIG, NSEC]);
		const junk = { name: `a.${zone}`, type: NSEC, labels: 3, records: [null, { data: null }, { data: { next: "a..b.", types: [] } }] };
		const unreadable = [null, undefined, {}, junk, { ...good, name: "a..b." }, { ...good, type: type.NSEC3 }];
		await expect(judge(`a.${zone}`, MX, [...unreadable, good])).resolves.toMatchObject({ verdict: "nodata", used: [good] });
		await expect(judge(`a.${zone}`, MX, unreadable)).resolves.toMatchObject({ verdict: "bogus" });
		await expect(judge(`a.${zone}`, MX, undefined)).resolves.toMatchObject({ verdict: "bogus" });
		await expect(judge("a..b.", MX, [good])).resolves.toMatchObject({ verdict: "bogus" });
	});

	it("tries NSEC first, and NSEC3 when NSEC proves nothing", async () => {
		const name = `a.${zone}`;
		const good = nsec(name, `c.${zone}`, [A, RRSIG, NSEC]);
		const own = (iterations) => nsec3({ zone, owner: printed(name, { iterations }), next: printed(name, { iterations }), types: [A], iterations });
		expect(await verdictOf(name, MX, [own(51), good])).toBe("nodata");
		expect(await verdictOf(name, MX, [nsec(`c.${zone}`, `d.${zone}`, [A]), own(0)])).toBe("nodata");
		expect(await verdictOf(name, MX, [own(51)])).toBe("insecure");
	});
});

describe("what an NSEC covers", () => {
	it("covers what lies between, not the owner or the next name", () => {
		const [owner, next] = [`b.${zone}`, `d.${zone}`];
		expect([`c.${zone}`, `a.b.${zone}`, owner, next, `a.${zone}`, `e.${zone}`].map((name) => covers.nsec(owner, next, name))).toEqual([
			true,
			true,
			false,
			false,
			false,
			false
		]);
	});

	it("covers all after the owner for the last one, and all but itself in a zone of one", () => {
		expect([`zz.${zone}`, `a.z.${zone}`, zone, `a.${zone}`].map((name) => covers.nsec(`z.${zone}`, zone, name))).toEqual([true, true, false, false]);
		expect([`a.${zone}`, zone].map((name) => covers.nsec(zone, zone, name))).toEqual([true, false]);
	});

	it("proves a name after the last owner", async () => {
		const sets = [nsec(zone, `a.${zone}`, [SOA, NS, RRSIG, NSEC]), nsec(`z.${zone}`, zone, [A, RRSIG, NSEC])];
		expect(await verdictOf(`zz.${zone}`, A, sets)).toBe("nxdomain");
	});

	it("looks at no more than 4 records over one name", async () => {
		const useless = (length) => Array.from({ length }, (_, i) => nsec(`a${i}.${zone}`, `c.${zone}`, [A, RRSIG, NSEC]));
		const good = nsec(`b.${zone}`, `c.${zone}`, [A, RRSIG, NSEC]);
		expect(await verdictOf(`x.b.${zone}`, A, [...useless(3), good])).toBe("nxdomain");
		expect(await verdictOf(`x.b.${zone}`, A, [...useless(4), good])).toBe("bogus");
		expect((await wild(`x.b.${zone}`, 3, [...useless(3), good])).verdict).toBe("proven");
		expect((await wild(`x.b.${zone}`, 3, [...useless(4), good])).verdict).toBe("bogus");
	});

	it("shows that names exist below a name, whatever the rcode said", async () => {
		const sets = [nsec(`a.${zone}`, `a.b.${zone}`, [A, RRSIG, NSEC])];
		expect(await judge(`b.${zone}`, A, sets, { rcode: 3 })).toMatchObject({ verdict: "nodata", cut: null });
		expect(await verdictOf(`a.b.${zone}`, A, sets, { rcode: 3 })).toBe("bogus");
		expect(await judge(`b.${zone}`, DS, sets)).toMatchObject({ verdict: "nodata", cut: false });
		expect(await verdictOf(`b.${zone}`, DS, sets, { referral: true })).toBe("bogus");
		expect(await verdictOf(`b.${zone}`, NSEC, sets)).toBe("nodata");
	});
});

describe("the closest encloser", () => {
	it("can be the owner itself", async () => {
		const sets = [nsec(`b.${zone}`, `d.${zone}`, [A, RRSIG, NSEC])];
		expect(await judge(`a.b.${zone}`, A, sets)).toMatchObject({ verdict: "nxdomain", encloser: `b.${zone}` });
	});

	it("can come from the next name", async () => {
		const sets = [nsec(`a.${zone}`, `c.b.${zone}`, [A, RRSIG, NSEC])];
		expect(await judge(`a.b.${zone}`, A, sets)).toMatchObject({ verdict: "nxdomain", encloser: `b.${zone}` });
	});

	it("needs the wildcard there covered or matched", async () => {
		expect(await verdictOf(`b.${zone}`, A, [nsec(`a.${zone}`, `c.${zone}`, [A, RRSIG, NSEC])])).toBe("bogus");
	});

	it.each([
		["has the type", [A]],
		["is a CNAME", [CNAME]]
	])("says bogus when the wildcard there %s", async (_, types) => {
		expect(await verdictOf(`b.${zone}`, A, [nsec(`*.${zone}`, `z.${zone}`, types, 2)])).toBe("bogus");
	});

	it("says nodata for a wildcard that only has names below it", async () => {
		const sets = [nsec(zone, `x.*.${zone}`, [SOA, NS, RRSIG, NSEC]), nsec(`x.*.${zone}`, `z.${zone}`, [A, RRSIG, NSEC])];
		expect(await judge(`b.${zone}`, A, sets)).toMatchObject({ verdict: "nodata", encloser: zone });
	});
});

describe("zone cuts, DNAME and the bitmap", () => {
	const apex = nsec(zone, `d.${zone}`, [SOA, NS, RRSIG, NSEC]);
	const cut = [apex, nsec(`d.${zone}`, `e.${zone}`, [NS, RRSIG, NSEC])];
	const dname = [apex, nsec(`d.${zone}`, `e.${zone}`, [DNAME, RRSIG, NSEC])];

	it("takes nothing about names below a cut from the parent's record", async () => {
		expect(await verdictOf(`x.d.${zone}`, A, cut)).toBe("bogus");
		expect(await verdictOf(`x.d.${zone}`, DS, cut)).toBe("bogus");
		expect((await wild(`x.d.${zone}`, 2, cut)).verdict).toBe("bogus");
	});

	it("takes only DS from a record with NS and without SOA at the name", async () => {
		expect(await verdictOf(`d.${zone}`, A, cut)).toBe("bogus");
		expect(await judge(`d.${zone}`, DS, cut)).toMatchObject({ verdict: "nodata", cut: true });
	});

	it("takes nothing about names below a DNAME, and the name itself as usual", async () => {
		expect(await verdictOf(`x.d.${zone}`, A, dname)).toBe("bogus");
		expect(await verdictOf(`d.${zone}`, A, dname)).toBe("nodata");
	});

	it("takes no DS from the child's record, except at the root", async () => {
		const child = [nsec(zone, `a.${zone}`, [SOA, NS, RRSIG, NSEC])];
		expect(await verdictOf(zone, DS, child)).toBe("bogus");
		expect(await verdictOf(zone, MX, child)).toBe("nodata");
		const root = [nsec(".", "com.", [SOA, NS, RRSIG, NSEC])];
		expect(await denial.judge(denial.begin(), { zone: ".", name: ".", type: DS, sets: root })).toMatchObject({ verdict: "nodata", cut: true });
	});

	it.each([
		["A", A],
		["DS", DS]
	])("says bogus for %s at a CNAME", async (_, kind) => {
		expect(await verdictOf(`a.${zone}`, kind, [nsec(`a.${zone}`, `c.${zone}`, [CNAME, RRSIG, NSEC])])).toBe("bogus");
	});

	it.each([
		["NSEC", NSEC],
		["RRSIG", RRSIG],
		["ANY", ANY]
	])("proves no %s by a bitmap", async (_, kind) => {
		const sets = [nsec(`a.${zone}`, `c.${zone}`, [A])];
		expect(await verdictOf(`a.${zone}`, kind, sets)).toBe("bogus");
		expect(await verdictOf(`a.${zone}`, MX, sets)).toBe("nodata");
	});

	it("needs NS at the name in a referral, and takes no NXDOMAIN there", async () => {
		const sets = [apex, nsec(`d.${zone}`, `f.${zone}`, [A, RRSIG, NSEC])];
		expect(await judge(`d.${zone}`, DS, sets)).toMatchObject({ verdict: "nodata", cut: false });
		expect(await verdictOf(`d.${zone}`, DS, sets, { referral: true })).toBe("bogus");
		expect(await verdictOf(`e.d.${zone}`, A, [nsec(zone, zone, [SOA, NS])], { referral: true })).toBe("bogus");
		expect(await judge(`d.${zone}`, DS, cut, { referral: true })).toMatchObject({ verdict: "nodata", cut: true });
	});
});

describe("a wildcard answer, NSEC", () => {
	const over = [nsec(`*.${zone}`, `c.b.${zone}`, [TXT, RRSIG, NSEC], 2)];

	it("is not proven when a closer name exists: the record over the name shows it", async () => {
		expect((await wild(`a.b.${zone}`, 2, over)).verdict).toBe("bogus");
		expect((await wild(`a.b.${zone}`, 2, [nsec(`b.${zone}`, `d.${zone}`, [A, RRSIG, NSEC])])).verdict).toBe("bogus");
		expect((await wild(`a.b.${zone}`, 3, over)).verdict).toBe("proven");
	});

	it("is not proven for a name that has names below it", async () => {
		expect((await wild(`b.${zone}`, 2, over)).verdict).toBe("bogus");
	});

	it("is proven with the right label count, not one more or one less", async () => {
		const sets = [nsec(`*.w.${zone}`, `z.${zone}`, [TXT, RRSIG, NSEC], 3)];
		const name = `b.a.w.${zone}`;
		expect((await wild(name, 3, sets)).verdict).toBe("proven");
		expect((await wild(name, 4, sets)).verdict).toBe("bogus");
		expect((await wild(name, 2, sets)).verdict).toBe("bogus");
		expect((await wild(name, 5, sets)).verdict).toBe("bogus");
		expect((await wild(name, 1, sets)).verdict).toBe("bogus");
		expect((await wild(name, undefined, sets)).verdict).toBe("bogus");
	});
});

/** RFC 4035 appendix B, over the records its appendix A prints. */
describe("RFC 4035 appendix B", () => {
	const chain = (...owners) => owners.map((owner) => CHAIN_4035.find(([name]) => name === owner)).map(([name, next, types]) => nsec(name, next, types));
	const ask = (name, kind, sets, more) => denial.judge(denial.begin(), { zone: "example.", name, type: kind, sets, ...more });

	it.each([
		["B.2", "ml.example.", A, ["b.example.", "example."], {}, { verdict: "nxdomain", encloser: "example." }],
		["B.3", "ns1.example.", MX, ["ns1.example."], {}, { verdict: "nodata" }],
		["B.5", "b.example.", DS, ["b.example."], { referral: true }, { verdict: "nodata", cut: true }],
		["B.7", "a.z.w.example.", AAAA, ["x.y.w.example.", "*.w.example."], {}, { verdict: "nodata", encloser: "w.example." }],
		["B.8", "example.", DS, ["example."], {}, { verdict: "bogus" }]
	])("%s", async (_, name, kind, owners, more, expected) => {
		expect(await ask(name, kind, chain(...owners), more)).toMatchObject(expected);
	});

	it("B.6", async () => {
		const sets = chain("x.y.w.example.");
		expect((await denial.wildcard(denial.begin(), { zone: "example.", name: "a.z.w.example.", labels: 2, sets })).verdict).toBe("proven");
	});
});

describe("the codec's leaves", () => {
	it.each(["domain.within", "domain.last", "domain.count", "domain.compare", "domain.equal", "base32.decode"])("refuses a surface without %s", (leaf) => {
		let caught = null;
		try {
			setWire(createSurface({ without: leaf }));
		} catch (err) {
			caught = err;
		} finally {
			setWire(wire);
		}
		expect(caught?.field).toBe(leaf);
	});
});
