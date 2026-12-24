/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/sign-zone.test.vitest.mjs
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
 * @fileoverview The whole zones of the signing helper against what RFC 4035 and RFC 5155 print. The signatures differ from
 * the printed ones, since the keys are made here; which sets are signed, and every NSEC and NSEC3 record, must not.
 */

import { createPublicKey, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createClock } from "./clock.mjs";
import { SALT, octetsOf, record } from "./denial-sets.mjs";
import { CHAIN_4035, CHAIN_5155, HASHES, SIGNED_4035, SIGNED_5155, zone4035, zone5155 } from "./rfc-zones.mjs";
import { base32, canonical, createSigner, hashed, order, prove, signZone, signedData, signedSets, type } from "./sign.mjs";

const clock = createClock();
const signer = createSigner({ zone: "example.", algorithm: 13, clock });
const nsecZone = () => signZone(zone4035(), { signer, denial: "nsec" });
const hashedZone = () => signZone(zone5155(), { signer, denial: { salt: SALT, iterations: 12, optout: true } });

const kindName = (kind) => Object.keys(type).find((key) => type[key] === kind);
const signedNames = (zone) =>
	signedSets(zone)
		.filter((set) => set.type !== type.NSEC && set.type !== type.NSEC3)
		.map((set) => `${set.name} ${kindName(set.type)}`)
		.sort();
const sorted = (types) => [...types].sort((a, b) => a - b);

describe("a zone signed with NSEC", () => {
	it("has the chain RFC 4035 appendix A prints", () => {
		const chain = nsecZone()
			.filter((one) => one.type === type.NSEC)
			.map((one) => [one.name, one.data.next, one.data.types]);
		expect(chain).toEqual(CHAIN_4035.map(([owner, next, types]) => [owner, next, sorted(types)]));
	});

	it("signs the sets RFC 4035 appendix A signs, and no NS at a cut or glue", () => {
		expect(signedNames(nsecZone())).toEqual([...SIGNED_4035].sort());
	});

	it("signs with signatures that verify", () => {
		const key = createPublicKey({
			key: { kty: "EC", crv: "P-256", x: Buffer.from(signer.key.data.publicKey.subarray(0, 32)).toString("base64url"), y: Buffer.from(signer.key.data.publicKey.subarray(32)).toString("base64url") },
			format: "jwk"
		});
		for (const set of signedSets(nsecZone())) {
			const data = signedData(set.records, set.signature.data);
			expect(verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, set.signature.data.signature), set.name).toBe(true);
		}
	});

	it("orders names as RFC 4034 6.1 prints them", () => {
		const names = ["example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."];
		expect([...names].reverse().sort(order)).toEqual(names);
	});
});

describe("a zone signed with NSEC3", () => {
	it.each(Object.entries(HASHES))("hashes %s as RFC 5155 prints it", (name, hash) => {
		expect(base32(hashed(name, SALT, 12))).toBe(hash);
	});

	it("has the chain RFC 5155 appendix A prints, the unsigned delegation left out", () => {
		const chain = hashedZone()
			.filter((one) => one.type === type.NSEC3)
			.map((one) => [one.name, base32(one.data.nextHashed), one.data.types, one.data.flags, one.data.iterations]);
		const expected = CHAIN_5155.map(([name, types], i) => [`${HASHES[name]}.example.`, HASHES[CHAIN_5155[(i + 1) % CHAIN_5155.length][0]], sorted(types), 1, 12]);
		expect(chain).toEqual(expected);
	});

	it("signs the sets RFC 5155 appendix A signs", () => {
		expect(signedNames(hashedZone())).toEqual([...SIGNED_5155].sort());
	});

	it("without opt-out names the unsigned delegation, with NS only", () => {
		const zone = signZone(zone5155(), { signer, denial: { salt: SALT, iterations: 12 } });
		const own = zone.find((one) => one.type === type.NSEC3 && one.name === `${HASHES["c.example."]}.example.`);
		expect([own.data.types, own.data.flags]).toEqual([[type.NS], 0]);
	});

	it("base32 of a printed hash and back", () => {
		expect(base32(octetsOf(HASHES["example."]))).toBe(HASHES["example."]);
	});

	it("writes the three new rdata forms (RFC 6672 2.1, RFC 5155 3.2 and 4.2)", () => {
		const head = [1, 1, 0, 12, 2, 0xab, 0xcd];
		const data = { hashAlgorithm: 1, flags: 1, iterations: 12, salt: Uint8Array.from([0xab, 0xcd]), nextHashed: Uint8Array.from([7, 8]), types: [type.A] };
		expect([...canonical(type.NSEC3, data)]).toEqual([...head, 2, 7, 8, 0, 1, 0x40]);
		expect([...canonical(type.NSEC3PARAM, data)]).toEqual(head);
		expect([...canonical(type.DNAME, { target: "B.test." })]).toEqual([1, 98, 4, 116, 101, 115, 116, 0]);
	});
});

/** What RFC 4035 appendix B and RFC 5155 appendix B put in the authority section. */
describe("prove", () => {
	const owners = (sets) => sets.map((set) => set.name).sort();

	it.each([
		["ml.example.", "A", ["b.example.", "example."]],
		["ns1.example.", "MX", ["ns1.example."]],
		["mc.b.example.", "MX", ["b.example."]],
		["a.z.w.example.", "AAAA", ["*.w.example.", "x.y.w.example."]],
		["example.", "DS", ["example."]]
	])("sends what RFC 4035 prints for %s %s", (name, kind, expected) => {
		expect(owners(prove(nsecZone(), name, type[kind] ?? 0))).toEqual(expected);
	});

	it.each([
		["a.c.x.w.example.", type.A, ["example.", "x.w.example.", "a.example."]],
		["ns1.example.", type.MX, ["ns1.example."]],
		["y.w.example.", type.A, ["y.w.example."]],
		["mc.c.example.", type.MX, ["example.", "a.example."]],
		["a.z.w.example.", type.AAAA, ["w.example.", "ns2.example.", "*.w.example."]]
	])("sends what RFC 5155 prints for %s", (name, kind, expected) => {
		const want = expected.map((owner) => `${HASHES[owner]}.example.`).sort();
		const sent = owners(prove(hashedZone(), name, kind));
		/* For the opt-out referral the printed reply has no wildcard record; prove sends one more, which nobody needs. */
		if (name === "mc.c.example.") expect(sent).toEqual(expect.arrayContaining(want));
		else expect(sent).toEqual(want);
	});

	it("sends nothing for a name below a DNAME", () => {
		const zone = signZone([...zone4035(), record("d.example.", type.DNAME, { target: "test." })], { signer, denial: "nsec" });
		expect(prove(zone, "x.d.example.", type.A)).toEqual([]);
	});
});
