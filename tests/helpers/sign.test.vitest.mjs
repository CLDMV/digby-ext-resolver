/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/sign.test.vitest.mjs
 *	@Date: 2026-12-23T21:22:03-08:00 (1798089723)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:22:03-08:00 (1798089723)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The signing helper against what the RFCs print: key tags, DS digests, the octets that are signed, and
 * canonical rdata written out by hand.
 */

import { createPublicKey, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import { vectors } from "../../src/lib/vectors.mjs";
import { canonical, dsDigest, keyTag, signedData, type } from "./sign.mjs";

const hex = (buffer) => Buffer.from(buffer).toString("hex");

/** RFC 4034 section 5.4. */
const DSKEY = {
	flags: 256,
	protocol: 3,
	algorithm: 5,
	publicKey: new Uint8Array(
		Buffer.from(
			"AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
			"base64"
		)
	)
};

const published = (algorithm) => vectors.find((vector) => vector.algorithm === algorithm);

describe("the signing helper", () => {
	it.each([
		[8, 9033],
		[10, 3740],
		[13, 55648],
		[14, 10771],
		[15, 3613],
		[16, 9713]
	])("key tag of the published key of algorithm %i is %i", (algorithm, tag) => {
		expect(keyTag(published(algorithm).key.data)).toBe(tag);
	});

	it.each([
		[13, "example.net.", 2, "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"],
		[14, "example.net.", 4, "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6"],
		[15, "example.com.", 2, "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b"],
		[16, "example.com.", 2, "6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7"]
	])("DS digest of the published key of algorithm %i", (algorithm, owner, digestType, digest) => {
		expect(hex(dsDigest(owner, published(algorithm).key.data, digestType))).toBe(digest);
	});

	it("key tag and SHA-1 DS digest of RFC 4034 section 5.4", () => {
		expect(keyTag(DSKEY)).toBe(60485);
		expect(hex(dsDigest("dskey.example.com.", DSKEY, 1))).toBe("2bb183af5f22588179a53b0a98631fad1a292118");
	});

	it.each([8, 10, 13, 14, 15, 16])("its signed octets are the ones the published signature of algorithm %i covers", (algorithm) => {
		const { key, records, signature } = published(algorithm);
		const data = key.data.publicKey;
		const text = (octets) => Buffer.from(octets).toString("base64url");
		const jwk =
			algorithm <= 10
				? { kty: "RSA", e: text(data.subarray(1, 1 + data[0])), n: text(data.subarray(1 + data[0])) }
				: algorithm <= 14
					? { kty: "EC", crv: algorithm === 13 ? "P-256" : "P-384", x: text(data.subarray(0, data.length / 2)), y: text(data.subarray(data.length / 2)) }
					: { kty: "OKP", crv: algorithm === 15 ? "Ed25519" : "Ed448", x: text(data) };
		const hash = { 8: "sha256", 10: "sha512", 13: "sha256", 14: "sha384", 15: null, 16: null }[algorithm];
		const publicKey = createPublicKey({ key: jwk, format: "jwk" });
		expect(verify(hash, signedData(records, signature.data), { key: publicKey, dsaEncoding: "ieee-p1363" }, signature.data.signature)).toBe(true);
	});

	it.each([
		["A", type.A, { address: "10.0.10.7" }, "0a000a07"],
		["AAAA", type.AAAA, { address: "2001:db8::1" }, "20010db8000000000000000000000001"],
		["NS", type.NS, { target: "NS1.Example.com." }, "036e7331076578616d706c6503636f6d00"],
		["CNAME", type.CNAME, { target: "Www.example.net." }, "03777777076578616d706c65036e657400"],
		["MX", type.MX, { preference: 10, exchange: "Mail.Example.com." }, "000a046d61696c076578616d706c6503636f6d00"],
		[
			"SOA",
			type.SOA,
			{ mname: "A.example.", rname: "b.Example.", serial: 1, refresh: 2, retry: 3, expire: 4, minimum: 4294967295 },
			"016107" + "6578616d706c6500" + "016207" + "6578616d706c6500" + "00000001" + "00000002" + "00000003" + "00000004" + "ffffffff"
		],
		["TXT", type.TXT, { strings: [new Uint8Array([65, 66]), new Uint8Array(0)] }, "02414200"],
		["SRV", type.SRV, { priority: 1, weight: 2, port: 53, target: "NS.example." }, "000100020035026e73076578616d706c6500"],
		["NSEC, whose next name keeps its case", type.NSEC, { next: "B.Example.", types: [1, 46, 47] }, "014207" + "4578616d706c6500" + "0006" + "400000000003"],
		["DNSKEY", type.DNSKEY, { flags: 257, protocol: 3, algorithm: 15, publicKey: new Uint8Array([1, 2]) }, "0101030f0102"],
		["DS", type.DS, { keyTag: 60485, algorithm: 5, digestType: 1, digest: new Uint8Array([0xab, 0xcd]) }, "ec450501abcd"]
	])("canonical rdata of %s", (_name, kind, data, expected) => {
		expect(hex(canonical(kind, data))).toBe(expected);
	});
});
