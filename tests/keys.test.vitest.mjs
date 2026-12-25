/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/keys.test.vitest.mjs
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
 * @fileoverview src/lib/keys.mjs: which algorithms and records can be used, the keys read from DNSKEY records, and the
 * keys a DS record names.
 */

import { verify as cryptoVerify, randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { createKeys } from "../src/lib/keys.mjs";
import { vectors } from "../src/lib/vectors.mjs";
import { createClock } from "./helpers/clock.mjs";
import { wire } from "./helpers/codec.mjs";
import { createSurface } from "./helpers/surface.mjs";
import { createSigner, dsDigest, type } from "./helpers/sign.mjs";

const zone = "example.org.";
const clock = createClock();
let keys;
let signer;

beforeAll(async () => {
	keys = createKeys();
	await keys.prove();
	signer = createSigner({ zone, algorithm: 13, clock });
});

const dnskey = (data, name = zone) => ({ name, type: type.DNSKEY, class: 1, ttl: 3600, data: { flags: 257, protocol: 3, ...data } });

/** An RSA public key field with a modulus of `bits` bits and the exponent 65537 written as `exponent`. */
function rsaField({ bits = 2048, exponent = [1, 0, 1], long = false, zeros = 0 } = {}) {
	const length = Math.ceil(bits / 8);
	const modulus = randomBytes(length);
	const top = (bits - 1) % 8;
	modulus[0] = (modulus[0] & ((1 << top) - 1)) | (1 << top);
	modulus[length - 1] |= 1;
	const head = long ? [0, 0, exponent.length] : [exponent.length];
	return new Uint8Array(Buffer.concat([Buffer.from([...head, ...exponent]), Buffer.alloc(zeros), modulus]));
}

const loads = (data) => keys.load([dnskey(data)]).length;

describe("the algorithms", () => {
	it("supports none before prove() has finished", async () => {
		const fresh = createKeys();
		for (const algorithm of [8, 10, 13, 14, 15, 16]) expect(fresh.supports(algorithm)).toBe(false);
		expect(fresh.load([signer.key])).toEqual([]);
		expect(fresh.sift([signer.key])).toEqual([]);
		const proving = fresh.prove();
		expect(fresh.supports(13)).toBe(false);
		await proving;
		expect(fresh.supports(13)).toBe(true);
	});

	it("proves all six on this Node, and supports no other", async () => {
		const fresh = createKeys();
		expect(await fresh.prove()).toEqual([]);
		for (const algorithm of [8, 10, 13, 14, 15, 16]) expect(fresh.supports(algorithm)).toBe(true);
		for (const algorithm of [1, 3, 5, 6, 7, 12, 253]) expect(fresh.supports(algorithm)).toBe(false);
	});

	it("leaves out, and names, the one whose published signature is refused", async () => {
		const fresh = createKeys({
			run: (hash, data, key, signature, done) =>
				key.key.asymmetricKeyType === "ed448" ? done(null, false) : cryptoVerify(hash, data, key, signature, done)
		});
		expect(await fresh.prove()).toEqual([{ algorithm: 16, reason: "signature" }]);
		expect(fresh.supports(16)).toBe(false);
		expect(fresh.supports(15)).toBe(true);
		const ed448 = createSigner({ zone, algorithm: 16, clock });
		expect(fresh.sift([ed448.key])).toEqual([]);
		expect(fresh.load([ed448.key])).toEqual([]);
	});
});

describe("the codec seam", () => {
	it.each(["rdata.canonical", "domain.octets", "key.tag"])("refuses a surface without %s", async (leaf) => {
		const { setWire } = await import("../src/lib/codec.mjs");
		let err = null;
		try {
			setWire(createSurface({ without: leaf }));
		} catch (caught) {
			err = caught;
		}
		setWire(wire);
		expect(err?.code).toBe("BAD_WIRE");
		expect(err.field).toBe(leaf);
	});
});

describe("unsupported algorithms", () => {
	/** The real codec with key.tag watched. */
	async function watched(run) {
		const { setWire } = await import("../src/lib/codec.mjs");
		const tag = vi.fn((data) => wire.key.tag(data));
		setWire(
			createSurface({
				put: {
					"key.tag": tag,
					"constants.type": () => wire.constants.type(),
					"domain.octets": (name) => wire.domain.octets(name),
					"rdata.canonical": (kind, data) => wire.rdata.canonical(kind, data)
				}
			})
		);
		try {
			run();
		} finally {
			setWire(wire);
		}
		return tag;
	}

	it("loads the good key beside algorithm 1 keys, and never asks the tag of those", async () => {
		const md5 = dnskey({ algorithm: 1, publicKey: new Uint8Array([1, 3, 1, 2, 3, 4]) });
		let loaded;
		const tag = await watched(() => {
			expect(() => {
				loaded = keys.load([md5, signer.key, md5]);
			}).not.toThrow();
		});
		expect(loaded.map((entry) => entry.record)).toEqual([signer.key]);
		expect(tag.mock.calls.map(([data]) => data.algorithm)).toEqual([13]);
	});

	it("loads nothing from algorithm 1 keys alone, and does not throw", () => {
		const md5 = dnskey({ algorithm: 1, publicKey: new Uint8Array([1, 3, 1, 2, 3, 4]) });
		expect(() => keys.load([md5, md5])).not.toThrow();
		expect(keys.load([md5, md5])).toEqual([]);
		expect(keys.sift([md5])).toEqual([]);
	});

	it("sifts RRSIG and DS records the same way, keeping their order", () => {
		const good = signer.sign([signer.key]);
		const other = { ...good, data: { ...good.data, algorithm: 1 } };
		const second = { ...good, data: { ...good.data, keyTag: 7 } };
		expect(keys.sift([other, good, other, second])).toEqual([good, second]);
		const ds = signer.ds(2);
		const md5 = { ...ds, data: { ...ds.data, algorithm: 1 } };
		expect(keys.sift([md5, ds, md5])).toEqual([ds]);
		expect(keys.sift([other, other])).toEqual([]);
		expect(keys.sift([md5])).toEqual([]);
	});
});

describe("loading keys", () => {
	it.each([8, 10, 13, 14, 15, 16])("reads a key of algorithm %i", (algorithm) => {
		const made = createSigner({ zone, algorithm, clock });
		const [entry] = keys.load([made.key]);
		expect(entry).toMatchObject({ algorithm, flags: 257, record: made.key });
		expect(entry.tag).toBe(made.ds(2).data.keyTag);
		expect(entry.key.type).toBe("public");
		expect(Object.isFrozen(entry)).toBe(true);
		expect(Object.isFrozen(keys.load([made.key]))).toBe(true);
	});

	it("takes a key with the zone flag and no other", () => {
		expect(loads({ ...signer.key.data, flags: 256 })).toBe(1);
		expect(loads({ ...signer.key.data, flags: 1 })).toBe(0);
		expect(loads({ ...signer.key.data, flags: 0 })).toBe(0);
	});

	it("leaves out a key with the REVOKE flag", () => {
		expect(loads({ ...signer.key.data, flags: 385 })).toBe(0);
	});

	it("leaves out a protocol other than 3", () => {
		expect(loads({ ...signer.key.data, protocol: 2 })).toBe(0);
		expect(loads({ ...signer.key.data, protocol: 4 })).toBe(0);
	});

	it("leaves out an algorithm it doesn't support", () => {
		expect(loads({ algorithm: 5, publicKey: rsaField() })).toBe(0);
		expect(loads({ algorithm: 7, publicKey: rsaField() })).toBe(0);
		expect(loads({ algorithm: 8, publicKey: rsaField() })).toBe(1);
	});

	it.each([
		[1023, 0],
		[1024, 1],
		[4096, 1],
		[4097, 0]
	])("RSA of %i bits loads %i", (bits, count) => {
		expect(loads({ algorithm: 8, publicKey: rsaField({ bits }) })).toBe(count);
	});

	it("leaves out the 512-bit key of RFC 5702 section 6.1, which prove() still checks with", () => {
		const [{ key }] = vectors;
		expect(keys.load([key])).toEqual([]);
		expect(keys.supports(8)).toBe(true);
	});

	it("counts the bits of the modulus without its leading zeros", () => {
		expect(loads({ algorithm: 8, publicKey: rsaField({ bits: 1024, zeros: 2 }) })).toBe(1);
		expect(loads({ algorithm: 8, publicKey: rsaField({ bits: 1016, zeros: 2 }) })).toBe(0);
		expect(loads({ algorithm: 8, publicKey: rsaField({ bits: 4096, zeros: 2 }) })).toBe(1);
	});

	it.each([false, true])("takes an exponent of 5 octets and not 6 (long form of its length: %s)", (long) => {
		expect(loads({ algorithm: 8, publicKey: rsaField({ exponent: [1, 0, 0, 0, 1], long }) })).toBe(1);
		expect(loads({ algorithm: 8, publicKey: rsaField({ exponent: [0, 1, 0, 0, 0, 1], long }) })).toBe(0);
	});

	it.each([
		[13, 63],
		[13, 65],
		[14, 95],
		[15, 31],
		[15, 33],
		[16, 56]
	])("leaves out a key of algorithm %i that is %i octets long", (algorithm, length) => {
		expect(loads({ algorithm, publicKey: new Uint8Array(length).fill(1) })).toBe(0);
	});

	it("leaves out a point that is not on its curve", () => {
		expect(loads({ algorithm: 13, publicKey: new Uint8Array(64).fill(1) })).toBe(0);
		expect(loads({ algorithm: 14, publicKey: new Uint8Array(96).fill(1) })).toBe(0);
	});

	it.each([[[0]], [[0, 0]], [[0, 0, 3, 1, 0, 1]], [[200, 1]], [[1, 3]]])("does not throw for the broken RSA key %j", (octets) => {
		expect(loads({ algorithm: 8, publicKey: new Uint8Array(octets) })).toBe(0);
	});
});

describe("the keys a DS record names", () => {
	let entry;
	beforeAll(() => {
		[entry] = keys.load([signer.key]);
	});

	const matched = (ds) => keys.match(zone, keys.sift(ds), [entry]);

	it.each([
		[[1], [1]],
		[[2], [2]],
		[[4], [4]],
		[[1, 2], [2]],
		[[1, 4], [4]],
		[[2, 4], [2, 4]],
		[[1, 2, 4], [2, 4]]
	])("of digest types %j uses %j", (given, used) => {
		const ds = given.map((digestType) => signer.ds(digestType));
		expect(keys.sift(ds).map((record) => record.data.digestType)).toEqual(used);
		expect(matched(ds)).toEqual([entry]);
	});

	it("drops a digest type it doesn't know", () => {
		const ds = signer.ds(2);
		const unknown = { ...ds, data: { ...ds.data, digestType: 3 } };
		expect(keys.sift([unknown])).toEqual([]);
		expect(keys.match(zone, [unknown], [entry])).toEqual([]);
	});

	it("does not ignore SHA-1 for a SHA-256 record it can't use", () => {
		const good = signer.ds(1);
		const other = signer.ds(2);
		const unsupported = { ...other, data: { ...other.data, algorithm: 5 } };
		expect(keys.sift([unsupported, good])).toEqual([good]);
	});

	it.each(["tag", "algorithm", "digest"])("names no key when the %s is another", (field) => {
		const ds = signer.ds(2);
		const change = {
			tag: { keyTag: (ds.data.keyTag + 1) & 0xffff },
			algorithm: { algorithm: 14 },
			digest: { digest: Uint8Array.from(ds.data.digest, (octet, i) => (i === 0 ? octet ^ 1 : octet)) }
		}[field];
		expect(matched([{ ...ds, data: { ...ds.data, ...change } }])).toEqual([]);
	});

	it("takes the digest over the owner name and the rdata", () => {
		const ds = signer.ds(2);
		const elsewhere = new Uint8Array(dsDigest("example.net.", signer.key.data, 2));
		expect(matched([{ ...ds, data: { ...ds.data, digest: elsewhere } }])).toEqual([]);
		expect(keys.match("EXAMPLE.ORG.", [ds], [entry])).toEqual([entry]);
	});

	it("keeps the named keys of several, in their order", () => {
		const second = createSigner({ zone, algorithm: 15, clock });
		const third = createSigner({ zone, algorithm: 13, clock });
		const loaded = keys.load([signer.key, second.key, third.key]);
		expect(keys.match(zone, [third.ds(2), signer.ds(4)], loaded)).toEqual([loaded[0], loaded[2]]);
		expect(keys.match(zone, [], loaded)).toEqual([]);
	});

	it("matches the DS record of RFC 4034 section 5.4", () => {
		const publicKey = new Uint8Array(
			Buffer.from(
				"AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
				"base64"
			)
		);
		// Algorithm 5 is one we don't load: the entry is put together by hand.
		const record = dnskey({ flags: 256, algorithm: 5, publicKey }, "dskey.example.com.");
		const ds = {
			name: "dskey.example.com.",
			type: type.DS,
			class: 1,
			ttl: 86400,
			data: { keyTag: 60485, algorithm: 5, digestType: 1, digest: new Uint8Array(Buffer.from("2BB183AF5F22588179A53B0A98631FAD1A292118", "hex")) }
		};
		const hand = { tag: 60485, algorithm: 5, record };
		expect(keys.match("dskey.example.com.", [ds], [hand])).toEqual([hand]);
	});
});
