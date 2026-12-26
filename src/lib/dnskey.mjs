/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/dnskey.mjs
 *	@Date: 2026-12-23T21:20:58-08:00 (1798089658)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:20:58-08:00 (1798089658)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The algorithms we check, and reading a DNSKEY record into a key node:crypto takes. An algorithm not in
 * this table is unsupported: 5 and 7 (RSA with SHA-1) are left out on purpose.
 */

import { createPublicKey } from "node:crypto";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";

/** DNSKEY flags (RFC 4034 2.1.1, RFC 5011 7). */
export const flag = Object.freeze({ zone: 0x100, revoke: 0x80, sep: 0x01 });

/** By algorithm number: the hash that is signed with, and how the public key is read. */
export const algorithms = Object.freeze({
	8: Object.freeze({ hash: "sha256", kty: "RSA" }), // RFC 5702
	10: Object.freeze({ hash: "sha512", kty: "RSA" }),
	13: Object.freeze({ hash: "sha256", kty: "EC", crv: "P-256", size: 32 }), // RFC 6605
	14: Object.freeze({ hash: "sha384", kty: "EC", crv: "P-384", size: 48 }),
	15: Object.freeze({ hash: null, kty: "OKP", crv: "Ed25519", size: 32 }), // RFC 8080
	16: Object.freeze({ hash: null, kty: "OKP", crv: "Ed448", size: 57 })
});

/**
 * A DS record of the codec's shape for a key that no parent's reply gave: the root's own, or one from a line somebody entered.
 * @param {string} name the owner
 * @param {{ keyTag: number, algorithm: number, digestType: number, digest: Uint8Array }} data
 */
export function dsRecord(name, data) {
	const { type, class: classes } = wire().constants;
	return Object.freeze({ name, type: type().DS, class: classes().IN, ttl: 0, data: Object.freeze(data) });
}

const text = (octets) => Buffer.from(octets).toString("base64url");

/** The octets without their leading zeros. */
function strip(octets) {
	let at = 0;
	while (at < octets.length && octets[at] === 0) at++;
	return octets.subarray(at);
}

/** An RSA public key (RFC 3110 2) as a JWK, or null when its sizes are outside the limits (`sizes`: of the modulus too). */
function rsa(octets, sizes) {
	let length = octets[0];
	let at = 1;
	if (length === 0) {
		length = (octets[1] << 8) | octets[2];
		at = 3;
	}
	if (!(length > 0) || length > limits.rsa.exponent || at + length >= octets.length) return null;
	const exponent = strip(octets.subarray(at, at + length));
	const modulus = strip(octets.subarray(at + length));
	if (exponent.length === 0 || modulus.length === 0) return null;
	const bits = modulus.length * 8 - (Math.clz32(modulus[0]) - 24);
	if (sizes && (bits < limits.rsa.bits.least || bits > limits.rsa.bits.most)) return null;
	return { kty: "RSA", n: text(modulus), e: text(exponent) };
}

/** The public key of an algorithm in the table as a JWK, or null when its length is wrong. */
function jwk({ kty, crv, size }, octets, sizes) {
	if (kty === "RSA") return rsa(octets, sizes);
	if (kty === "EC") return octets.length === 2 * size ? { kty, crv, x: text(octets.subarray(0, size)), y: text(octets.subarray(size)) } : null;
	return octets.length === size ? { kty, crv, x: text(octets) } : null;
}

/**
 * Read one DNSKEY record. It does not look at the REVOKE bit: keys.load() leaves such a key out, and only verify.own()
 * uses one.
 * @param {{ data: { flags: number, protocol: number, algorithm: number, publicKey: Uint8Array } }} record
 * @param {{ sizes?: boolean }} [options] - `sizes: false` takes an RSA modulus of any size: only for the published
 *   examples keys.prove() checks, one of which (RFC 5702 6.1) has 512 bits
 * @returns {Readonly<{ tag: number, algorithm: number, flags: number, record: object, key: import("node:crypto").KeyObject }>|null}
 *   null for a key that can't be used
 */
export function readKey(record, { sizes = true } = {}) {
	const { flags, protocol, algorithm, publicKey } = record.data;
	// Before key.tag, which refuses algorithm 1.
	if (!Object.hasOwn(algorithms, algorithm)) return null;
	if (protocol !== 3 || !(flags & flag.zone)) return null;
	let key;
	try {
		const read = jwk(algorithms[algorithm], publicKey, sizes);
		if (read === null) return null;
		key = createPublicKey({ key: read, format: "jwk" });
	} catch {
		return null;
	}
	return Object.freeze({ tag: wire().key.tag(record.data), algorithm, flags, record, key });
}
