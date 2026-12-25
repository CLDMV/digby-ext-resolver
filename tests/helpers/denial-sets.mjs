/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/denial-sets.mjs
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
 * @fileoverview Records and record sets for the denial rows, written by hand: nothing here reads the code under test.
 */

import { base32, hashed, type } from "./sign.mjs";

export const record = (name, kind, data, ttl = 3600) => ({ name, type: kind, class: 1, ttl, data });

/** The count an RRSIG has for a set that isn't made from a wildcard (RFC 4034 3.1.3). No escaped dots. */
export const countOf = (name) => name.split(".").filter((label, i) => label !== "" && !(i === 0 && label === "*")).length;

export const set = (name, kind, data, labels = countOf(name)) => ({ name, type: kind, records: [record(name, kind, data)], labels });

export const nsec = (owner, next, types, labels) => set(owner, type.NSEC, { next, types }, labels);

export const SALT = Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd]);

const DIGITS = "0123456789abcdefghijklmnopqrstuv";

/** The 20 octets of a printed hash. */
export function octetsOf(text) {
	let bits = 0n;
	for (const digit of text) bits = (bits << 5n) | BigInt(DIGITS.indexOf(digit));
	return Uint8Array.from({ length: 20 }, (_, i) => Number((bits >> BigInt(8 * (19 - i))) & 0xffn));
}

/**
 * An NSEC3 set from printed hashes.
 * @param {{ zone: string, owner: string, next: string, types: number[], flags?: number, iterations?: number, salt?: Uint8Array, algorithm?: number }} options
 */
export function nsec3({ zone, owner, next, types, flags = 0, iterations = 0, salt = SALT, algorithm = 1 }) {
	const data = { hashAlgorithm: algorithm, flags, iterations, salt, nextHashed: octetsOf(next), types };
	return set(zone === "." ? `${owner}.` : `${owner}.${zone}`, type.NSEC3, data);
}

/** The same set with other data in its records. */
export const withData = (other, change) => ({
	...other,
	records: other.records.map((one) => ({ ...one, data: { ...one.data, ...change } }))
});

/** A name's hash as printed. */
export const printed = (name, { salt = SALT, iterations = 0 } = {}) => base32(hashed(name, salt, iterations));
