/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/sign.mjs
 *	@Date: 2026-12-23T21:21:23-08:00 (1798089683)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:21:23-08:00 (1798089683)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Signs record sets at test time, with keys made at run time. It doesn't use the code under test or the
 * codec: the canonical forms (RFC 4034 6, RFC 6840 5.1), the order, the key tag (RFC 4034 B) and the DS digest (RFC 4034
 * 5.1.4) are written here from the RFCs, for the types the tests sign.
 */

import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";

export const type = Object.freeze({ A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48 });

const HASH = { 8: "sha256", 10: "sha512", 13: "sha256", 14: "sha384", 15: null, 16: null };
const DIGEST = { 1: "sha1", 2: "sha256", 4: "sha384" };
const PAIRS = {
	8: ["rsa", { modulusLength: 2048 }],
	10: ["rsa", { modulusLength: 2048 }],
	13: ["ec", { namedCurve: "P-256" }],
	14: ["ec", { namedCurve: "P-384" }],
	15: ["ed25519", {}],
	16: ["ed448", {}]
};

/** RSA pairs are slow to make: one of each per test file, under its `id`. */
const made = new Map();

const u16 = (value) => Buffer.from([(value >> 8) & 0xff, value & 0xff]);
const u32 = (value) => Buffer.concat([u16((value >>> 16) & 0xffff), u16(value & 0xffff)]);

/** The labels of an absolute name in presentation form, `\.` and `\DDD` included. */
export function labels(name) {
	const out = [];
	let label = [];
	for (let i = 0; i < name.length; i++) {
		if (name[i] === "\\") {
			const digits = name.slice(i + 1, i + 4);
			const numbered = digits.length === 3 && [...digits].every((c) => c >= "0" && c <= "9");
			label.push(numbered ? Number(digits) : name.charCodeAt(i + 1));
			i += numbered ? 3 : 1;
		} else if (name[i] === ".") {
			if (label.length > 0) out.push(label);
			label = [];
		} else label.push(name.charCodeAt(i));
	}
	return out;
}

/** A name in wire form; upper case ASCII is lowered unless `keep`. */
function wireName(list, keep = false) {
	const parts = list.map((label) => Buffer.from([label.length, ...label.map((c) => (!keep && c >= 65 && c <= 90 ? c + 32 : c))]));
	return Buffer.concat([...parts, Buffer.from([0])]);
}

export const nameOctets = (name, keep) => wireName(labels(name), keep);

function ipv6(address) {
	const [head, tail] = address.split("::");
	const groups = (text) => (text ? text.split(":").map((g) => parseInt(g, 16)) : []);
	const left = groups(head);
	const right = groups(tail);
	const all = tail === undefined ? left : [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
	return Buffer.concat(all.map(u16));
}

/** The type bitmap of RFC 4034 4.1.2. */
function bitmap(types) {
	const windows = new Map();
	for (const t of [...types].sort((a, b) => a - b)) {
		const map = windows.get(t >> 8) ?? [];
		while (map.length <= (t & 0xff) >> 3) map.push(0);
		map[(t & 0xff) >> 3] |= 0x80 >> (t & 7);
		windows.set(t >> 8, map);
	}
	return Buffer.concat([...windows].map(([window, map]) => Buffer.from([window, map.length, ...map])));
}

/** The canonical rdata of one record. */
export function canonical(kind, data) {
	switch (kind) {
		case type.A:
			return Buffer.from(data.address.split(".").map(Number));
		case type.AAAA:
			return ipv6(data.address);
		case type.NS:
		case type.CNAME:
			return nameOctets(data.target);
		case type.SOA:
			return Buffer.concat([nameOctets(data.mname), nameOctets(data.rname), ...[data.serial, data.refresh, data.retry, data.expire, data.minimum].map(u32)]);
		case type.MX:
			return Buffer.concat([u16(data.preference), nameOctets(data.exchange)]);
		case type.TXT:
			return Buffer.concat(data.strings.map((s) => Buffer.concat([Buffer.from([s.length]), s])));
		case type.SRV:
			return Buffer.concat([u16(data.priority), u16(data.weight), u16(data.port), nameOctets(data.target)]);
		case type.NSEC:
			// RFC 6840 5.1: the next name keeps its case.
			return Buffer.concat([nameOctets(data.next, true), bitmap(data.types)]);
		case type.DNSKEY:
			return Buffer.concat([u16(data.flags), Buffer.from([data.protocol, data.algorithm]), data.publicKey]);
		case type.DS:
			return Buffer.concat([u16(data.keyTag), Buffer.from([data.algorithm, data.digestType]), data.digest]);
		default:
			throw new Error(`sign helper: no canonical form for type ${kind}`);
	}
}

/** RFC 4034 appendix B. */
export function keyTag(data) {
	const rdata = canonical(type.DNSKEY, data);
	let sum = 0;
	for (let i = 0; i < rdata.length; i++) sum += i & 1 ? rdata[i] : rdata[i] << 8;
	sum += (sum >>> 16) & 0xffff;
	return sum & 0xffff;
}

export const dsDigest = (owner, data, digestType) =>
	createHash(DIGEST[digestType]).update(nameOctets(owner)).update(canonical(type.DNSKEY, data)).digest();

/**
 * The octets an RRSIG signs (RFC 4034 3.1.8.1).
 * @param {object[]} records - one record set
 * @param {object} rrsig - RRSIG rdata; its signature is not read
 * @param {string} [owner] - the name signed: the records' own, or the wildcard they were expanded from
 */
export function signedData(records, rrsig, owner = records[0].name) {
	const head = Buffer.concat([
		u16(rrsig.typeCovered),
		Buffer.from([rrsig.algorithm, rrsig.labels]),
		u32(rrsig.originalTtl),
		u32(rrsig.expiration),
		u32(rrsig.inception),
		u16(rrsig.keyTag),
		nameOctets(rrsig.signerName)
	]);
	const { type: kind, class: klass } = records[0];
	const rdatas = records.map((record) => canonical(kind, record.data)).sort(Buffer.compare);
	const each = rdatas
		.filter((rdata, i) => i === 0 || Buffer.compare(rdata, rdatas[i - 1]) !== 0)
		.map((rdata) => Buffer.concat([nameOctets(owner), u16(kind), u16(klass), u32(rrsig.originalTtl), u16(rdata.length), rdata]));
	return Buffer.concat([head, ...each]);
}

/** The DNSKEY public key field of a JWK (RFC 3110 2, RFC 6605 4, RFC 8080 3). */
function publicKey(jwk) {
	const part = (value) => Buffer.from(value, "base64url");
	if (jwk.kty === "RSA") {
		const e = part(jwk.e);
		return new Uint8Array(Buffer.concat([Buffer.from([e.length]), e, part(jwk.n)]));
	}
	return new Uint8Array(jwk.kty === "EC" ? Buffer.concat([part(jwk.x), part(jwk.y)]) : part(jwk.x));
}

/**
 * @param {{ zone: string, algorithm: number, clock: { wall: () => number }, flags?: number, id?: string }} options - two
 *   RSA signers with the same `id` share their key
 */
export function createSigner({ zone, algorithm, clock, flags = 257, id = "" }) {
	const [kind, options] = PAIRS[algorithm];
	let pair = kind === "rsa" ? made.get(`${algorithm}/${id}`) : undefined;
	if (!pair) {
		pair = generateKeyPairSync(kind, options);
		if (kind === "rsa") made.set(`${algorithm}/${id}`, pair);
	}
	const data = { flags, protocol: 3, algorithm, publicKey: publicKey(pair.publicKey.export({ format: "jwk" })) };
	const key = { name: zone, type: type.DNSKEY, class: 1, ttl: 3600, data };

	/** The signature of `octets`, as the RRSIG record holds it. */
	const signOctets = (octets) => new Uint8Array(cryptoSign(HASH[algorithm], octets, { key: pair.privateKey, dsaEncoding: "ieee-p1363" }));

	return {
		key,
		signOctets,
		ds(digestType) {
			const rdata = { keyTag: keyTag(data), algorithm, digestType, digest: new Uint8Array(dsDigest(zone, data, digestType)) };
			return { name: zone, type: type.DS, class: 1, ttl: 3600, data: rdata };
		},
		/**
		 * @param {object[]} records
		 * @param {object} [wrong] - every option is for making the RRSIG record wrong or special; `wildcard` is the wildcard
		 *   name the set was expanded from
		 */
		sign(records, { labels: count, inception, expiration, ttl, tag, signer, wildcard } = {}) {
			const [first] = records;
			const list = labels(wildcard ?? first.name);
			const star = list.length > 0 && list[0].length === 1 && list[0][0] === 42;
			const rrsig = {
				typeCovered: first.type,
				algorithm,
				labels: count ?? list.length - (star ? 1 : 0),
				originalTtl: ttl ?? first.ttl,
				expiration: (expiration ?? clock.wall() + 86_400) >>> 0,
				inception: (inception ?? clock.wall() - 3600) >>> 0,
				keyTag: tag ?? keyTag(data),
				signerName: signer ?? zone
			};
			rrsig.signature = signOctets(signedData(records, rrsig, wildcard ?? first.name));
			return { name: first.name, type: type.RRSIG, class: first.class, ttl: first.ttl, data: rrsig };
		}
	};
}
