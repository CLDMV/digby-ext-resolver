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
 * 5.1.4) are written here from the RFCs, for the types the tests sign. Whole zones are signed with NSEC (RFC 4035 2) or NSEC3 (RFC
 * 5155 7), and `prove` picks what a right server would send; their order, hash and base32 are written here too.
 */

import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";

export const type = Object.freeze({ A: 1, NS: 2, CNAME: 5, SOA: 6, HINFO: 13, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DNAME: 39, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, NSEC3: 50, NSEC3PARAM: 51 });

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

/** What NSEC3 and NSEC3PARAM rdata begin with (RFC 5155 3.2, 4.2). */
const nsec3Head = (data) =>
	Buffer.concat([Buffer.from([data.hashAlgorithm, data.flags]), u16(data.iterations), Buffer.from([data.salt.length, ...data.salt])]);

/** The canonical rdata of one record. */
export function canonical(kind, data) {
	switch (kind) {
		case type.A:
			return Buffer.from(data.address.split(".").map(Number));
		case type.AAAA:
			return ipv6(data.address);
		case type.NS:
		case type.CNAME:
		case type.DNAME:
			return nameOctets(data.target);
		case type.SOA:
			return Buffer.concat([nameOctets(data.mname), nameOctets(data.rname), ...[data.serial, data.refresh, data.retry, data.expire, data.minimum].map(u32)]);
		case type.MX:
			return Buffer.concat([u16(data.preference), nameOctets(data.exchange)]);
		case type.HINFO:
		case type.TXT:
			return Buffer.concat(data.strings.map((s) => Buffer.concat([Buffer.from([s.length]), s])));
		case type.SRV:
			return Buffer.concat([u16(data.priority), u16(data.weight), u16(data.port), nameOctets(data.target)]);
		case type.NSEC:
			// RFC 6840 5.1: the next name keeps its case.
			return Buffer.concat([nameOctets(data.next, true), bitmap(data.types)]);
		case type.NSEC3:
			return Buffer.concat([nsec3Head(data), Buffer.from([data.nextHashed.length, ...data.nextHashed]), bitmap(data.types)]);
		case type.NSEC3PARAM:
			return nsec3Head(data);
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

/* ---- whole zones. Names here hold no escaped dots. ---- */

/** A name's labels from the top down, in lower case. */
const downward = (name) => labels(name).map((label) => Buffer.from(label.map((c) => (c >= 65 && c <= 90 ? c + 32 : c)))).reverse();

/** Canonical order (RFC 4034 6.1). */
export function order(a, b) {
	const left = downward(a);
	const right = downward(b);
	for (let i = 0; i < Math.min(left.length, right.length); i++) {
		const by = Buffer.compare(left[i], right[i]);
		if (by !== 0) return Math.sign(by);
	}
	return Math.sign(left.length - right.length);
}

const lowered = (name) => name.toLowerCase();
const parent = (name) => name.slice(name.indexOf(".") + 1) || ".";
const under = (label, name) => (name === "." ? `${label}.` : `${label}.${name}`);

const DIGITS = "0123456789abcdefghijklmnopqrstuv";

/** Base32 with the extended hex alphabet, unpadded (RFC 4648 7). */
export function base32(octets) {
	let bits = 0;
	let held = 0;
	let out = "";
	for (const octet of octets) {
		held = ((held << 8) | octet) & 0xfff;
		bits += 8;
		for (; bits >= 5; bits -= 5) out += DIGITS[(held >> (bits - 5)) & 31];
	}
	return bits > 0 ? out + DIGITS[(held << (5 - bits)) & 31] : out;
}

/** RFC 5155 5. */
export function hashed(name, salt, iterations) {
	let digest = createHash("sha1").update(nameOctets(name)).update(salt).digest();
	for (let i = 0; i < iterations; i++) digest = createHash("sha1").update(digest).update(salt).digest();
	return digest;
}

/** The records that aren't signatures or denials, by owner. */
function owners(records) {
	const out = new Map();
	for (const record of records) {
		if ([type.RRSIG, type.NSEC, type.NSEC3].includes(record.type)) continue;
		const key = lowered(record.name);
		if (!out.has(key)) out.set(key, []);
		out.get(key).push(record);
	}
	return out;
}

/** The apex, the zone cuts and DNAME owners, and how a name lies to them. */
function shape(records) {
	const apex = lowered(records.find((record) => record.type === type.SOA).name);
	const names = owners(records);
	const has = (name, kind) => (names.get(lowered(name)) ?? []).some((record) => record.type === kind);
	const cut = (name) => lowered(name) !== apex && has(name, type.NS);
	/** The names above `name`, up to and including the apex, nearest first. */
	const above = (name) => {
		const out = [];
		for (let at = lowered(name); at !== apex && at !== "."; ) out.push((at = parent(at)));
		return out;
	};
	const occluded = (name) => above(name).some(cut);
	const authoritative = [...names.keys()].filter((name) => !occluded(name));
	return { apex, names, has, cut, above, occluded, authoritative };
}

const sameType = (records) => Map.groupBy(records, (record) => record.type);

/**
 * @param {object[]} records - the unsigned zone, one SOA among them
 * @param {{ signer: object, denial: "nsec"|{ salt: Uint8Array, iterations: number, optout?: boolean } }} options
 * @returns {object[]} the records, their RRSIGs, and the NSEC or NSEC3 records with theirs
 */
export function signZone(records, { signer, denial }) {
	const { apex, names, cut, above, authoritative } = shape(records);
	const ttl = records.find((record) => record.type === type.SOA).data.minimum;
	const out = [...records];
	/** The signed types of a name: at a cut only DS is the zone's (RFC 4035 2.2). */
	const signed = new Map();
	for (const name of authoritative) {
		const sets = [...sameType(names.get(name))].filter(([kind]) => !cut(name) || kind === type.DS);
		signed.set(
			name,
			sets.map(([kind]) => kind)
		);
		for (const [, set] of sets) out.push(signer.sign(set));
	}
	/** The types a bitmap names: at a cut NS and DS, nothing of the glue. */
	const listed = (name) => [...new Set((names.get(name) ?? []).map((record) => record.type))].filter((kind) => !cut(name) || kind === type.NS || kind === type.DS);
	const push = (record) => out.push(record, signer.sign([record]));

	if (denial === "nsec") {
		const chain = [...authoritative].sort(order);
		for (const [i, name] of chain.entries()) {
			const data = { next: chain[(i + 1) % chain.length], types: [...listed(name), type.RRSIG, type.NSEC].sort((a, b) => a - b) };
			push({ name, type: type.NSEC, class: 1, ttl, data });
		}
		return out;
	}

	const { salt, iterations, optout = false } = denial;
	const chain = new Set();
	for (const name of authoritative) {
		// An unsigned delegation is left out with opt-out, and so is a name that only leads to such (RFC 5155 7.1).
		if (optout && cut(name) && !signed.get(name).includes(type.DS)) continue;
		chain.add(name);
		for (const up of above(name)) chain.add(up);
	}
	const entries = [...chain].map((name) => ({ name, hash: hashed(name, salt, iterations) })).sort((a, b) => Buffer.compare(a.hash, b.hash));
	for (const [i, { name, hash }] of entries.entries()) {
		const types = [...listed(name), ...(signed.get(name)?.length ? [type.RRSIG] : [])].sort((a, b) => a - b);
		const nextHashed = new Uint8Array(entries[(i + 1) % entries.length].hash);
		const data = { hashAlgorithm: 1, flags: optout ? 1 : 0, iterations, salt: new Uint8Array(salt), nextHashed, types };
		push({ name: under(base32(hash), apex), type: type.NSEC3, class: 1, ttl, data });
	}
	return out;
}

/** The signed record sets of a signed zone, each with the label count of its RRSIG. */
export function signedSets(zone) {
	const signatures = zone.filter((record) => record.type === type.RRSIG);
	const out = [];
	for (const group of Map.groupBy(zone, (record) => `${lowered(record.name)} ${record.type}`).values()) {
		const [{ name, type: kind }] = group;
		const signature = signatures.find((record) => lowered(record.name) === lowered(name) && record.data.typeCovered === kind);
		if (kind !== type.RRSIG && signature) out.push({ name, type: kind, records: group, labels: signature.data.labels, signature });
	}
	return out;
}

/**
 * The NSEC or NSEC3 sets a right server sends beside its answer for `name` and `type`: the proof that there's no such name
 * or type, the proof under a wildcard answer, or, at and below a zone cut, the proof that there is no DS.
 * @param {object[]} zone - from signZone
 */
export function prove(zone, name, kind) {
	const { has, cut, above, apex, authoritative } = shape(zone);
	const sets = signedSets(zone);
	let asked = lowered(name);
	// The highest cut at or above the name: what is below it is the child's.
	const at = [asked, ...above(asked)].reverse().find(cut);
	if (at && !(at === asked && kind === type.DS)) asked = at;
	if (above(asked).some((other) => has(other, type.DNAME))) return [];

	const exists = (other) => authoritative.some((owner) => owner === other || above(owner).includes(other));
	const picked = (...found) => [...new Set(found.filter(Boolean))];
	const nsec = sets.filter((set) => set.type === type.NSEC);
	if (nsec.length > 0) {
		const match = (other) => nsec.find((set) => lowered(set.name) === other);
		const cover = (other) =>
			nsec.find(({ name: owner, records: [{ data }] }) => order(owner, other) < 0 && (order(data.next, owner) <= 0 || order(other, data.next) < 0));
		if (match(asked)) return [match(asked)];
		if (exists(asked)) return picked(cover(asked));
		const star = under("*", above(asked).find(exists) ?? apex);
		return picked(cover(asked), match(star) ?? cover(star));
	}

	const nsec3 = sets.filter((set) => set.type === type.NSEC3);
	const { salt, iterations } = nsec3[0].records[0].data;
	const entries = nsec3.map((set) => {
		const label = lowered(set.name).split(".")[0];
		return { set, label, next: base32(set.records[0].data.nextHashed) };
	});
	// The base32 text orders as the hashes do (RFC 5155 1.3).
	const hash = (other) => base32(hashed(other, salt, iterations));
	const match = (other) => entries.find(({ label }) => label === hash(other))?.set;
	const cover = (other) => {
		const h = hash(other);
		return entries.find(({ label, next }) => (label < next ? label < h && h < next : label < h || h < next))?.set;
	};
	if (match(asked)) return [match(asked)];
	let closer = asked;
	while (!match(parent(closer))) closer = parent(closer);
	const star = under("*", parent(closer));
	return picked(match(parent(closer)), cover(closer), match(star) ?? cover(star));
}
