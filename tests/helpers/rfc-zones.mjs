/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/rfc-zones.mjs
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
 * @fileoverview The example zones of RFC 4035 appendix A (NSEC) and RFC 5155 appendix A (NSEC3), unsigned, and the chains
 * those RFCs print for them. The addresses are theirs: they are part of the signed data.
 */

import { SALT, record } from "./denial-sets.mjs";
import { type } from "./sign.mjs";

const { A, NS, SOA, HINFO, MX, AAAA, DS, NSEC, DNSKEY, NSEC3PARAM, RRSIG } = type;

const soa = (serial) =>
	record("example.", SOA, { mname: "ns1.example.", rname: "bugs.x.w.example.", serial, refresh: 3600, retry: 300, expire: 3600000, minimum: 3600 });
const a = (name, address) => record(name, A, { address });
const aaaa = (name, address) => record(name, AAAA, { address });
const ns = (name, target) => record(name, NS, { target });
const mx = (name, exchange) => record(name, MX, { preference: 1, exchange });
const hinfo = (name, os) => record(name, HINFO, { strings: [Buffer.from("KLH-10"), Buffer.from(os)] });
const ds = (name, keyTag, digest) => record(name, DS, { keyTag, algorithm: 5, digestType: 1, digest: Uint8Array.from(Buffer.from(digest, "hex")) });
/* The keys' own octets aren't what these rows are about. */
const dnskey = (flags, last) => record("example.", DNSKEY, { flags, protocol: 3, algorithm: 5, publicKey: Uint8Array.from([1, 3, last]) });

const common = () => [
	ns("example.", "ns1.example."),
	ns("example.", "ns2.example."),
	mx("example.", "xx.example."),
	dnskey(256, 1),
	dnskey(257, 2),
	ns("a.example.", "ns1.a.example."),
	ns("a.example.", "ns2.a.example."),
	a("ns1.a.example.", "192.0.2.5"),
	a("ns2.a.example.", "192.0.2.6"),
	a("ai.example.", "192.0.2.9"),
	hinfo("ai.example.", "ITS"),
	aaaa("ai.example.", "2001:db8::f00:baa9"),
	a("ns1.example.", "192.0.2.1"),
	a("ns2.example.", "192.0.2.2"),
	mx("*.w.example.", "ai.example."),
	mx("x.w.example.", "xx.example."),
	mx("x.y.w.example.", "xx.example."),
	a("xx.example.", "192.0.2.10"),
	hinfo("xx.example.", "TOPS-20"),
	aaaa("xx.example.", "2001:db8::f00:baaa")
];

/** RFC 4035 appendix A, without its RRSIG and NSEC records. */
export const zone4035 = () => [
	soa(1081539377),
	...common(),
	ds("a.example.", 57855, "636b"),
	ns("b.example.", "ns1.b.example."),
	ns("b.example.", "ns2.b.example."),
	a("ns1.b.example.", "192.0.2.7"),
	a("ns2.b.example.", "192.0.2.8")
];

/** RFC 5155 appendix A, without its RRSIG and NSEC3 records. */
export const zone5155 = () => [
	soa(1),
	...common(),
	record("example.", NSEC3PARAM, { hashAlgorithm: 1, flags: 0, iterations: 12, salt: SALT }),
	a("2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.", "192.0.2.127"),
	ds("a.example.", 58470, "3079f1593ebad6dc121e202a8b766a6a4837206c"),
	ns("c.example.", "ns1.c.example."),
	ns("c.example.", "ns2.c.example."),
	a("ns1.c.example.", "192.0.2.7"),
	a("ns2.c.example.", "192.0.2.8")
];

/** The NSEC records RFC 4035 appendix A prints: owner, next, types. */
export const CHAIN_4035 = [
	["example.", "a.example.", [NS, SOA, MX, RRSIG, NSEC, DNSKEY]],
	["a.example.", "ai.example.", [NS, DS, RRSIG, NSEC]],
	["ai.example.", "b.example.", [A, HINFO, AAAA, RRSIG, NSEC]],
	["b.example.", "ns1.example.", [NS, RRSIG, NSEC]],
	["ns1.example.", "ns2.example.", [A, RRSIG, NSEC]],
	["ns2.example.", "*.w.example.", [A, RRSIG, NSEC]],
	["*.w.example.", "x.w.example.", [MX, RRSIG, NSEC]],
	["x.w.example.", "x.y.w.example.", [MX, RRSIG, NSEC]],
	["x.y.w.example.", "xx.example.", [MX, RRSIG, NSEC]],
	["xx.example.", "example.", [A, HINFO, AAAA, RRSIG, NSEC]]
];

/** The sets RFC 4035 appendix A signs, beside the NSEC ones. */
export const SIGNED_4035 = [
	"example. SOA", "example. NS", "example. MX", "example. DNSKEY", "a.example. DS", "ai.example. A", "ai.example. HINFO",
	"ai.example. AAAA", "ns1.example. A", "ns2.example. A", "*.w.example. MX", "x.w.example. MX", "x.y.w.example. MX",
	"xx.example. A", "xx.example. HINFO", "xx.example. AAAA"
];

/** RFC 5155 appendix A: the hashes of the names. */
export const HASHES = {
	"example.": "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
	"a.example.": "35mthgpgcu1qg68fab165klnsnk3dpvl",
	"ai.example.": "gjeqe526plbf1g8mklp59enfd789njgi",
	"ns1.example.": "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
	"ns2.example.": "q04jkcevqvmu85r014c7dkba38o0ji5r",
	"w.example.": "k8udemvp1j2f7eg6jebps17vp3n8i58h",
	"*.w.example.": "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
	"x.w.example.": "b4um86eghhds6nea196smvmlo4ors995",
	"y.w.example.": "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
	"x.y.w.example.": "2vptu5timamqttgl4luu9kg21e0aor3s",
	"xx.example.": "t644ebqk9bibcna874givr6joj62mlhv",
	"2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.": "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
	/* appendix B */
	"c.x.w.example.": "0va5bpr2ou0vk0lbqeeljri88laipsfh",
	"*.x.w.example.": "92pqneegtaue7pjatc3l3qnk738c6v5m",
	"c.example.": "4g6p9u5gvfshp30pqecj98b3maqbn1ck",
	"z.w.example.": "qlu7gtfaeh0ek0c05ksfhdpbcgglbe03"
};

/** The NSEC3 records of RFC 5155 appendix A, all with opt-out, 12 iterations: owner's name, types; in hash order. */
export const CHAIN_5155 = [
	["example.", [MX, DNSKEY, NS, SOA, NSEC3PARAM, RRSIG]],
	["ns1.example.", [A, RRSIG]],
	["x.y.w.example.", [MX, RRSIG]],
	["a.example.", [NS, DS, RRSIG]],
	["x.w.example.", [MX, RRSIG]],
	["ai.example.", [HINFO, A, AAAA, RRSIG]],
	["y.w.example.", []],
	["w.example.", []],
	["2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.", [A, RRSIG]],
	["ns2.example.", [A, RRSIG]],
	["*.w.example.", [MX, RRSIG]],
	["xx.example.", [HINFO, A, AAAA, RRSIG]]
];

/** The sets RFC 5155 appendix A signs, beside the NSEC3 ones. */
export const SIGNED_5155 = [
	"example. SOA", "example. NS", "example. MX", "example. DNSKEY", "example. NSEC3PARAM",
	"2t7b4g4vsa5smi47k61mv5bv1a22bojr.example. A", "a.example. DS", "ai.example. A", "ai.example. HINFO", "ai.example. AAAA",
	"ns1.example. A", "ns2.example. A", "*.w.example. MX", "x.w.example. MX", "x.y.w.example. MX", "xx.example. A",
	"xx.example. HINFO", "xx.example. AAAA"
];
