/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/verify.test.vitest.mjs
 *	@Date: 2026-12-23T21:22:55-08:00 (1798089775)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:22:55-08:00 (1798089775)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/verify.mjs: is this record set signed by this key?
 */

import { verify as cryptoVerify } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { readKey } from "../src/lib/dnskey.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { vectors } from "../src/lib/vectors.mjs";
import { createVerify } from "../src/lib/verify.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { createSigner, type } from "./helpers/sign.mjs";

const zone = "example.org.";
const WALL = 1_790_000_000;
const WRAP = 2 ** 32;
const clock = createClock({ wall: WALL });
let keys;
let signer;
let verify;
let entry;

beforeAll(async () => {
	keys = createKeys();
	await keys.prove();
	signer = createSigner({ zone, algorithm: 13, clock });
	verify = createVerify({ clock, keys });
	[entry] = keys.load([signer.key]);
});

const record = (name, kind, data, ttl = 3600) => ({ name, type: kind, class: 1, ttl, data });
const a = (address, name = "www.example.org.") => record(name, type.A, { address });
const set = () => [a("10.0.10.7"), a("10.0.10.8")];

/** Check `records` against a signature of them; `over` replaces parts of what is checked. */
function check(records = set(), over = {}, options = {}) {
	const signature = over.signature ?? signer.sign(records, options);
	return (over.verify ?? verify).check({}, { owner: records[0]?.name ?? "www.example.org.", type: type.A, records, zone, key: entry, ...over, signature });
}

const good = (until, wildcard = false) => ({ ok: true, reason: null, wildcard, until });
const no = (reason) => ({ ok: false, reason, wildcard: false, until: null });

const flip = (octets, at = 0) => Uint8Array.from(octets, (octet, i) => (i === at ? octet ^ 1 : octet));

/** The set with one thing about one record changed. */
const changed = (records) => {
	const [first, ...rest] = records;
	const data = first.type === type.MX ? { ...first.data, preference: first.data.preference + 1 } : { address: "10.0.10.99" };
	return [{ ...first, data }, ...rest];
};

describe.each([8, 10, 13, 14, 15, 16])("algorithm %i", (algorithm) => {
	const published = vectors.find((vector) => vector.algorithm === algorithm);

	/** The published set and a set of our own, each with its key. */
	function cases() {
		const own = createSigner({ zone, algorithm, clock });
		const other = createSigner({ zone, algorithm, clock, id: "other" });
		const records = set();
		const [first] = published.records;
		return [
			{
				owner: first.name,
				type: first.type,
				records: published.records,
				signature: published.signature,
				zone: published.zone,
				// The key of RFC 5702 6.1 has 512 bits: load() leaves it out.
				key: readKey(published.key, { sizes: false }),
				dates: false
			},
			{ owner: "www.example.org.", type: type.A, records, signature: own.sign(records), zone, key: keys.load([own.key])[0], dates: true }
		].map((given) => ({ given, other: keys.load([other.key])[0].key }));
	}

	it("says ok for the published signature and for one of our own", async () => {
		for (const { given } of cases()) {
			const answer = await verify.check({}, given);
			expect(answer).toMatchObject({ ok: true, reason: null, wildcard: false });
			expect(answer.until).toBe(WALL + ((given.signature.data.expiration - WALL) | 0));
			expect(Object.isFrozen(answer)).toBe(true);
		}
	});

	it.each(["signature", "record", "TTL of the RRSIG", "key"])("says no with one change in the %s", async (part) => {
		for (const { given, other } of cases()) {
			const { signature } = given;
			const altered = {
				signature: { signature: { ...signature, data: { ...signature.data, signature: flip(signature.data.signature) } } },
				record: { records: changed(given.records) },
				"TTL of the RRSIG": { signature: { ...signature, data: { ...signature.data, originalTtl: signature.data.originalTtl + 1 } } },
				key: { key: { ...given.key, key: other } }
			}[part];
			expect(await verify.check({}, { ...given, ...altered })).toEqual(no("signature"));
		}
	});
});

describe("dates", () => {
	it.each([
		["ended as long ago as the grace", { expiration: WALL - 300 }, good(WALL - 300)],
		["ended a second longer ago", { expiration: WALL - 301 }, no("expired")],
		["begins as far ahead as the grace", { inception: WALL + 300 }, good(WALL + 86_400)],
		["begins a second further ahead", { inception: WALL + 301 }, no("early")]
	])("a signature that %s", async (_name, options, expected) => {
		const run = vi.fn(cryptoVerify);
		expect(await check(set(), { verify: createVerify({ clock, keys, run }) }, options)).toEqual(expected);
		expect(run).toHaveBeenCalledTimes(expected.ok ? 1 : 0);
	});

	const at = (wall) => createVerify({ clock: createClock({ wall }), keys });

	it.each([
		["before", WRAP - 100],
		["after", WRAP + 500]
	])("reads a signature that spans the 2106 wrap, with the clock %s it", async (_name, wall) => {
		const options = { inception: WRAP - 200, expiration: 1000 };
		expect(await check(set(), { verify: at(wall) }, options)).toEqual(good(WRAP + 1000));
	});

	it("says expired and early across the wrap", async () => {
		const options = { inception: WRAP - 200, expiration: 1000 };
		expect(await check(set(), { verify: at(WRAP + 1301) }, options)).toEqual(no("expired"));
		expect(await check(set(), { verify: at(WRAP - 501) }, options)).toEqual(no("early"));
		// An inception that has wrapped, with the clock still before the wrap.
		expect(await check(set(), { verify: at(WRAP - 500) }, { inception: 100, expiration: 5000 })).toEqual(no("early"));
	});

	it("does not look at them with dates: false, and at everything else", async () => {
		const over = { dates: false };
		expect(await check(set(), over, { expiration: WALL - 5000 })).toEqual(good(WALL - 5000));
		expect(await check(set(), over, { inception: WALL + 5000 })).toEqual(good(WALL + 86_400));
		expect(await check(set(), over, { signer: "example.net." })).toEqual(no("signature"));
	});

	it.each([undefined, null, 0])("looks at them with dates: %s", async (dates) => {
		expect(await check(set(), { dates }, { expiration: WALL - 5000 })).toEqual(no("expired"));
	});
});

describe("what has to hold before anything is checked", () => {
	const wrong = [
		["the RRSIG's owner is another", "signature", (s) => ({ signature: { ...s.signature, name: "web.example.org." } })],
		["a record's owner is another", "signature", (s) => ({ records: [s.records[0], a("10.0.10.8", "web.example.org.")] })],
		["a record's class is another", "signature", (s) => ({ records: [s.records[0], { ...s.records[1], class: 3 }] })],
		["a record's type is another", "signature", (s) => ({ records: [s.records[0], record("www.example.org.", type.TXT, { address: "10.0.10.8" })] })],
		["the RRSIG covers another type", "signature", (s) => ({ signature: { ...s.signature, data: { ...s.signature.data, typeCovered: type.AAAA } } })],
		["the signature record is no RRSIG", "signature", (s) => ({ signature: { ...s.signature, type: type.TXT } })],
		["the set is empty", "signature", () => ({ records: [] })],
		["the signer is not the zone", "signature", (s) => ({ signature: signer.sign(s.records, { signer: "example.net." }) })],
		["the key is of another algorithm", "key", () => ({ key: { ...entry, algorithm: 14 } })],
		["the key has another tag", "key", (s) => ({ signature: signer.sign(s.records, { tag: (entry.tag + 1) & 0xffff }) })],
		["the key is another zone's", "key", () => ({ key: { ...entry, record: { ...entry.record, name: "example.net." } } })],
		["the key is of another class", "key", () => ({ key: { ...entry, record: { ...entry.record, class: 3 } } })],
		["the RRSIG counts more labels than the owner has", "signature", (s) => ({ signature: signer.sign(s.records, { labels: 4 }) })],
		["the wildcard would be above the zone", "signature", (s) => ({ signature: signer.sign(s.records, { wildcard: "*.org." }) })]
	];

	it.each(wrong)("%s: %s, and the signature is not checked", async (_name, reason, change) => {
		const run = vi.fn(cryptoVerify);
		const records = set();
		const signature = signer.sign(records);
		const given = { owner: "www.example.org.", type: type.A, records, signature, zone, key: entry };
		const watched = createVerify({ clock, keys, run });
		expect(await watched.check({}, { ...given, ...change({ records, signature }) })).toEqual(no(reason));
		expect(run).not.toHaveBeenCalled();
		expect(await watched.check({}, given)).toEqual(good(WALL + 86_400));
	});

	it.each(["badexample.org.", "org.", "www.example.net."])("the owner %s is not the zone or below it", async (name) => {
		const run = vi.fn(cryptoVerify);
		expect(await check([a("10.0.10.7", name)], { verify: createVerify({ clock, keys, run }) })).toEqual(no("signature"));
		expect(run).not.toHaveBeenCalled();
	});

	it.each([zone, "a.b.example.org."])("the owner %s is", async (name) => {
		expect(await check([a("10.0.10.7", name)])).toEqual(good(WALL + 86_400));
	});
});

describe("the records that are signed", () => {
	it("may come in another order", async () => {
		const records = [a("10.0.10.7"), a("10.0.10.8"), a("10.0.10.9")];
		const signature = signer.sign(records);
		expect(await check([...records].reverse(), { signature })).toEqual(good(WALL + 86_400));
		expect(await check([records[1], records[0], records[2]], { signature })).toEqual(good(WALL + 86_400));
	});

	it("may hold one twice", async () => {
		const [first, second] = set();
		const signature = signer.sign([first, second]);
		expect(await check([first, second, first], { signature })).toEqual(good(WALL + 86_400));
	});

	it("are signed with the RRSIG's original TTL, whatever TTL they arrive with", async () => {
		const records = set();
		const signature = signer.sign(records);
		const older = records.map((one) => ({ ...one, ttl: 17 }));
		expect(await check(older, { signature })).toEqual(good(WALL + 86_400));
	});

	const upper = [
		["the owner", type.A, () => [a("10.0.10.7", "WWW.Example.ORG.")], () => [a("10.0.10.7")]],
		["an SRV target", type.SRV, (name = "host.example.org.") => [record("www.example.org.", type.SRV, { priority: 1, weight: 1, port: 53, target: name })]],
		["an MX exchange", type.MX, (name = "mail.example.org.") => [record("www.example.org.", type.MX, { preference: 10, exchange: name })]]
	];

	it.each(upper)("upper case in %s does not matter", async (_name, kind, make, plain) => {
		const signed = plain ? plain() : make();
		const received = plain ? make() : make(signed[0].data[kind === type.SRV ? "target" : "exchange"].toUpperCase());
		const signature = signer.sign(signed);
		expect(await check(received, { type: kind, signature: { ...signature, name: received[0].name } })).toEqual(good(WALL + 86_400));
		// The RRSIG in one case, the records and the owner asked for in another.
		expect(await check(received, { type: kind, signature })).toEqual(good(WALL + 86_400));
	});

	it("keeps the case of an NSEC next name", async () => {
		const nsec = (next) => [record("www.example.org.", type.NSEC, { next, types: [type.A, type.RRSIG, type.NSEC] })];
		const signature = signer.sign(nsec("Zed.Example.org."));
		expect(await check(nsec("Zed.Example.org."), { type: type.NSEC, signature })).toEqual(good(WALL + 86_400));
		expect(await check(nsec("zed.example.org."), { type: type.NSEC, signature })).toEqual(no("signature"));
	});

	it("takes upper case in the RRSIG's signer name", async () => {
		const records = set();
		const signature = signer.sign(records, { signer: "Example.ORG." });
		expect(await check(records, { signature })).toEqual(good(WALL + 86_400));
	});
});

describe("labels and wildcards", () => {
	const until = WALL + 86_400;
	const nsec = () => [record("*.example.org.", type.NSEC, { next: "www.example.org.", types: [type.TXT, type.RRSIG, type.NSEC] })];
	const txt = () => [record("*.example.org.", type.TXT, { strings: [new Uint8Array([120])] })];

	it.each([
		["NSEC", type.NSEC, nsec],
		["TXT", type.TXT, txt]
	])("a genuine %s record at *.example.org. is no expansion", async (_name, kind, make) => {
		const records = make();
		const signature = signer.sign(records);
		expect(signature.data.labels).toBe(2);
		expect(await check(records, { type: kind, signature })).toEqual(good(until));
	});

	it.each(["a.b.example.org.", "*.a.example.org.", "www.example.org."])("%s expanded from *.example.org. is", async (name) => {
		const records = [a("10.0.10.7", name)];
		const signature = signer.sign(records, { wildcard: "*.example.org." });
		expect(await check(records, { signature })).toEqual(good(until, true));
	});

	it("counts a label with an escaped dot as one", async () => {
		const records = [a("10.0.10.7", "a\\.b.example.org.")];
		const signature = signer.sign(records);
		expect(signature.data.labels).toBe(3);
		expect(await check(records, { signature })).toEqual(good(until));
		expect(await check(records, { signature: signer.sign(records, { labels: 4 }) })).toEqual(no("signature"));
	});

	it("does not count the leading * for the RRSIG's labels", async () => {
		const records = txt();
		expect(await check(records, { type: type.TXT, signature: signer.sign(records, { labels: 3 }) })).toEqual(no("signature"));
	});
});

describe("a set that can't be put into its signed form", () => {
	const pointer = new Uint8Array([0xc0, 0x0c, 0xc0, 0x0c]);
	const raw = [
		["MINFO", 14, pointer],
		["RP", 17, pointer],
		["AFSDB", 18, new Uint8Array([0, 1, 0xc0, 0x0c])]
	];

	it.each(raw)("a %s record with a compression pointer is not signed, and another check goes on", async (_name, kind, octets) => {
		const records = [record("www.example.org.", kind, { data: octets })];
		const fine = signer.sign(set());
		const signature = { ...fine, data: { ...fine.data, typeCovered: kind } };
		let answers;
		expect(() => {
			answers = [check(records, { type: kind, signature }), check()];
		}).not.toThrow();
		const [bad, other] = await Promise.all(answers);
		expect(bad).toEqual(no("signature"));
		expect(other).toEqual(good(WALL + 86_400));
		expect(verify.status()).toEqual({ running: 0, waiting: 0 });
	});

	it.each([
		[
			"throws at once",
			() => {
				throw new Error("refused");
			}
		],
		["hands over an error", (_hash, _data, _key, _signature, done) => done(new Error("refused"))],
		["hands over an error and true", (_hash, _data, _key, _signature, done) => done(new Error("refused"), true)]
	])("says signature when the check %s, and gives the place back", async (_name, failing) => {
		let calls = 0;
		const run = (...args) => (++calls <= 3 ? failing(...args) : cryptoVerify(...args));
		const broken = createVerify({ clock, keys, run });
		const answers = await Promise.all([1, 2, 3, 4].map(() => check(set(), { verify: broken })));
		expect(answers).toEqual([no("signature"), no("signature"), no("signature"), good(WALL + 86_400)]);
		expect(broken.status()).toEqual({ running: 0, waiting: 0 });
	});
});

describe("a DNSKEY set signed by its own revoked key", () => {
	/** A set of two keys, one of them revoked, signed by `by`. */
	function revoked({ by, flags = 385 } = {}) {
		const gone = createSigner({ zone, algorithm: 13, clock, flags });
		const records = [signer.key, gone.key];
		return { record: gone.key, records, signature: (by ?? gone).sign(records) };
	}

	const own = (given) => verify.own({}, { zone, ...given });

	it("is ok when the record has the REVOKE bit and signed it", async () => {
		expect(await own(revoked())).toEqual(good(WALL + 86_400));
	});

	it("is not without the bit", async () => {
		expect(await own(revoked({ flags: 257 }))).toEqual(no("key"));
	});

	it("is not when another key signed", async () => {
		expect((await own(revoked({ by: signer }))).ok).toBe(false);
	});

	it("is not when the record isn't in the set", async () => {
		const given = revoked();
		expect(await own({ ...given, records: [signer.key] })).toEqual(no("key"));
		expect(await verify.own({}, null)).toEqual(no("key"));
		expect(await verify.own({})).toEqual(no("key"));
	});

	it("is not at another zone, or without the zone flag", async () => {
		expect(await own({ ...revoked(), zone: "example.net." })).toEqual(no("key"));
		expect(await own(revoked({ flags: 128 }))).toEqual(no("key"));
	});

	it("is not for a changed signature", async () => {
		const given = revoked();
		const signature = { ...given.signature, data: { ...given.signature.data, signature: flip(given.signature.data.signature) } };
		expect(await own({ ...given, signature })).toEqual(no("signature"));
	});

	it("never comes out of load", () => {
		expect(keys.load(revoked().records).map((loaded) => loaded.record)).toEqual([signer.key]);
	});
});
