/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/store.test.vitest.mjs
 *	@Date: 2026-12-23T21:10:00-08:00 (1798089000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:10:00-08:00 (1798089000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/store.mjs: kinds and their times, what is copied, what an entry counts, what is pushed out, and a random run
 * against a plain model. The rows about who may read what are in store-privacy.test.vitest.mjs.
 */

import { generateKeyPairSync, KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createStore, kinds, still } from "../src/lib/store.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createRandom } from "./helpers/random.mjs";

/** A store on a fake clock, with both sides at hand. */
function make(size = 1_000_000) {
	const clock = createClock();
	const store = createStore({ clock, size });
	return { clock, store, inside: store.for(true), outside: store.for(false) };
}

/** Put with everything that doesn't matter to the row filled in. */
const put = (half, kind, key, more = {}) => half.put(kind, key, { origin: "public", value: null, ttl: 600, ...more });
const get = (half, kind, key, origins = ["public"]) => half.get(kind, key, { origins });
/** Is it there? Read through an isolated half, so that looking changes nothing. */
const has = (store, lan, kind, key, origins = ["public"]) => store.for(lan, { isolated: true }).get(kind, key, { origins }) !== null;
/** The keys of one side, sorted. */
const keys = (store, side) =>
	store
		.entries()
		.filter((entry) => entry.side === side)
		.map((entry) => (Array.isArray(entry.key) ? entry.key.join(" ") : entry.key))
		.sort();

// With `value: null` and nothing said, an entry under a key of 10 characters counts 900 + 20 + 200 = 1,120. A size of 13,440 gives
// the outside 3,360 (three such entries) and the inside 10,080 (nine).
const A = "a.example.";
const B = "b.example.";
const C = "c.example.";
const D = "d.example.";
const E = "e.example.";

const questions = (count, from = null) => Array.from({ length: count }, (_, i) => ({ host: `ns${i}.example.com.`, from }));

/** Each kind with its least and most, in seconds, as the table of the slice has them. */
const TIMES = [
	["cut", 60, 86_400],
	["ds", null, 86_400],
	["address", 60, 86_400],
	["keys", null, 86_400],
	["whole", null, 3_600],
	["bad", null, 300],
	["lame", null, 60],
	["failed", null, 300],
	["server", null, 900]
];

/** How long an entry put now lasts, in milliseconds, or null when it isn't kept. */
function lasts(kind, ttl, value = null) {
	const { clock, inside } = make();
	const entry = put(inside, kind, "example.net.", { ttl, value });
	return entry === null ? null : entry.end - clock.now();
}

describe("times", () => {
	it("cuts every kind down to its most", () => {
		expect(TIMES.map(([kind]) => [kind, lasts(kind, 1_000_000_000)])).toEqual(TIMES.map(([kind, , most]) => [kind, most * 1000]));
	});

	it("raises a ttl to the least where a kind has one", () => {
		for (const kind of ["cut", "address"]) expect([1, 0.5, 0, -3].map((ttl) => lasts(kind, ttl)), kind).toEqual([60_000, 60_000, 60_000, 60_000]);
		expect(lasts("cut", 61)).toBe(61_000);
	});

	it("doesn't keep a ttl of 0 or below where a kind has no least", () => {
		const without = TIMES.filter(([, least]) => least === null).map(([kind]) => kind);
		expect(without).toHaveLength(7);
		expect(without.map((kind) => [lasts(kind, 0), lasts(kind, -3)])).toEqual(without.map(() => [null, null]));
	});

	it("keeps a fraction of a second", () => {
		expect(lasts("whole", 0.5)).toBe(500);
		expect(lasts("ds", 1.5)).toBe(1_500);
	});

	it("keeps an empty list of addresses for an hour at most", () => {
		expect(lasts("address", 1_000_000, { addresses: [] })).toBe(3_600_000);
		expect(lasts("address", 100, { addresses: [] })).toBe(100_000);
		expect(lasts("address", 1, { addresses: [] })).toBe(60_000);
		expect(lasts("address", 1_000_000, { addresses: ["203.0.113.5"] })).toBe(86_400_000);
		// What is stored decides, also when the caller's value answers differently the next time it is read.
		let read = 0;
		const changing = {
			get addresses() {
				return ++read === 1 ? ["203.0.113.5"] : [];
			}
		};
		const { clock, inside } = make();
		const entry = put(inside, "address", A, { ttl: 1_000_000, value: changing });
		expect([entry?.value.addresses.length, entry?.end - clock.now()]).toEqual([1, 86_400_000]);
		// The rule is about addresses only.
		expect(lasts("cut", 1_000_000, { addresses: [] })).toBe(86_400_000);
	});

	it("reads the milliseconds of a lame note as 60 seconds", () => {
		expect(lasts("lame", 100_000)).toBe(60_000);
	});

	it("refuses a ttl that isn't a finite number", () => {
		const { store, inside } = make();
		for (const ttl of [NaN, Infinity, -Infinity, "60", undefined, null]) expect(() => put(inside, "cut", A, { ttl }), String(ttl)).toThrow(TypeError);
		expect(store.entries()).toEqual([]);
	});

	it("gives an entry until the millisecond before its end and not at its end", () => {
		const { clock, inside } = make();
		const entry = put(inside, "cut", A, { ttl: 100 });
		expect(entry?.end).toBe(clock.now() + 100_000);
		clock.advance(99_999);
		expect(get(inside, "cut", A)).not.toBeNull();
		clock.advance(1);
		expect(get(inside, "cut", A)).toBeNull();
	});

	it("removes an expired entry at get", () => {
		const { clock, store, inside } = make();
		put(inside, "cut", A, { ttl: 100 });
		clock.advance(100_000);
		expect(store.status().entries.inside.cut).toBe(1);
		expect(get(inside, "cut", A)).toBeNull();
		expect(store.status().entries.inside.cut).toBe(0);
		expect(store.status().size).toBe(0);
	});

	it("starts a server's time anew at every get", () => {
		const { clock, inside } = make();
		put(inside, "server", ["203.0.113.5", 53], { ttl: 900 });
		clock.advance(500_000);
		expect(get(inside, "server", ["203.0.113.5", 53])?.end).toBe(clock.now() + 900_000);
		clock.advance(899_999);
		expect(get(inside, "server", ["203.0.113.5", 53])?.end).toBe(clock.now() + 900_000);
		clock.advance(900_000);
		expect(get(inside, "server", ["203.0.113.5", 53])).toBeNull();
	});

	it("starts anew the time the server was put with", () => {
		const { clock, inside } = make();
		put(inside, "server", ["203.0.113.5", 53], { ttl: 10 });
		clock.advance(9_000);
		expect(get(inside, "server", ["203.0.113.5", 53])?.end).toBe(clock.now() + 10_000);
	});

	it("starts no other kind's time anew", () => {
		const { clock, inside } = make();
		const others = Object.keys(kinds).filter((kind) => kind !== "server");
		const ends = others.map((kind) => put(inside, kind, A, { ttl: 60 })?.end);
		clock.advance(30_000);
		expect(others.map((kind) => get(inside, kind, A)?.end)).toEqual(ends);
	});

	it("refuses a kind it doesn't know", () => {
		const { store, inside } = make();
		for (const kind of ["answer", "Cut", "toString", "__proto__", undefined]) {
			expect(() => put(inside, kind, A), String(kind)).toThrow(TypeError);
			expect(() => get(inside, kind, A), String(kind)).toThrow(TypeError);
			expect(() => inside.drop(kind, A, { origin: "public" }), String(kind)).toThrow(TypeError);
			expect(() => store.clear({ kinds: [kind] }), String(kind)).toThrow(TypeError);
		}
	});
});

describe("origins", () => {
	it("finds an entry only under the origin it was put with", () => {
		const { inside } = make();
		put(inside, "cut", A, { origin: "public", value: "public one" });
		put(inside, "cut", A, { origin: "route#a", value: "route one" });
		expect(get(inside, "cut", A, ["route#b"])).toBeNull();
		expect(get(inside, "cut", A, [])).toBeNull();
		expect(get(inside, "cut", A, ["public"])?.value).toBe("public one");
		expect(get(inside, "cut", A, ["route#a"])?.value).toBe("route one");
		expect(get(inside, "cut", A, ["public"])?.origin).toBe("public");
	});

	it("takes the first live entry in the order asked", () => {
		const { clock, inside } = make();
		put(inside, "cut", A, { origin: "public", value: "public one", ttl: 100 });
		put(inside, "cut", A, { origin: "route#a", value: "route one", ttl: 200 });
		expect(get(inside, "cut", A, ["route#a", "public"])?.value).toBe("route one");
		expect(get(inside, "cut", A, ["public", "route#a"])?.value).toBe("public one");
		expect(get(inside, "cut", A, ["route#b", "public"])?.value).toBe("public one");
		clock.advance(100_000);
		expect(get(inside, "cut", A, ["public", "route#a"])?.value).toBe("route one");
	});

	it("drops only the entry of the origin named", () => {
		const { inside } = make();
		put(inside, "cut", A, { origin: "public" });
		put(inside, "cut", A, { origin: "route#a" });
		inside.drop("cut", A, { origin: "route#a" });
		expect(get(inside, "cut", A, ["route#a"])).toBeNull();
		expect(get(inside, "cut", A)).not.toBeNull();
	});

	it("tells a key's strings from its numbers", () => {
		const { inside } = make();
		put(inside, "server", ["203.0.113.5", 53]);
		expect(get(inside, "server", ["203.0.113.5", "53"])).toBeNull();
		expect(get(inside, "server", ["203.0.113.5", 53])).not.toBeNull();
		for (const key of [53, null, [A, null], [NaN], [{}], new Array(1)]) expect(() => put(inside, "server", key)).toThrow(TypeError);
	});
});

describe("said", () => {
	it("takes over the questions of the cut above, equal ones once", () => {
		const { inside } = make();
		const [first, second, third] = questions(3);
		const above = put(inside, "cut", "example.com.", { said: [first, second] });
		const entry = put(inside, "cut", "sub.example.com.", { said: [third, { ...second }, third], under: above });
		expect(entry?.said).toEqual([third, second, first]);
		expect(put(inside, "address", [A, 4], { under: entry })?.said).toEqual([third, second, first]);
	});

	it("takes two questions with the same content as one", () => {
		const { inside } = make();
		const entry = put(inside, "cut", A, {
			said: [
				{ host: A, from: { kind: "cut", zone: B } },
				{ from: { zone: B, kind: "cut" }, host: A },
				{ host: A, from: { kind: "cut", zone: C } },
				{ host: A, from: null }
			]
		});
		expect(entry?.said).toHaveLength(3);
	});

	it("keeps 64 questions and not 65", () => {
		const { store, inside } = make();
		const all = questions(65);
		expect(put(inside, "cut", A, { said: all.slice(0, 64) })?.said).toHaveLength(64);
		expect(put(inside, "cut", B, { said: all })).toBeNull();
		const above = put(inside, "cut", C, { said: all.slice(0, 63) });
		expect(put(inside, "cut", D, { said: [all[63], all[0]], under: above })?.said).toHaveLength(64);
		expect(put(inside, "cut", E, { said: [all[63], all[64]], under: above })).toBeNull();
		expect(keys(store, "inside")).toEqual([A, C, D]);
	});

	it("is still good only when every question is answered with null", () => {
		const { inside } = make();
		const from = { kind: "cut" };
		const entry = put(inside, "cut", A, {
			said: [
				{ host: B, from: null },
				{ host: C, from }
			]
		});
		const asked = [];
		expect(
			still(entry, (host, given) => {
				asked.push([host, given]);
				return null;
			})
		).toBe(true);
		expect(asked).toEqual([
			[B, null],
			[C, from]
		]);
		for (const answer of [{ addresses: [] }, { addresses: ["10.0.20.53"] }, undefined, false, 0]) {
			expect(still(entry, (host) => (host === C ? answer : null)), String(answer)).toBe(false);
		}
		expect(still(put(inside, "cut", D), () => "never asked")).toBe(true);
	});

	it("refuses a question that has no host or no from", () => {
		const { store, inside } = make();
		for (const question of [{}, { host: A }, { from: null }, { host: 1, from: null }, { host: A, from: "cut" }, { host: A, from: [] }]) {
			expect(() => put(inside, "cut", A, { said: [question] }), JSON.stringify(question)).toThrow(TypeError);
		}
		expect(store.entries()).toEqual([]);
	});

	it("counts a throw from address as no, and deletes nothing", () => {
		const { inside } = make();
		const entry = put(inside, "cut", A, { said: questions(2) });
		expect(
			still(entry, () => {
				throw new Error("no zones");
			})
		).toBe(false);
		expect(get(inside, "cut", A)).not.toBeNull();
	});
});

describe("copies", () => {
	it("keeps nothing the caller holds", () => {
		const { inside } = make();
		const value = { names: [{ name: "ns1.example.com." }], full: false };
		const said = [{ host: "ns1.example.com.", from: { kind: "cut" } }];
		const key = ["ns1.example.com.", 4];
		const entry = put(inside, "address", key, { value, said });
		value.full = true;
		value.names[0].name = "changed.";
		value.names.push({ name: "more." });
		said[0].from.kind = "changed";
		said.push({ host: "more.", from: null });
		key[1] = 6;
		expect(entry?.value).toEqual({ names: [{ name: "ns1.example.com." }], full: false });
		expect(entry?.said).toEqual([{ host: "ns1.example.com.", from: { kind: "cut" } }]);
		expect(entry?.key).toEqual(["ns1.example.com.", 4]);
		expect(get(inside, "address", ["ns1.example.com.", 4])?.value).toEqual(entry?.value);
	});

	it("freezes the entry at every depth", () => {
		const { inside } = make();
		const entry = put(inside, "address", [A, 4], { value: { list: [{ deep: { deeper: [1] } }] }, said: [{ host: A, from: { kind: "cut" } }] });
		const loose = [];
		const walk = (value, path) => {
			if (value === null || typeof value !== "object") return;
			if (!Object.isFrozen(value)) loose.push(path);
			for (const [name, child] of Object.entries(value)) walk(child, `${path}.${name}`);
		};
		walk(entry, "entry");
		expect(entry).not.toBeNull();
		expect(loose).toEqual([]);
	});

	it("gives octets memory of their own", () => {
		const { inside } = make();
		const plain = Uint8Array.of(1, 2, 3);
		const buffer = Buffer.from([4, 5, 6]);
		const entry = put(inside, "keys", A, { value: { plain, buffer } });
		plain[0] = 9;
		buffer[0] = 9;
		expect(Array.from(entry?.value.plain ?? [])).toEqual([1, 2, 3]);
		expect(Array.from(entry?.value.buffer ?? [])).toEqual([4, 5, 6]);
		expect(Object.getPrototypeOf(entry?.value.buffer)).toBe(Uint8Array.prototype);
		expect(entry?.value.plain.buffer).not.toBe(plain.buffer);
	});

	it("takes a KeyObject as it is", () => {
		const { inside } = make();
		const { publicKey } = generateKeyPairSync("ed25519");
		expect(put(inside, "keys", A, { value: [publicKey] })?.value[0]).toBe(publicKey);
	});

	it("refuses what it can't copy", () => {
		const { store, inside } = make();
		class Own {
			field = 1;
		}
		const refused = [undefined, () => 1, 1n, Symbol("x"), new Map(), new Set(), new Date(0), new Own(), new Uint16Array(1), new ArrayBuffer(1), Object.create(KeyObject.prototype)];
		for (const value of refused) {
			expect(() => inside.put("cut", A, { origin: "public", value, ttl: 60 }), String(typeof value)).toThrow(TypeError);
			expect(() => put(inside, "cut", A, { value: { deep: [value] } })).toThrow(TypeError);
		}
		expect(() => put(inside, "cut", A, { said: "none" })).toThrow(TypeError);
		expect(() => put(inside, "cut", A, { said: ["ns1.example.com."] })).toThrow(TypeError);
		expect(store.entries()).toEqual([]);
	});

	it("takes 8 levels and not 9, and ends a cycle", () => {
		const { store, inside } = make();
		const nested = (levels) => (levels === 0 ? 1 : [nested(levels - 1)]);
		expect(() => put(inside, "cut", A, { value: nested(8) })).not.toThrow();
		expect(store.entries()).toHaveLength(1);
		expect(() => put(inside, "cut", B, { value: nested(9) })).toThrow(TypeError);
		const cycle = { name: "x" };
		cycle.self = cycle;
		expect(() => put(inside, "cut", C, { value: cycle })).toThrow(TypeError);
	});
});

describe("sizes", () => {
	it("counts five entries as worked out by hand", () => {
		const { store, inside } = make();
		// Each: 900 + 2 × the key's length, the value, and said (200 for the empty list).
		// 1. key "example.net." (12): 924. Value: an object of one field 56, a list of one item 216, a string of 16: 72. With said:
		//    924 + 56 + 216 + 72 + 200 = 1,468.
		put(inside, "cut", "example.net.", { value: { ns: ["ns1.example.net."] } });
		// 2. key of 12: 924. Value: an object of one field 56, 64 octets: 256 + 64 = 320. 924 + 56 + 320 + 200 = 1,500.
		put(inside, "keys", "example.com.", { value: { key: new Uint8Array(64) } });
		// 3. the same with 65 octets: 384 + 65 = 449. 924 + 56 + 449 + 200 = 1,629.
		put(inside, "ds", "example.org.", { value: { key: new Uint8Array(65) } });
		// 4. key of 16 + 1: 934. Value: an object 56, a list of one 216, a string of 11: 62. Said: a list of one 216, an object of
		//    two fields 72, a string of 16: 72, null 0. 934 + 334 + 360 = 1,628.
		put(inside, "address", ["ns1.example.com.", 4], { value: { addresses: ["203.0.113.5"] }, said: [{ host: "ns1.example.com.", from: null }] });
		// 5. key of 11 + 2: 926. Value: an object of three fields 88; numbers, booleans and null nothing. 926 + 88 + 200 = 1,214.
		put(inside, "server", ["203.0.113.5", 53], { value: { time: 30, down: false, note: null } });
		// 1,468 + 1,500 + 1,629 + 1,628 + 1,214 = 7,439.
		expect(store.status().size).toBe(7_439);
	});

	it("counts a KeyObject as 2,048", () => {
		const { store, inside } = make();
		const { publicKey } = generateKeyPairSync("ed25519");
		// 924 + an object of one field 56 + 2,048 + 200.
		put(inside, "keys", "example.com.", { value: { key: publicKey } });
		expect(store.status().size).toBe(3_228);
	});

	it("keeps an entry of 262,144 and not one above", () => {
		const { store, inside } = make(33_554_432);
		// 904 for the key, 200 for said, 40 + 2 × 130,500 for the string: 262,144.
		expect(put(inside, "cut", "a.", { value: "x".repeat(130_500) })).not.toBeNull();
		expect(store.status().size).toBe(262_144);
		expect(put(inside, "cut", "b.", { value: "x".repeat(130_501) })).toBeNull();
		expect(store.status().size).toBe(262_144);
	});

	it("stops walking once an entry counts too much", () => {
		const { inside } = make(33_554_432);
		let read = 0;
		const value = {
			large: "x".repeat(200_000),
			get after() {
				read++;
				return null;
			}
		};
		expect(put(inside, "cut", A, { value })).toBeNull();
		expect(read).toBe(0);
	});

	it("takes the old size away when an entry is replaced", () => {
		const { store, inside } = make();
		put(inside, "cut", A, { value: "x".repeat(100) });
		put(inside, "cut", A);
		put(inside, "cut", A);
		expect(store.status().size).toBe(1_120);
		expect(store.entries()).toHaveLength(1);
	});

	it("leaves the old entry when the new one isn't kept", () => {
		const { store, inside } = make(33_554_432);
		put(inside, "cut", A, { value: "old" });
		put(inside, "ds", A, { value: "old" });
		const before = store.entries();
		const size = store.status().size;
		expect(put(inside, "cut", A, { value: "x".repeat(200_000) })).toBeNull();
		expect(put(inside, "cut", A, { value: "new", said: questions(65) })).toBeNull();
		expect(put(inside, "ds", A, { value: "new", ttl: 0 })).toBeNull();
		expect(store.entries()).toEqual(before);
		expect(store.status().size).toBe(size);
	});

	it("pushes nothing out for an entry larger than the side's share", () => {
		const { store, outside } = make(13_440);
		put(outside, "cut", A, { value: "old" });
		put(outside, "cut", B);
		const before = store.entries();
		expect(put(outside, "cut", C, { value: "x".repeat(2_000) })).toBeNull();
		expect(put(outside, "cut", A, { value: "x".repeat(2_000) })).toBeNull();
		expect(store.entries()).toEqual(before);
	});
});

describe("pushing out", () => {
	it("pushes out what was used longest ago, once the limit would be passed", () => {
		const { store, outside } = make(13_440);
		for (const key of [A, B, C]) put(outside, "cut", key);
		expect(store.status().size).toBe(3_360);
		get(outside, "cut", A);
		put(outside, "cut", D);
		expect(keys(store, "outside")).toEqual([A, C, D]);
		put(outside, "cut", E);
		expect(keys(store, "outside")).toEqual([A, D, E]);
		expect(store.status().size).toBe(3_360);
	});

	it("goes by use alone over all kinds and origins", () => {
		const { store, outside } = make(13_440);
		put(outside, "cut", A, { origin: "route#a" });
		put(outside, "ds", A, { origin: "public" });
		put(outside, "whole", A, { origin: "route#b" });
		put(outside, "failed", A, { origin: "public" });
		expect(store.entries().map((entry) => entry.kind).sort()).toEqual(["ds", "failed", "whole"]);
	});

	it("keeps the cuts, DS and keys of top names while anything else is left", () => {
		// 6,720 for the outside: three top entries of 1,108, 1,102 and 1,108 (3,318, not above half), and three others of 1,120.
		const { store, outside } = make(26_880);
		put(outside, "cut", "com.");
		put(outside, "ds", ".");
		put(outside, "keys", "org.");
		for (let i = 0; i < 10; i++) put(outside, "cut", `${i}.example.`);
		expect(keys(store, "outside")).toEqual([".", "7.example.", "8.example.", "9.example.", "com.", "org."]);
	});

	it("pushes top names out first once they hold more than half of the side", () => {
		// 3,360 for the outside. Three top entries of 1,106 are 3,318; with one of them left, two others of 1,120 fit.
		const { store, outside } = make(13_440);
		for (const key of ["aa.", "bb.", "cc."]) put(outside, "cut", key);
		put(outside, "cut", A);
		put(outside, "cut", B);
		expect(keys(store, "outside")).toEqual([A, B, "cc."]);
		put(outside, "cut", C);
		expect(keys(store, "outside")).toEqual([B, C, "cc."]);
		// The count of the top names starts again after a flush.
		store.flush();
		for (const key of ["aa.", A, B, C]) put(outside, "cut", key);
		expect(keys(store, "outside")).toEqual(["aa.", B, C]);
	});

	it("protects a name of at most one label, in three kinds only", () => {
		// The candidate goes in first, then two others of which only one fits beside it. It stays if it is protected.
		const stays = (kind, key) => {
			const { store, outside } = make(12_000);
			put(outside, kind, key);
			put(outside, "cut", A);
			put(outside, "cut", B);
			return has(store, false, kind, key);
		};
		const protectedOnes = [["cut", "."], ["cut", "com."], ["ds", "com."], ["keys", "com."], ["cut", "a\\.example."], ["cut", "a\\\\\\.b."]];
		const others = [
			["cut", "example.com."],
			["cut", "a\\\\.example."],
			["whole", "com."],
			["bad", "com."],
			["failed", "com."],
			["address", ["com.", 4]],
			["server", "com."]
		];
		expect(protectedOnes.filter(([kind, key]) => !stays(kind, key))).toEqual([]);
		expect(others.filter(([kind, key]) => stays(kind, key))).toEqual([]);
	});

	it("pushes out the longest unused top name when nothing else is left, and keeps what was just put", () => {
		// Three entries of 1,106.
		const { store, outside } = make(13_440);
		for (const key of ["aa.", "bb.", "cc."]) put(outside, "cut", key);
		put(outside, "cut", "dd.");
		expect(keys(store, "outside")).toEqual(["bb.", "cc.", "dd."]);
		expect(put(outside, "cut", A)).not.toBeNull();
		expect(keys(store, "outside")).toEqual([A, "cc.", "dd."]);
		// The same where what was just put is the only other entry, and the top name holds less than half: 2,360 and 1,106.
		const second = make(13_440);
		put(second.outside, "cut", "aa.");
		expect(put(second.outside, "cut", A, { value: "x".repeat(600) })).not.toBeNull();
		expect(keys(second.store, "outside")).toEqual([A]);
	});

	it("takes a new size at once", () => {
		const { store, inside, outside } = make(13_440);
		for (const key of [A, B, C, D, E]) put(inside, "cut", key);
		for (const key of [A, B, C]) put(outside, "cut", key);
		store.resize(4_480);
		expect([keys(store, "inside"), keys(store, "outside")]).toEqual([[C, D, E], [C]]);
		expect(store.status().limit).toBe(4_480);
		store.resize(13_440);
		put(outside, "cut", A);
		expect(keys(store, "outside")).toEqual([A, C]);
	});

	it("holds a flood of 20,000 invented cuts from outside in the outside's share, with com. still there", () => {
		const { store, inside, outside } = make(1_000_000);
		for (const key of [A, B, C, D, E]) put(inside, "cut", key);
		const household = store.entries().filter((entry) => entry.side === "inside");
		put(outside, "cut", "com.");
		let most = 0;
		for (let i = 0; i < 20_000; i++) {
			put(outside, "cut", `f${i}.example.net.`);
			most = Math.max(most, store.status().size - 5 * 1_120);
		}
		expect(most).toBeLessThanOrEqual(250_000);
		expect(most).toBeGreaterThan(248_000);
		expect(store.entries().filter((entry) => entry.side === "inside")).toEqual(household);
		expect(has(store, false, "cut", "com.")).toBe(true);
		expect(has(store, false, "cut", "f19999.example.net.")).toBe(true);
		expect(has(store, false, "cut", "f0.example.net.")).toBe(false);
	});

	it("holds the limit under a flood of one-label names too", () => {
		const { store, outside } = make(1_000_000);
		let most = 0;
		for (let i = 0; i < 20_000; i++) {
			put(outside, "cut", `x${i}.`);
			most = Math.max(most, store.status().size);
		}
		expect(most).toBeLessThanOrEqual(250_000);
		expect(has(store, false, "cut", "x19999.")).toBe(true);
		expect(has(store, false, "cut", "x0.")).toBe(false);
	});
});

describe("the root, flush, clear and status", () => {
	it("holds one root for both sides, copied and counted", () => {
		const { store } = make();
		expect(store.root.get()).toBeNull();
		const value = { names: ["a.root-servers.example."] };
		store.root.set(value);
		value.names.push("more.");
		expect(store.root.get()).toEqual({ names: ["a.root-servers.example."] });
		expect(Object.isFrozen(store.root.get()?.names)).toBe(true);
		// An object of one field 56, a list of one item 216, a string of 23: 86.
		expect(store.status().size).toBe(358);
		store.root.set(null);
		expect(store.status().size).toBe(0);
	});

	it("never pushes the root out, and flush and clear leave it", () => {
		const { store, inside, outside } = make(13_440);
		store.root.set("x".repeat(20_000));
		for (const key of [A, B, C, D, E]) {
			put(inside, "cut", key);
			put(outside, "cut", key);
		}
		// The root belongs to no share: both sides hold as many entries as without it.
		expect([keys(store, "inside"), keys(store, "outside")]).toEqual([[A, B, C, D, E], [C, D, E]]);
		store.resize(0);
		expect(store.root.get()?.length).toBe(20_000);
		store.flush();
		store.clear();
		expect(store.root.get()?.length).toBe(20_000);
		expect(store.status().size).toBe(40_040);
	});

	it("flushes both sides", () => {
		const { store, inside, outside } = make();
		put(inside, "cut", "com.");
		put(inside, "cut", A);
		put(outside, "cut", "com.");
		put(outside, "cut", A);
		store.flush();
		expect(store.entries()).toEqual([]);
		expect(store.status().size).toBe(0);
	});

	it("clears by origin, by kind and by the time of putting, alone and together", () => {
		const filled = () => {
			const made = make();
			const { clock, inside, outside } = made;
			put(inside, "cut", A, { origin: "public" });
			put(outside, "ds", B, { origin: "route#a" });
			clock.advance(10);
			const since = clock.now();
			put(inside, "cut", C, { origin: "route#a" });
			put(outside, "cut", "com.", { origin: "public" });
			clock.advance(10);
			put(inside, "ds", D, { origin: "public" });
			return { ...made, since };
		};
		const left = (filter) => {
			const { store, since } = filled();
			store.clear(typeof filter === "function" ? filter(since) : filter);
			return store
				.entries()
				.map((entry) => entry.key)
				.sort();
		};
		expect(left({ origin: "route#a" })).toEqual([A, "com.", D]);
		expect(left({ kinds: ["cut"] })).toEqual([B, D]);
		expect(left((since) => ({ since }))).toEqual([A, B]);
		expect(left((since) => ({ since, origin: "public", kinds: ["cut"] }))).toEqual([A, B, C, D]);
		expect(left({})).toEqual([]);
		expect(left(undefined)).toEqual([]);
	});

	it("lists every entry without moving anything", () => {
		const { clock, store, inside, outside } = make(13_440);
		put(inside, "server", ["203.0.113.5", 53], { origin: "route#a", value: { time: 30 } });
		for (const key of [A, B, C]) put(outside, "cut", key);
		clock.advance(1_000);
		const listed = store.entries();
		expect(listed[0]).toEqual({
			side: "inside",
			kind: "server",
			key: ["203.0.113.5", 53],
			origin: "route#a",
			value: { time: 30 },
			said: [],
			end: clock.now() - 1_000 + 600_000
		});
		expect(store.entries()).toEqual(listed);
		put(outside, "cut", D);
		expect(keys(store, "outside")).toEqual([B, C, D]);
	});

	it("says how full it is and what each side holds", () => {
		const { store, inside, outside } = make(13_440);
		put(inside, "cut", A);
		put(inside, "cut", B);
		put(inside, "ds", "com.");
		put(outside, "lame", ["203.0.113.5", 53, A]);
		const none = { cut: 0, ds: 0, address: 0, keys: 0, whole: 0, bad: 0, lame: 0, failed: 0, server: 0 };
		const status = store.status();
		expect(status.limit).toBe(13_440);
		expect(status.entries).toEqual({ inside: { ...none, cut: 2, ds: 1 }, outside: { ...none, lame: 1 } });
		// 1,120 + 1,120 + 1,108, and for the lame note 900 + 2 × (11 + 2 + 10) + 200.
		expect(status.size).toBe(4_494);
	});
});

/* ---- the random run ---- */

const SIZE = 16_000;
const SHARES = { inside: 12_000, outside: 4_000 };
const ORIGINS = ["public", "route#a", "route#b", "none"];
/** Least and most in seconds, as the model has them. */
const MODEL_TIMES = Object.fromEntries(TIMES.map(([kind, least, most]) => [kind, { least, most }]));
const NAMES = ["com.", "org.", "example.com.", "a.example.net.", "b.example.net."];
const SERVERS = [["203.0.113.5", 53], ["198.51.100.7", 53]];
const HOSTS = [["ns1.example.com.", 4], ["ns1.example.com.", 6]];

/** What a value counts, written from the formula. */
function counted(value) {
	if (typeof value === "string") return 40 + 2 * value.length;
	if (value instanceof Uint8Array) return (value.length > 64 ? 384 : 256) + value.length;
	if (value === null || typeof value !== "object") return 0;
	const list = Array.isArray(value);
	const children = list ? value : Object.values(value);
	return (list ? 200 : 40) + 16 * children.length + children.reduce((sum, child) => sum + counted(child), 0);
}
const keyLength = (key) => (Array.isArray(key) ? key.join("").length : key.length);
const countedEntry = ({ key, value, said }) => 900 + 2 * keyLength(key) + counted(value) + counted(said);
const line = (side, { kind, key, origin, end }) => `${side} ${JSON.stringify([kind, key, origin])} ${end}`;

/** The model: a flat list for each side, and a counter for the order of use. */
function createModel(clock) {
	const sides = { inside: [], outside: [] };
	let tick = 0;
	const find = (side, kind, key, origin) => sides[side].find((r) => r.id === JSON.stringify([kind, key, origin]));
	const forget = (side, record) => {
		sides[side] = sides[side].filter((other) => other !== record);
	};
	const used = (side) => sides[side].reduce((sum, record) => sum + record.size, 0);

	return {
		sides,
		used,
		put(side, isolated, kind, key, { origin, value, ttl, said }) {
			if (isolated || origin === "none") return null;
			const { least, most } = MODEL_TIMES[kind];
			const empty = kind === "address" && value?.addresses?.length === 0;
			let time = Math.min(ttl, empty ? 3_600 : most);
			if (least !== null) time = Math.max(time, least);
			if (time <= 0) return null;
			const size = countedEntry({ key, value, said });
			if (size > SHARES[side]) return null;
			const old = find(side, kind, key, origin);
			if (old) forget(side, old);
			const top = ["cut", "ds", "keys"].includes(kind) && (key === "com." || key === "org.");
			const record = { id: JSON.stringify([kind, key, origin]), kind, key, origin, size, top, span: time * 1000, at: clock.now(), end: clock.now() + time * 1000, use: ++tick };
			sides[side].push(record);
			while (used(side) > SHARES[side]) {
				const others = sides[side].filter((other) => other !== record);
				const plain = others.filter((other) => !other.top);
				const tops = others.filter((other) => other.top);
				const crowded = sides[side].reduce((sum, other) => sum + (other.top ? other.size : 0), 0) > SHARES[side] / 2;
				const first = crowded ? tops : plain;
				const from = first.length > 0 ? first : others;
				forget(side, from.reduce((a, b) => (a.use < b.use ? a : b)));
			}
			return record;
		},
		get(side, isolated, kind, key, origins) {
			for (const origin of origins) {
				if (origin === "none") continue;
				const record = find(side, kind, key, origin);
				if (!record) continue;
				if (clock.now() >= record.end) {
					if (!isolated) forget(side, record);
					continue;
				}
				if (!isolated) {
					record.use = ++tick;
					if (kind === "server") record.end = clock.now() + record.span;
				}
				return record;
			}
			return null;
		},
		drop(side, isolated, kind, key, origin) {
			const record = find(side, kind, key, origin);
			if (!isolated && record) forget(side, record);
		},
		clear({ origin, kinds: wanted, since }) {
			for (const side of ["inside", "outside"]) {
				sides[side] = sides[side].filter(
					(record) =>
						!((origin === undefined || record.origin === origin) && (wanted === undefined || wanted.includes(record.kind)) && (since === undefined || record.at >= since))
				);
			}
		}
	};
}

/**
 * The same steps against a store and the model.
 * @returns {{ problem: string | null, covered: Set<string>, draws: number }} the first step after which they differ
 */
function randomRun(create, { seeds, steps }) {
	const covered = new Set();
	let draws = 0;
	for (let seed = 1; seed <= seeds; seed++) {
		const random = createRandom({ seed });
		let drawn = 0;
		const int = (max) => {
			drawn++;
			return random.int(max);
		};
		const pick = (list) => list[int(list.length)];
		const clock = createClock();
		const store = create({ clock, size: SIZE });
		const model = createModel(clock);

		for (let step = 0; step < steps; step++) {
			const roll = int(100);
			const lan = int(2) === 0;
			const side = lan ? "inside" : "outside";
			const isolated = int(5) === 0;
			const half = store.for(lan, { isolated });
			const kind = pick(Object.keys(MODEL_TIMES));
			const key = kind === "server" || kind === "lame" ? pick(SERVERS) : kind === "address" ? pick(HOSTS) : pick(NAMES);
			const origin = pick(ORIGINS);
			const where = `seed ${seed} step ${step}`;
			let op;
			let outcome = "-";

			if (roll < 45) {
				op = "put";
				const value = pick([
					() => null,
					() => "x".repeat(int(300)),
					() => "x".repeat(2_000 + int(1_500)),
					() => ({ list: ["ab", "cd"], flag: true }),
					() => new Uint8Array(int(100)),
					() => ({ addresses: int(2) === 0 ? [] : ["10.0.0.1"] })
				])();
				const said = pick([[], [{ host: "ns1.example.com.", from: null }], [{ host: "ns1.example.com.", from: null }, { host: "ns2.example.com.", from: { kind: "cut" } }]]);
				const ttl = pick([-1, 0, 0.5, 5, 100, 5_000, 100_000]);
				const got = half.put(kind, key, { origin, value, ttl, said });
				const want = model.put(side, isolated, kind, key, { origin, value, ttl, said });
				outcome = want === null ? "not kept" : "kept";
				if ((got?.end ?? null) !== (want?.end ?? null)) return { problem: `${where}: put gave ${got?.end ?? null}, the model ${want?.end ?? null}`, covered, draws };
			} else if (roll < 80) {
				op = "get";
				const origins = int(3) === 0 ? [origin] : [origin, pick(ORIGINS), "public"];
				const got = half.get(kind, key, { origins });
				const want = model.get(side, isolated, kind, key, origins);
				outcome = want === null ? "miss" : "hit";
				const seen = got === null ? null : `${got.origin} ${got.end}`;
				const expected = want === null ? null : `${want.origin} ${want.end}`;
				if (seen !== expected) return { problem: `${where}: get gave ${seen}, the model ${expected}`, covered, draws };
			} else if (roll < 88) {
				op = "drop";
				half.drop(kind, key, { origin });
				model.drop(side, isolated, kind, key, origin);
			} else if (roll < 92) {
				op = "clear";
				const filter = {
					origin: int(2) === 0 ? origin : undefined,
					kinds: int(2) === 0 ? [kind, "cut"] : undefined,
					since: int(2) === 0 ? clock.now() - pick([0, 500, 60_000]) : undefined
				};
				store.clear(filter);
				model.clear(filter);
			} else {
				op = "clock";
				clock.advance(pick([1, 499, 500, 1_000, 60_000, 3_600_000]));
			}
			covered.add([op, side, isolated, kind, origin, outcome].join(" "));

			const listed = store.entries();
			const held = listed.map((entry) => line(entry.side, entry)).sort();
			const modelled = ["inside", "outside"].flatMap((name) => model.sides[name].map((record) => line(name, record))).sort();
			if (held.join("\n") !== modelled.join("\n")) return { problem: `${where} (${op}): the entries differ\n${held.join("\n")}\n-- model --\n${modelled.join("\n")}`, covered, draws };
			let total = 0;
			for (const name of ["inside", "outside"]) {
				const anew = listed.filter((entry) => entry.side === name).reduce((sum, entry) => sum + countedEntry(entry), 0);
				if (anew > SHARES[name]) return { problem: `${where} (${op}): the ${name} counts ${anew}, over its share`, covered, draws };
				total += anew;
			}
			if (store.status().size !== total) return { problem: `${where} (${op}): size ${store.status().size}, counted anew ${total}`, covered, draws };
		}
		draws = Math.max(draws, drawn);
	}
	return { problem: null, covered, draws };
}

describe("a random run against a plain model", () => {
	it("draws from a generator that doesn't repeat within a seed's draws", () => {
		const repeating = [];
		for (let seed = 1; seed <= 200; seed++) {
			const random = createRandom({ seed });
			const pairs = new Set();
			let last = random.int(4294967296);
			for (let i = 1; i < 10_000; i++) {
				const value = random.int(4294967296);
				pairs.add(`${last} ${value}`);
				last = value;
			}
			if (pairs.size !== 9_999) repeating.push(seed);
		}
		expect(repeating).toEqual([]);
	}, 120_000);

	it("holds the same entries, size and shares as the model over 200 seeds of 500 steps", () => {
		const { problem, covered, draws } = randomRun(createStore, { seeds: 200, steps: 500 });
		expect(problem).toBeNull();
		expect(draws).toBeLessThanOrEqual(10_000);
		console.log(`store random run: ${covered.size} different steps covered, at most ${draws} draws for a seed`);
		expect(covered.size).toBeGreaterThan(700);
	}, 120_000);

	it("finds a fault built into the store", () => {
		const twice = ({ clock, size }) => createStore({ clock, size: size * 2 });
		const writing = (options) => {
			const store = createStore(options);
			return { ...store, for: (lan) => store.for(lan) };
		};
		const forgetful = (options) => ({ ...createStore(options), clear: () => {} });
		const found = [twice, writing, forgetful].map((faulty) => randomRun(faulty, { seeds: 20, steps: 500 }).problem !== null);
		expect(found).toEqual([true, true, true]);
	}, 120_000);
});
