/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/store-privacy.test.vitest.mjs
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
 * @fileoverview What the memory never gives away: the two sides, the origins and the isolated half. A private answer that a client
 * inside caused must not be readable for a client outside.
 */

import { describe, expect, it } from "vitest";
import * as origin from "../src/lib/origin.mjs";
import { createStore, kinds } from "../src/lib/store.mjs";
import { createClock } from "./helpers/clock.mjs";

/** Written out here, so that a new kind without its row fails. */
const KINDS = ["cut", "ds", "address", "keys", "whole", "bad", "lame", "failed", "server"];
const KEY = {
	cut: "example.net.",
	ds: "example.net.",
	address: ["ns1.example.net.", 4],
	keys: "example.net.",
	whole: "www.example.net.",
	bad: "example.net.",
	lame: ["203.0.113.5", 53, "example.net."],
	failed: "example.net.",
	server: ["203.0.113.5", 53]
};
const ALL = ["public", "route#a", "route#b"];
const SIDES = [true, false];

function make(size = 1_000_000) {
	const clock = createClock();
	return { clock, store: createStore({ clock, size }) };
}
const put = (half, kind, more = {}) => half.put(kind, KEY[kind], { origin: "public", value: null, ttl: 50, ...more });

describe("origin", () => {
	it("P14: keeps nothing of origin none, of any kind, on either side", () => {
		expect(Object.keys(kinds).sort()).toEqual([...KINDS].sort());
		const { store } = make();
		for (const lan of SIDES) {
			for (const kind of KINDS) expect(put(store.for(lan), kind, { origin: "none" }), kind).toBeNull();
		}
		expect(store.entries()).toEqual([]);
		expect(store.status().size).toBe(0);
	});

	it("P14: keeps nothing of an origin that is none of the three forms", () => {
		const { store } = make();
		for (const stray of [undefined, null, "", "Public", "route", "lan", 1, ["public"]]) {
			for (const kind of KINDS) expect(put(store.for(true), kind, { origin: stray }), `${kind} ${stray}`).toBeNull();
		}
		expect(store.entries()).toEqual([]);
	});

	it("leaves what is there when something of origin none comes for the same key", () => {
		const { store } = make();
		const half = store.for(true);
		for (const kind of KINDS) put(half, kind, { value: "public one" });
		const before = store.entries();
		for (const kind of KINDS) put(half, kind, { origin: "none", value: "private one" });
		expect(store.entries()).toEqual(before);
		for (const kind of KINDS) expect(half.get(kind, KEY[kind], { origins: ["none", "public"] })?.value, kind).toBe("public one");
		expect(half.get("cut", KEY.cut, { origins: ["none"] })).toBeNull();
		// Written like "public" in the entry's place in the store, and still not the string.
		expect(half.get("cut", KEY.cut, { origins: [new String("public")] })).toBeNull();
	});

	it("P18: keeps no failure, bad keys, missing cut or DS made from a public and a private server", () => {
		const given = { addresses: ["10.0.20.53"] };
		const sources = [
			origin.fact(origin.server("public", null, "public"), origin.server("public", given, "public")),
			origin.fact("public", "none"),
			origin.fact("route#a", "public")
		];
		const { store } = make();
		for (const lan of SIDES) {
			for (const from of sources) {
				for (const kind of ["failed", "bad", "whole", "ds"]) expect(put(store.for(lan), kind, { origin: from }), kind).toBeNull();
			}
		}
		expect(store.entries()).toEqual([]);
		// The same facts from public servers alone are kept.
		for (const kind of ["failed", "bad", "whole", "ds"]) expect(put(store.for(true), kind, { origin: origin.fact("public", "public") }), kind).not.toBeNull();
	});
});

describe("sides", () => {
	/** Fill one side with every kind under every origin, then read and write the other. */
	function crossing(from, to) {
		const { clock, store } = make();
		const here = store.for(from);
		for (const kind of KINDS) for (const under of ALL) put(here, kind, { origin: under, value: "theirs" });
		const before = store.entries();
		const size = store.status().size;
		clock.advance(1_000);

		const there = store.for(to);
		const seen = [];
		for (const kind of KINDS) {
			for (const under of ALL) if (there.get(kind, KEY[kind], { origins: [under] }) !== null) seen.push(`${kind} ${under}`);
			if (there.get(kind, KEY[kind], { origins: ALL }) !== null) seen.push(`${kind} any`);
		}
		expect(seen).toEqual([]);

		// What the other side does with the same keys changes nothing here: not the entries, their order or their ends.
		for (const kind of KINDS) {
			for (const under of ALL) there.drop(kind, KEY[kind], { origin: under });
			put(there, kind, { value: "ours", ttl: 20 });
			there.get(kind, KEY[kind], { origins: ALL });
		}
		const side = from ? "inside" : "outside";
		expect(store.entries().filter((entry) => entry.side === side)).toEqual(before);
		for (const kind of KINDS) there.drop(kind, KEY[kind], { origin: "public" });
		expect(store.status().size).toBe(size);
	}

	it("shows nothing that was put inside to the outside, and lets the outside change nothing", () => {
		crossing(true, false);
	});

	it("shows nothing that was put outside to the inside, and lets the inside change nothing", () => {
		crossing(false, true);
	});

	it("takes only true as inside", () => {
		for (const lan of [false, undefined, null, 0, 1, "true", "lan", {}, []]) {
			const { store } = make();
			put(store.for(true), "cut", { value: "private" });
			expect(store.for(lan).get("cut", KEY.cut, { origins: ALL }), JSON.stringify(lan)).toBeNull();
			expect(put(store.for(lan), "ds")).not.toBeNull();
			expect(store.entries().map((entry) => [entry.kind, entry.side])).toEqual([
				["cut", "inside"],
				["ds", "outside"]
			]);
		}
	});

	it("pushes nothing out of one side for what the other holds", () => {
		const { store } = make(13_440);
		const inside = store.for(true);
		for (let i = 0; i < 9; i++) inside.put("cut", `${i}.example.`, { origin: "public", value: null, ttl: 50 });
		const household = store.entries();
		expect(household).toHaveLength(9);
		for (let i = 0; i < 50; i++) store.for(false).put("cut", `${i}.invalid.`, { origin: "public", value: null, ttl: 50 });
		expect(store.entries().filter((entry) => entry.side === "inside")).toEqual(household);
	});
});

describe("the cut above", () => {
	const said = [{ host: "ns1.lan.example.com.", from: null }];

	it("refuses a cut of the other side, of another store and one made by hand", () => {
		for (const lan of SIDES) {
			const { store } = make();
			const above = put(store.for(lan), "cut", { said });
			expect(above).not.toBeNull();
			for (const isolated of [false, true]) {
				const read = store.for(lan, { isolated }).get("cut", KEY.cut, { origins: ["public"] });
				expect(() => put(store.for(!lan), "address", { under: read }), `read from ${lan}`).toThrow(TypeError);
			}
			expect(() => put(make().store.for(lan), "address", { under: above })).toThrow(TypeError);
			for (const made of [{ ...above }, { said: [] }, "cut"]) expect(() => put(store.for(lan), "address", { under: made })).toThrow(TypeError);
			expect(store.entries().map((entry) => entry.kind)).toEqual(["cut"]);
			expect(put(store.for(lan), "address", { under: above })?.said).toEqual(said);
		}
	});

	it("refuses a route's cut above something public or of another route", () => {
		const { store } = make();
		const half = store.for(true);
		const above = put(half, "cut", { origin: "route#a", said });
		for (const from of ["public", "route#b"]) expect(() => put(half, "address", { origin: from, under: above }), from).toThrow(TypeError);
		expect(put(half, "address", { origin: "none", under: above })).toBeNull();
		expect(put(half, "address", { origin: "route#a", under: above })?.said).toEqual(said);
		expect(put(half, "ds", { origin: "route#a", under: put(half, "cut", { said }) })?.said).toEqual(said);
	});

	it("keeps nothing below a cut that wasn't kept", () => {
		const { store } = make();
		const half = store.for(true);
		const many = Array.from({ length: 65 }, (_, i) => ({ host: `ns${i}.example.com.`, from: null }));
		const above = put(half, "cut", { said: many });
		expect(above).toBeNull();
		for (const kind of KINDS) expect(put(half, kind, { under: above }), kind).toBeNull();
		expect(store.entries()).toEqual([]);
	});
});

describe("an isolated half", () => {
	it("reads what is there", () => {
		const { store } = make();
		for (const lan of SIDES) {
			put(store.for(lan), "cut", { value: lan });
			expect(store.for(lan, { isolated: true }).get("cut", KEY.cut, { origins: ["public"] })?.value).toBe(lan);
		}
	});

	it("puts nothing and replaces nothing", () => {
		const { store } = make();
		put(store.for(true), "cut", { value: "old" });
		const before = store.entries();
		const half = store.for(true, { isolated: true });
		for (const kind of KINDS) expect(put(half, kind, { value: "new" }), kind).toBeNull();
		expect(store.entries()).toEqual(before);
	});

	it("drops nothing", () => {
		const { store } = make();
		put(store.for(true), "cut");
		store.for(true, { isolated: true }).drop("cut", KEY.cut, { origin: "public" });
		expect(store.entries()).toHaveLength(1);
	});

	it("moves no order of use", () => {
		// Room for three entries of 1,120 outside.
		const { store } = make(13_440);
		const outside = store.for(false);
		const add = (key) => outside.put("cut", key, { origin: "public", value: null, ttl: 50 });
		for (const key of ["a.example.", "b.example.", "c.example."]) add(key);
		expect(store.for(false, { isolated: true }).get("cut", "a.example.", { origins: ["public"] })).not.toBeNull();
		add("d.example.");
		expect(store.entries().map((entry) => entry.key)).toEqual(["b.example.", "c.example.", "d.example."]);
	});

	it("starts no server's time anew", () => {
		const { clock, store } = make();
		const entry = put(store.for(true), "server", { ttl: 900 });
		clock.advance(500_000);
		expect(store.for(true, { isolated: true }).get("server", KEY.server, { origins: ["public"] })?.end).toBe(entry?.end);
		expect(store.entries()[0]?.end).toBe(entry?.end);
	});

	it("removes no expired entry", () => {
		const { clock, store } = make();
		put(store.for(true), "cut", { ttl: 100 });
		clock.advance(100_000);
		expect(store.for(true, { isolated: true }).get("cut", KEY.cut, { origins: ["public"] })).toBeNull();
		expect(store.entries()).toHaveLength(1);
	});
});
