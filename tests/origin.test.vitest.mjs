/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/origin.test.vitest.mjs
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
 * @fileoverview src/lib/origin.mjs: which origin a fact gets from its sources, and which origins are kept.
 */

import { describe, expect, it } from "vitest";
import * as origin from "../src/lib/origin.mjs";

const P = "public";
const A = "route#a";
const B = "route#b";
const N = "none";
const S = "stray";
const VALUES = [P, A, B, N, S];

/** `strictest` of every ordered pair: the row is the first value, the column the second, both in the order of `VALUES`. */
const TABLE = [
	[P, N, N, N, N],
	[N, A, N, N, N],
	[N, N, B, N, N],
	[N, N, N, N, N],
	[N, N, N, N, N]
];

/** Values of none of the three forms. */
const STRAYS = [S, "", "Public", "PUBLIC", "route", "route#", "Route#a", " public", undefined, null, 0, 1, true, {}, ["public"]];

describe("origin.route", () => {
	it("puts the route's id behind the mark", () => {
		expect(origin.route("a")).toBe("route#a");
		expect(origin.route("cut#k8s.example.com.#ns1.example.net.=")).toBe("route#cut#k8s.example.com.#ns1.example.net.=");
	});

	it("refuses a route without an id", () => {
		for (const id of [undefined, null, "", 7]) expect(() => origin.route(id), String(id)).toThrow(TypeError);
	});
});

describe("origin.strictest", () => {
	it("gives the table for every pair, in both orders", () => {
		const got = VALUES.map((first) => VALUES.map((second) => origin.strictest(first, second)));
		expect(got).toEqual(TABLE);
	});

	it("never takes a route together with public as the route", () => {
		expect([origin.strictest(A, P), origin.strictest(P, A)]).toEqual([N, N]);
	});

	it("gives none for two different routes", () => {
		expect([origin.strictest(A, B), origin.strictest(B, A)]).toEqual([N, N]);
	});

	it("counts a stray value as none, alone, with its like and beside another", () => {
		expect(STRAYS.map((stray) => [origin.strictest(stray), origin.strictest(stray, stray), origin.strictest(P, stray), origin.strictest(stray, A)])).toEqual(
			STRAYS.map(() => [N, N, N, N])
		);
	});

	it("gives a single value of the three forms back", () => {
		expect([P, A, N].map((value) => origin.strictest(value))).toEqual([P, A, N]);
	});

	it("takes more than two", () => {
		expect(origin.strictest(P, P, P)).toBe(P);
		expect(origin.strictest(A, A, A)).toBe(A);
		expect(origin.strictest(P, P, N)).toBe(N);
		expect(origin.strictest(P, A, P)).toBe(N);
		expect(origin.strictest(A, A, B)).toBe(N);
		expect(origin.strictest(N, P, P)).toBe(N);
	});

	it("throws a TypeError without a value", () => {
		expect(() => origin.strictest()).toThrow(TypeError);
	});
});

describe("origin.below", () => {
	it("lets anything hang below public, and below a route only its own", () => {
		expect([P, A, B].map((value) => origin.below(value, P))).toEqual([true, true, true]);
		expect([P, A, B].map((value) => origin.below(value, A))).toEqual([false, true, false]);
	});
});

describe("origin.server", () => {
	it("is the strictest of the namer and the address when address said nothing", () => {
		expect(origin.server(P, null, P)).toBe(P);
		expect(origin.server(A, null, A)).toBe(A);
		expect(origin.server(A, null, P)).toBe(N);
		expect(origin.server(P, null, N)).toBe(N);
		expect(origin.server(P, null, S)).toBe(N);
	});

	it("is none as soon as address said anything", () => {
		const said = [{ addresses: [] }, { addresses: ["10.0.20.53"] }, { route: { id: "a" } }, undefined, false];
		expect(said.map((given) => origin.server(P, given, P))).toEqual(said.map(() => N));
	});
});

describe("origin.fact", () => {
	it("is the strictest of every source", () => {
		expect(origin.fact(P, P, P)).toBe(P);
		expect(origin.fact(P, N, P)).toBe(N);
		expect(origin.fact(A, P)).toBe(N);
		expect(() => origin.fact()).toThrow(TypeError);
	});
});

describe("origin.kept", () => {
	it("is true for public and for a route's origin", () => {
		expect([P, A, B].map((value) => origin.kept(value))).toEqual([true, true, true]);
	});

	it("is false for none and for everything else", () => {
		expect([N, ...STRAYS].filter((value) => origin.kept(value) !== false)).toEqual([]);
	});
});
