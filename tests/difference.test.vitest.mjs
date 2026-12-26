/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/difference.test.vitest.mjs
 *	@Date: 2026-12-25T14:00:00-08:00 (1798236000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T14:00:00-08:00 (1798236000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/difference.mjs: which of a reading's values counts, and whether it may be used. Days are days of the numbers
 * given here; no clock and no packet.
 */

import { describe, expect, it } from "vitest";
import { asks, behind, big, candidate, fits, judge, TEXTS, unconfirmed } from "../src/lib/difference.mjs";
import { limits } from "../src/lib/limits.mjs";

const HOUR = 3_600;
const DAY = 86_400;
/** The root line. */
const LINE = 1_800_000_000;
const END = LINE + 13 * DAY;

/** A difference of so many seconds, positive when the machine is ahead. */
const ahead = (seconds, servers = 2) => ({ offset: seconds * 1000, base: 7, servers, since: 11 });

/** The facts for `judge`: the right time is an hour after the line, and the machine is `seconds` ahead of it. */
const facts = (seconds, over) => ({
	machine: LINE + HOUR + seconds,
	line: LINE,
	end: END,
	direct: false,
	forwarded: false,
	said: null,
	expired: false,
	known: true,
	...over
});

const why = (found, seconds, over) => judge(found, facts(seconds, over)).why;

describe("which value counts", () => {
	const reading = (main, waiting) => ({
		offset: main === null ? null : main * 1000,
		servers: 2,
		since: 11,
		base: 7,
		waiting: waiting === null ? null : { offset: waiting * 1000, since: 12, base: 8 }
	});
	const at = (seconds) => ({ machine: LINE + HOUR + seconds, line: LINE, direct: true });
	const counts = (value, over) => candidate(value, { ...at(20 * DAY), ...over });

	it("is the only one there is, a waiting one as one server's", () => {
		expect(counts(reading(20 * DAY, null))).toEqual({ offset: 20 * DAY * 1000, base: 7, servers: 2, since: 11 });
		expect(counts(reading(null, 20 * DAY))).toEqual({ offset: 20 * DAY * 1000, base: 8, servers: 1, since: 12 });
		expect([counts(reading(null, null)), counts(null)]).toEqual([null, null]);
	});

	it("is the waiting one only where the root backs it and not the other", () => {
		expect(counts(reading(0, 20 * DAY)).servers, "backed").toBe(1);
		expect(counts(reading(0, 20 * DAY), { direct: false }).servers, "a forwarded SOA backs nothing").toBe(2);
		expect(counts(reading(0, 19 * DAY)).servers, "far from the line").toBe(2);
		expect(candidate(reading(0, 100), at(0)).servers, "both backed").toBe(2);
	});

	it.each([
		["at the line", HOUR, 1],
		["a second before it", HOUR + 1, 2],
		["as far after it as one server reaches", HOUR - limits.time.near, 1],
		["a second further", HOUR - limits.time.near - 1, 2]
	])("backs a waiting value whose time is %s", (_name, less, servers) => {
		// The machine is 20 days ahead of an hour after the line; the waiting value takes `less` off that too.
		expect(counts(reading(0, 20 * DAY + less)).servers).toBe(servers);
	});
});

describe("whether it may be used", () => {
	it("is used without a word up to the tolerance, measured in milliseconds", () => {
		const limit = limits.check.tolerance * 1000;
		for (const offset of [0, limit, -limit])
			expect(judge({ offset, servers: 1 }, facts(0, { end: null }))).toEqual({ use: true, by: null, why: null });
		for (const offset of [limit + 1, -limit - 1]) expect(judge({ offset, servers: 1 }, facts(0, { end: null })).why).toBe("unseen");
	});

	it.each([
		["before the line", 2 * HOUR, {}, "line"],
		["at the line", HOUR, {}, null],
		["at the end of the newest root signature", HOUR - 13 * DAY, {}, null],
		["a second after it", HOUR - 13 * DAY - 1, {}, "end"]
	])("judges a time %s", (_name, seconds, over, expected) => {
		// The machine says an hour after the line, so the difference's time is that less the difference.
		expect(why(ahead(seconds), 0, over)).toBe(expected);
	});

	it("goes by the order of the rules", () => {
		const no = { kind: "refuse", offset: 2 * HOUR, at: LINE };
		expect(why(ahead(2 * HOUR, 1), 0, { end: null, said: no }), "no root signature first").toBe("unseen");
		expect(why(ahead(2 * HOUR, 1), 0, { said: no }), "then the line").toBe("line");
		const forward = { kind: "refuse", offset: -5 * DAY, at: LINE };
		expect(why(ahead(-5 * DAY, 1), -5 * DAY, { said: forward }), "then the administrator").toBe("refused");
		expect(why(ahead(-5 * DAY, 1), -5 * DAY, {}), "then one server").toBe("alone");
	});

	it("takes the administrator's yes against one server, no confirmation and an unknown start", () => {
		for (const seconds of [-5 * DAY, 5 * DAY]) {
			const said = { kind: "accept", offset: seconds, at: LINE };
			const over = { said, expired: true, known: false };
			expect(judge(ahead(seconds, 1), facts(seconds, over))).toEqual({ use: true, by: "person", why: null });
		}
	});

	it("but not his yes against the line or the end", () => {
		const said = (offset) => ({ kind: "accept", offset, at: LINE });
		expect(why(ahead(2 * HOUR), 0, { said: said(2 * HOUR) })).toBe("line");
		expect(why(ahead(-20 * DAY), 0, { said: said(-20 * DAY) })).toBe("end");
	});

	it("takes one server only near the line, with an SOA from the root's servers", () => {
		expect(why(ahead(2 * DAY, 1), 2 * DAY, { direct: true })).toBe(null);
		expect(why(ahead(2 * DAY, 1), 2 * DAY, { direct: false })).toBe("alone");
		expect(why(ahead(-2 * DAY, 1), -2 * DAY, { direct: true }), "behind as well").toBe(null);
		expect(why(ahead(-2 * DAY, 1), 0, { direct: true }), "far from the line").toBe("alone");
	});

	it.each([
		["as far as needs none", -limits.time.free, 0, {}, null],
		["a second further", -limits.time.free - 1, 0, {}, "unconfirmed"],
		["further, and the line proves it", -5 * DAY, -5 * DAY, {}, null],
		["further, as far after the line as the proof reaches", -5 * DAY - limits.time.near + HOUR, -5 * DAY, {}, null],
		["further, a second more than that", -5 * DAY - limits.time.near + HOUR - 1, -5 * DAY, {}, "unconfirmed"],
		["further, and the line is as far ahead as the tolerance", -4 * HOUR, -HOUR - limits.check.tolerance, {}, "unconfirmed"],
		["further, while there is time for it", -5 * DAY, 0, { expired: false }, null],
		["forwarded, as far as needs none", -limits.time.near, 0, { forwarded: true }, null],
		["forwarded, a second further", -limits.time.near - 1, 0, { forwarded: true }, "unconfirmed"]
	])("behind: %s", (_name, seconds, machine, over, expected) => {
		const found = judge(ahead(seconds), facts(machine, { expired: true, ...over }));
		expect(found).toEqual(expected === null ? { use: true, by: "digby", why: null } : { use: false, by: null, why: expected });
	});

	it("says of a correction forward whether it needs a confirmation", () => {
		const needs = (offset, forwarded) => unconfirmed(offset, facts(0, { forwarded }));
		expect([needs(-limits.time.free * 1000, false), needs(-limits.time.free * 1000 - 1, false)]).toEqual([false, true]);
		expect([needs(-limits.time.near * 1000, true), needs(-limits.time.near * 1000 - 1, true)]).toEqual([false, true]);
		expect(needs(20 * DAY * 1000, false), "one backwards").toBe(false);
	});

	it("says what is big and what proves a clock behind", () => {
		const { tolerance } = limits.check;
		const limit = tolerance * 1000;
		expect([limit, -limit, limit + 1, -limit - 1].map(big)).toEqual([false, false, true, true]);
		expect([behind(LINE, LINE - tolerance), behind(LINE, LINE - tolerance - 1)]).toEqual([false, true]);
	});

	it("ahead: used when the start is known, else not", () => {
		expect(judge(ahead(5 * DAY), facts(5 * DAY, { expired: true }))).toEqual({ use: true, by: "digby", why: null });
		expect(why(ahead(5 * DAY), 5 * DAY, { known: false })).toBe("first");
	});

	it("asks for one server, no confirmation and an unknown start", () => {
		expect(["alone", "unconfirmed", "first"].map(asks)).toEqual([true, true, true]);
		expect([null, "unseen", "line", "end", "refused"].map(asks)).toEqual([false, false, false, false, false]);
	});
});

describe("what the administrator said", () => {
	const said = { offset: 1000, at: LINE };
	const covers = (offset, at = LINE) => fits(said, offset, at);

	it("covers the difference give or take the tolerance, and a little more each day", () => {
		const { tolerance } = limits.check;
		const { drift } = limits.time;
		expect([covers(1000 + tolerance), covers(1000 - tolerance), covers(1001 + tolerance), covers(999 - tolerance)]).toEqual([
			true,
			true,
			false,
			false
		]);
		expect([
			covers(1000 + tolerance + 10 * drift, LINE + 10 * DAY),
			covers(1001 + tolerance + 10 * drift, LINE + 10 * DAY)
		]).toEqual([true, false]);
		expect(covers(1001 + tolerance, LINE - 10 * DAY), "a time before it was said adds nothing").toBe(false);
	});

	it("has a text for each refusal of the button", () => {
		expect(Object.keys(TEXTS)).toEqual(["changed", "none"]);
	});
});
