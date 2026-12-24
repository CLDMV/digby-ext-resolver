/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/limits.test.vitest.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/limits.mjs: the shape of the table and what has to hold between its values.
 */

import { describe, expect, it } from "vitest";
import { limits } from "../src/lib/limits.mjs";

/** Every value in the table with its dotted path, the objects included. */
function walk(value, path = "limits", found = []) {
	found.push([path, value]);
	if (value !== null && typeof value === "object") for (const [key, child] of Object.entries(value)) walk(child, `${path}.${key}`, found);
	return found;
}

const all = walk(limits);
const objects = all.filter(([, value]) => value !== null && typeof value === "object");

describe("the limits", () => {
	it("are frozen at every depth", () => {
		expect(objects.length).toBeGreaterThan(10);
		expect(objects.filter(([, value]) => !Object.isFrozen(value)).map(([path]) => path)).toEqual([]);
	});

	it("are all whole numbers above 0", () => {
		const bad = all.filter(([, value]) => value === null || typeof value !== "object").filter(([, value]) => !Number.isInteger(value) || value <= 0);
		expect(bad).toEqual([]);
	});

	it("have no name with a capital letter", () => {
		expect(all.map(([path]) => path).filter((path) => /[A-Z]/.test(path))).toEqual([]);
	});

	it("keep the exchanges in flight within what rummage allows", () => {
		// rummage's planned limits on exchanges in flight, in all and to one address: forward 1,500 and 500, recursion 2,000 and 500.
		expect(limits.exchange.total).toBeLessThanOrEqual(1500);
		expect(limits.exchange.route).toBeLessThanOrEqual(500);
		expect(limits.exchange.total).toBeLessThan(2000);
		expect(limits.exchange.public).toBeLessThanOrEqual(500);
	});

	it("keep the address lookups inside a call's exchanges", () => {
		expect(limits.lookup.cut).toBeLessThanOrEqual(limits.lookup.call);
		expect(limits.lookup.call).toBeLessThan(limits.call.exchanges);
	});

	it("never start a wait above its longest", () => {
		const pairs = objects.filter(([, value]) => "first" in value && "most" in value);
		expect(pairs.length).toBeGreaterThanOrEqual(4);
		expect(pairs.filter(([, value]) => value.first > value.most).map(([path]) => path)).toEqual([]);
	});

	it("keep a negative answer between the least and the most", () => {
		expect(limits.keep.least).toBeLessThan(limits.keep.negative);
		expect(limits.keep.negative).toBeLessThan(limits.keep.most);
	});

	it("allow the hashes for one denial of a reverse IPv6 name", () => {
		// 35 hashes, each of the highest iteration count taken plus one round.
		expect(limits.check.rounds).toBeGreaterThanOrEqual(35 * (limits.check.iterations + 1));
	});
});
