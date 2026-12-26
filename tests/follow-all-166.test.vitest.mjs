/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/follow-all-166.test.vitest.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview When the follower is told that nothing it has kept may be used (`all`, CLDMV/digby#166): checking on again after
 * off or permissive, and own keys that came, changed or went.
 */

import { describe, expect, it } from "vitest";
import { another, excepting, off, own } from "./helpers/excepting.mjs";
import { REAL } from "./helpers/trusting.mjs";

/** A world whose entries are `rows` under `how`, with a follower; `change` gives what it was told of a change. */
async function followed(rows = [], how = {}) {
	const world = await excepting();
	await world.entries(rows, how);
	await world.clock.run(0);
	const told = [];
	world.resolver.follow((change) => told.push(change));
	const change = async (next, settings) => {
		told.length = 0;
		await world.entries(next, settings);
		await world.clock.run(0);
		return [...told];
	};
	return { world, change };
}

const OFF = { validation: "off" };
const PERMISSIVE = { validation: "permissive" };
const ON = { validation: "on" };
const ALL = { names: [], all: true };

describe("checking on again", () => {
	it.each([
		["off", OFF],
		["permissive", PERMISSIVE]
	])("after %s everything is told, once", async (_, before) => {
		const { change } = await followed();
		expect(await change([], before)).toEqual([]);
		expect(await change([], ON)).toStrictEqual([ALL]);
		expect(await change([], { ...ON, timeout: 900 })).toEqual([]);
	});

	it("after off and then permissive, at on and not before", async () => {
		const { change } = await followed();
		expect([await change([], OFF), await change([], PERMISSIVE)]).toEqual([[], []]);
		expect(await change([], ON)).toEqual([ALL]);
	});

	it("tells nothing when checking goes from on to off or permissive, or a setting is saved as it was", async () => {
		const { change } = await followed();
		expect([await change([], ON), await change([], PERMISSIVE), await change([], OFF)]).toEqual([[], [], []]);
	});

	it("names the entries that came meanwhile, with all", async () => {
		const { change } = await followed();
		await change([], OFF);
		expect(await change([off("broken.com.")], OFF)).toEqual([]);
		expect(await change([off("broken.com.")], ON)).toEqual([{ names: ["broken.com."], all: true }]);
	});

	it("is what permissive needs: what would be refused is handed out under it", async () => {
		const { world } = await followed();
		await world.entries([], PERMISSIVE);
		const lax = await world.question("www.broken.com.");
		await world.entries([], ON);
		const strict = await world.question("www.broken.com.");
		expect([lax.value?.answers.length > 0, lax.value?.authenticated, strict.error?.code]).toEqual([true, false, "bogus"]);
	});
});

describe("own keys", () => {
	it("that come, change or go are told with all, an entry that only switches a check off is not", async () => {
		const { world, change } = await followed();
		const keys = own("other.com.", [world.line("other.com.")]);
		const changed = own("other.com.", [world.line("other.com.", another("other.com."))]);
		const names = ["other.com."];
		expect(await change([keys])).toEqual([{ names, all: true }]);
		expect(await change([{ ...keys, note: "x" }])).toEqual([]);
		expect(await change([changed])).toEqual([{ names, all: true }]);
		expect(await change([])).toEqual([{ names, all: true }]);
		expect(await change([off("other.com.")])).toStrictEqual([{ names }]);
		expect(await change([off("other.com.", { until: REAL + 7200 })])).toStrictEqual([{ names }]);
		expect(await change([])).toStrictEqual([{ names }]);
	});

	it("that take the place of a switched-off check, or give it up, are told with all", async () => {
		const { world, change } = await followed([off("other.com.")]);
		const keys = own("other.com.", [world.line("other.com.")]);
		expect(await change([keys])).toEqual([{ names: ["other.com."], all: true }]);
		expect(await change([off("other.com.")])).toEqual([{ names: ["other.com."], all: true }]);
	});

	it("don't make another entry's change tell all", async () => {
		const { world, change } = await followed();
		const keys = own("other.com.", [world.line("other.com.")]);
		await change([keys]);
		expect(await change([keys, off("broken.com.")])).toStrictEqual([{ names: ["broken.com."] }]);
	});
});
