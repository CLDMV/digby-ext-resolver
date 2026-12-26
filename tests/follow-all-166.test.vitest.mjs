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
 * off or permissive, and own keys that came, changed or went. And what a follower is told that has kept answers of a resolver before
 * this one.
 */

import { describe, expect, it } from "vitest";
import { another, excepting, off, own } from "./helpers/excepting.mjs";
import { createWorld, INTERFACES, policy } from "./helpers/resolving.mjs";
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

describe("a follower that says what its kept answers rest on", () => {
	const { keyTag, algorithm, digestType, digest } = another("other.com.").data;
	const ONE = `${keyTag} ${algorithm} ${digestType} ${Buffer.from(digest).toString("hex")}`;
	const TWO = ONE.replace(/.$/, (last) => (last === "0" ? "1" : "0"));
	const KEYS = [own("other.com.", [ONE]), own("broken.com.", [TWO])];

	/** These entries and this policy from now on. There are no listeners, so nothing is asked. */
	async function enter(world, rows = [], how = {}) {
		world.resolver.apply({ policy: policy(how), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions: rows });
		await world.clock.run(0);
	}
	/** Follows a world, and writes down each `[change, basis]`. */
	async function listening(world, since) {
		const heard = [];
		world.resolver.follow((change, basis) => heard.push([change, basis]), since);
		await world.clock.run(0);
		return heard;
	}
	/** A resolver that was just started with these entries, and what a follower with `since` hears of it. */
	async function restarted(rows, how, since) {
		const world = createWorld();
		await enter(world, rows, how);
		return { world, heard: await listening(world, since) };
	}

	it("is told what they rest on now, and no more when it has kept nothing", async () => {
		const { heard } = await restarted([], ON, null);
		expect(heard).toStrictEqual([[{ names: [] }, expect.any(String)]]);
	});

	it("loses nothing to a restart with the same checking and the same own keys", async () => {
		const first = await restarted(KEYS, ON, null);
		const [[, since]] = first.heard;
		const { heard } = await restarted([...KEYS].reverse(), { ...ON, timeout: 900 }, since);
		expect(heard).toStrictEqual([[{ names: [] }, since]]);
		// a check that is switched off is written in the answers themselves
		const more = await restarted([off("plain.com."), ...KEYS], ON, since);
		expect(more.heard).toStrictEqual([[{ names: [] }, since]]);
	});

	it.each([
		["permissive", KEYS, PERMISSIVE],
		["off", KEYS, OFF],
		["another key", [own("other.com.", [TWO]), KEYS[1]], ON],
		["a name without its keys", [KEYS[0]], ON],
		["nothing it could say", KEYS, ON, ""]
	])("is told all, once, after a restart when they rest on %s", async (_, rows, how, unknown) => {
		const [[, since]] = (await restarted(rows, how, null)).heard;
		const { world, heard } = await restarted(KEYS, ON, unknown ?? since);
		expect(heard).toStrictEqual([[ALL, expect.any(String)]]);
		await enter(world, [off("plain.com."), ...KEYS], ON);
		expect(heard.slice(1)).toStrictEqual([[{ names: ["plain.com."] }, heard[0][1]]]);
	});

	it("is told when checking goes off, without all, and with all when it is on again", async () => {
		const { world, heard } = await restarted([], ON, null);
		const [[, on]] = heard;
		await enter(world, [], OFF);
		await enter(world, [], ON);
		expect(heard.slice(1)).toStrictEqual([
			[{ names: [] }, expect.any(String)],
			[ALL, on]
		]);
		expect(heard[1][1]).not.toBe(on);
	});

	it("loses nothing when the resolver reads its policy and keys only later", async () => {
		const [[, since]] = (await restarted(KEYS, ON, null)).heard;
		const world = createWorld();
		const heard = await listening(world, since);
		await enter(world, [off("plain.com."), ...KEYS], ON);
		expect(heard).toStrictEqual([[{ names: [] }, since]]);
	});

	it("that comes before the policy is known hears it with the first one", async () => {
		const world = createWorld();
		const heard = await listening(world, "something else");
		expect(heard).toEqual([]);
		await enter(world, [], ON);
		expect(heard).toStrictEqual([[ALL, expect.any(String)]]);
	});
});
