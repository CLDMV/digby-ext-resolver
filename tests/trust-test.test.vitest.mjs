/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-test.test.vitest.mjs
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
 * @fileoverview An administrator tries keys before he saves them, and the server is told when the entries in force change
 * (CLDMV/digby#16).
 */

import { describe, expect, it } from "vitest";
import { another, CORP, excepting, off, own } from "./helpers/excepting.mjs";
import { settle } from "./helpers/asking.mjs";
import { INTERFACES, policy, watched } from "./helpers/resolving.mjs";
import { REAL, type, wrong } from "./helpers/trusting.mjs";

const OTHER = "203.0.113.22";
const ROUTE = [{ name: "corp.home.", kind: "stub", to: [CORP] }];

/** What the test of keys answers for `name`. */
async function tried(world, name, keys, more = {}) {
	const out = await settle(world, world.resolver.check({ name, keys, ...more }));
	return out.value ?? out.error.code;
}

describe("D11: the test of keys", () => {
	it("says whether the zone holds with these keys, and only with these", async () => {
		const world = await excepting();
		expect(await tried(world, "other.com.", [world.line("other.com.")])).toEqual({ ok: true, reason: null });
		expect(await tried(world, "other.com.", [world.line("other.com.", another("other.com."))])).toEqual({ ok: false, reason: "key" });
	});

	it("doesn't go by what was learnt before", async () => {
		const world = await excepting();
		await world.question("www.other.com.");
		expect(await tried(world, "other.com.", [world.line("other.com.", another("other.com."))])).toEqual({ ok: false, reason: "key" });
	});

	it("says that a signature is wrong", async () => {
		const spoil = (records) => records.flatMap((each) => (each.type === type.RRSIG && each.data.typeCovered === type.DNSKEY ? wrong(each, 1) : [each]));
		const world = await excepting({
			tree: { change: (message, about) => (about.address === OTHER ? { ...message, answers: spoil(message.answers) } : message) }
		});
		expect(await tried(world, "other.com.", [world.line("other.com.")])).toEqual({ ok: false, reason: "signature" });
	});

	it("says that nobody answered", async () => {
		const world = await excepting({ tree: { drop: [OTHER] } });
		expect(await tried(world, "other.com.", [world.line("other.com.")])).toEqual({ ok: false, reason: "silent" });
	});

	it("asks a zone behind a route by the route alone", async () => {
		const world = await excepting({ zones: ROUTE });
		const route = world.engine.route(true, "corp.home.");
		const since = world.mark();
		expect(await tried(world, "corp.home.", [world.line("corp.home.")], { route, address: (host, from) => world.engine.address(true, host, from) })).toEqual({
			ok: true,
			reason: null
		});
		const home = world.sent(since).filter((each) => each.toLowerCase().includes(" corp.home. "));
		expect(home.length).toBeGreaterThan(0);
		expect(home.filter((each) => !each.startsWith(`${CORP} `))).toEqual([]);
	});

	it("refuses only lines that an entry would be refused for", async () => {
		const world = await excepting();
		const since = world.mark();
		expect(await tried(world, "other.com.", ["nonsense"])).toEqual({ field: "keys.0", reason: "line" });
		expect(await tried(world, ".", [world.line("com.")])).toEqual({ field: "name", reason: "value" });
		expect(world.sent(since)).toEqual([]);
	});

	it("keeps nothing", async () => {
		const world = await excepting({ parent: ["other.com."] });
		expect((await tried(world, "other.com.", [world.line("other.com.")])).ok).toBe(true);
		expect((await world.question("www.other.com.")).error?.code).toBe("bogus");
	});

	it("works while checking is off", async () => {
		const world = await excepting();
		await world.entries([], { validation: "off" });
		expect(await tried(world, "other.com.", [world.line("other.com.")])).toEqual({ ok: true, reason: null });
	});
});

/** A world with a follower that writes down what it is told. */
async function followed() {
	const world = await excepting();
	await world.entries([]);
	const told = [];
	const end = world.resolver.follow(({ names }) => told.push(names));
	/** These entries, and what was told of them. */
	const change = async (rows, how) => {
		told.length = 0;
		await world.entries(rows, how);
		await world.clock.run(0);
		return [...told];
	};
	return { world, told, end, change };
}

describe("D12: the server is told", () => {
	it("of every entry that came, went or changed, and of nothing else", async () => {
		const { world, change } = await followed();
		const broken = off("broken.com.");
		const keys = own("other.com.", [world.line("other.com.")]);
		expect(await change([broken, keys])).toEqual([["broken.com.", "other.com."]]);
		expect(await change([broken, keys], { timeout: 900 })).toEqual([]);
		expect(await change([{ ...broken, note: "x" }, keys], { timeout: 900 })).toEqual([]);
		expect(await change([off("broken.com.", { until: REAL + 7200 }), keys])).toEqual([["broken.com."]]);
		expect(await change([keys])).toEqual([["broken.com."]]);
		expect(await change([])).toEqual([["other.com."]]);
	});

	it("of one that ended by time", async () => {
		const { world, told, change } = await followed();
		await change([off("broken.com.", { until: REAL + 100 })]);
		told.length = 0;
		await world.clock.run(100_000);
		world.resolver.look();
		await world.clock.run(0);
		expect(told).toEqual([["broken.com."]]);
	});

	it("after the last call under the old rule has ended", async () => {
		const { world, end } = await followed();
		await world.entries([off("broken.com.")]);
		await world.clock.run(0);
		end();
		world.hold = true;
		const call = watched(world.resolve("www.other.com."));
		await world.clock.run(0);
		expect(call.done).toBe(null);
		const seen = [];
		world.resolver.follow(() => seen.push(call.done?.error?.code ?? "running"));
		world.resolver.apply({ policy: policy(), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions: [] });
		await world.release();
		expect(seen).toEqual(["unready"]);
	});

	it("without waiting for a server or a check, whatever the calls under the old rule are at", async () => {
		const world = await excepting({ tree: { drop: [OTHER] } });
		await world.entries([off("broken.com.")]);
		await world.clock.run(0);
		const told = [];
		world.resolver.follow(({ names }) => told.push(names));
		const calls = ["a", "b", "c"].map((label) => watched(world.resolve(`${label}.other.com.`)));
		await world.clock.run(0);
		world.hold = true;
		calls.push(watched(world.resolve("www.example.com.")));
		await world.clock.run(0);
		expect([calls.map((call) => call.done), world.held.length > 0]).toEqual([[null, null, null, null], true]);
		const at = world.clock.now();
		await world.entries([]);
		await world.clock.run(0);
		expect([told, calls.map((call) => call.done?.error?.code), world.clock.now() - at]).toEqual([[["broken.com."]], Array(4).fill("unready"), 0]);
		await world.release();
	});

	it("goes on to the others when one of them fails, and stops for one that ended", async () => {
		const { world, told, end, change } = await followed();
		const later = [];
		world.resolver.follow(() => {
			throw new Error("follower stand-in");
		});
		world.resolver.follow(async () => {
			throw new Error("follower stand-in");
		});
		world.resolver.follow(({ names }) => later.push(names));
		end();
		expect(await change([off("broken.com.")])).toEqual([]);
		expect([told, later]).toEqual([[], [["broken.com."]]]);
		expect(world.warnings).toEqual(Array(2).fill("resolver: a follower of the entries failed"));
	});
});

describe("D13: the entries in the status", () => {
	it("are listed as they stand, the damaged ones too", async () => {
		const world = await excepting();
		expect(world.resolver.status().trust).toBeUndefined();
		await world.entries([off("broken.com."), own("other.com.", ["nonsense"]), { name: 7, kind: "keys" }]);
		expect(world.resolver.status().trust).toEqual([
			{ name: "broken.com.", kind: "unchecked", until: REAL + 3600, damaged: null },
			{ name: "other.com.", kind: "keys", until: null, damaged: "line" },
			{ name: null, kind: null, until: null, damaged: "value" }
		]);
	});
});
