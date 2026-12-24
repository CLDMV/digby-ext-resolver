/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/servers.test.vitest.mjs
 *	@Date: 2026-12-23T22:02:56-08:00 (1798092176)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T22:02:56-08:00 (1798092176)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/servers.mjs: waits, being down, the pause of a failed cut, the choice, the families and the running counts.
 */

import { describe, expect, it } from "vitest";
import { createWorld, entriesOf, held, server } from "./helpers/asking.mjs";

const S = server("198.51.100.1");
const T = server("198.51.100.2");
const SIX = server("2001:db8::1");
/** Two names that stayed silent: what starts a cut's rest. */
const fail = (world, call, cut, origin) => {
	world.servers.failed.note(call, cut, origin, "a");
	world.servers.failed.note(call, cut, origin, "b");
};

describe("waits", () => {
	it("waits 800 ms for a server never asked, then by its times, 200 ms at least and the setting at most", () => {
		const world = createWorld();
		const call = world.call();
		const wait = () => world.servers.wait(call, S);
		expect(wait()).toBe(800);
		world.servers.answered(call, S, 100);
		// srtt 100 and variance 50 (RFC 6298 2.2).
		expect(wait()).toBe(300);
		world.servers.answered(call, S, 100);
		expect(wait()).toBe(250);
		world.servers.answered(call, T, 1);
		expect(world.servers.wait(call, T)).toBe(200);
		world.servers.answered(call, SIX, 2_000);
		expect(world.servers.wait(call, SIX)).toBe(1_500);
		expect(world.servers.wait(world.call({ timeout: 500 }), server("198.51.100.3"))).toBe(500);
	});

	it("is down after three silences in a row, for 60 s and then twice as long up to 5 minutes", () => {
		const world = createWorld();
		const call = world.call();
		world.servers.silent(call, S, "a");
		world.servers.silent(call, S, "b");
		expect(held(world, S).until).toBeUndefined();
		const pauses = [];
		for (let i = 0; i < 5; i++) {
			world.servers.silent(call, S, "c");
			const { until } = held(world, S);
			pauses.push(until - world.clock.now());
			world.clock.advance(until - world.clock.now());
		}
		expect(pauses).toEqual([60_000, 120_000, 240_000, 300_000, 300_000]);
	});
});

describe("a failed cut", () => {
	it("rests 5 s and twice as long each time, up to 60 s and staying there", () => {
		const world = createWorld();
		const call = world.call();
		world.servers.failed.note(call, "cut", "public", "first");
		const pauses = [];
		for (let i = 0; i < 6; i++) {
			world.servers.failed.note(call, "cut", "public", `name ${i}`);
			const [entry] = entriesOf(world, "failed");
			pauses.push(entry?.value.pause);
			expect(world.servers.failed.enter(call, "cut", "public", false)).toBe(false);
			world.clock.advance(entry.value.pause);
			expect(world.servers.failed.enter(call, "cut", "public", false)).toBe(true);
		}
		expect(pauses).toEqual([5_000, 10_000, 20_000, 40_000, 60_000, 60_000]);
	});

	it("keeps a rest that is over for 2 minutes, so that the next one is twice as long", () => {
		const world = createWorld();
		const call = world.call();
		fail(world, call, "cut", "public");
		world.clock.advance(11_000);
		world.servers.failed.note(call, "cut", "public", "c");
		expect(entriesOf(world, "failed")[0]?.value.pause).toBe(10_000);
	});

	it("rule 10: a second failure during the pause changes nothing, and the root rests 5 s and never longer", () => {
		const world = createWorld();
		const call = world.call();
		fail(world, call, "cut", "public");
		world.clock.advance(4_000);
		world.servers.failed.note(call, "cut", "public", "c");
		expect(entriesOf(world, "failed")[0].value).toMatchObject({ until: 6_000, pause: 5_000 });
		const pauses = [];
		for (let i = 0; i < 3; i++) {
			fail(world, call, "", "public");
			const root = entriesOf(world, "failed").find((entry) => entry.key === "");
			pauses.push(root?.value.pause);
			world.clock.advance(5_000);
		}
		expect(pauses).toEqual([5_000, 5_000, 5_000]);
	});

	it("rule 12: a public answer after more than 10 s without one clears the public notes made since, on both sides", () => {
		const world = createWorld();
		const inside = world.call();
		const outside = world.call({ lan: false });
		const own = server("10.0.10.53", { origin: "route#a", route: "stub" });
		world.servers.good(inside, S);
		fail(world, inside, "kept", "public");
		world.clock.advance(1);
		fail(world, inside, "in", "public");
		fail(world, outside, "out", "public");
		fail(world, inside, "route", "route#a");
		world.servers.lame.note(inside, S, "in");
		const keys = () => entriesOf(world, "failed").map((entry) => entry.key).sort();
		world.clock.advance(9_999);
		world.servers.good(inside, own);
		world.servers.good(inside, S);
		// 10,000 ms without one is not yet an outage.
		expect(keys()).toEqual(["in", "kept", "out", "route"]);
		world.clock.advance(1);
		fail(world, inside, "late", "public");
		world.clock.advance(10_000);
		world.servers.good(world.call({ isolated: true }), S);
		expect(keys()).toEqual(["in", "kept", "late", "out", "route"]);
		world.servers.good(inside, S);
		expect(keys()).toEqual(["in", "kept", "out", "route"]);
	});

	it("rule 12: what was noted before the last good answer stays", () => {
		const world = createWorld();
		const inside = world.call();
		const outside = world.call({ lan: false });
		world.servers.good(inside, S);
		fail(world, inside, "old", "public");
		world.clock.advance(1);
		fail(world, outside, "out", "public");
		fail(world, inside, "route", "route#a");
		world.servers.lame.note(inside, S, "in");
		world.clock.advance(10_001);
		world.servers.good(inside, S);
		expect(entriesOf(world, "failed").map((entry) => entry.key).sort()).toEqual(["old", "route"]);
		expect(entriesOf(world, "lame")).toEqual([]);
	});
});

describe("the choice", () => {
	const list = [1, 2, 3, 4, 5, 6].map((n) => server(`198.51.100.${n}`));

	/** Four times that are known and two servers never asked. */
	function measured() {
		const world = createWorld();
		const call = world.call();
		[10, 50, 110, 900].forEach((time, i) => world.servers.answered(call, list[i], time));
		return { world, call };
	}

	it("takes 95 in 100 of 20,000 draws from the servers within 100 ms of the fastest, and gives the others their turn", () => {
		const { world, call } = measured();
		const counts = list.map(() => 0);
		for (let i = 0; i < 20_000; i++) counts[list.indexOf(world.servers.choose(call, list, new Map(), false))]++;
		console.log("choice: draws for each server", counts);
		const near = (counts[0] + counts[1] + counts[2]) / 20_000;
		expect(near).toBeGreaterThan(0.94);
		expect(near).toBeLessThan(0.96);
		expect(counts.every((count) => count > 100)).toBe(true);
	});

	it("asks nobody twice before everyone had one try", () => {
		const { world, call } = measured();
		const tries = new Map();
		for (let i = 0; i < 12; i++) {
			const chosen = world.servers.choose(call, list, tries, false);
			tries.set(chosen, (tries.get(chosen) ?? 0) + 1);
			if (i === 5) expect([...tries.values()]).toEqual([1, 1, 1, 1, 1, 1]);
		}
		expect([...tries.values()]).toEqual([2, 2, 2, 2, 2, 2]);
	});

	it("puts a server without EDNS last for a signed zone only", () => {
		const world = createWorld();
		const call = world.call();
		world.servers.note(call, S, "edns");
		const pick = (signed) => {
			const got = new Set();
			for (let i = 0; i < 50; i++) got.add(world.servers.choose(call, [S, T], new Map(), signed).address);
			return [...got].sort();
		};
		expect([pick(true), pick(false)]).toEqual([[T.address], [S.address, T.address]]);
	});
});

describe("the families", () => {
	const both = ["203.0.113.1", "2001:db8::9"];
	const probes = (answers) => {
		const calls = [];
		const probe = (family) => {
			calls.push(family);
			return answers[family]();
		};
		return { calls, probe };
	};
	const yes = () => Promise.resolve(true);
	const no = () => Promise.resolve(false);

	it("W17: puts IPv4 first while both are unknown", () => {
		const world = createWorld();
		expect(world.call().ranks).toEqual({ 4: 1, 6: 2 });
		expect(world.servers.choose(world.call(), [SIX, S], new Map(), false)).toBe(S);
	});

	it("W17: puts the family that works first, either way round", async () => {
		for (const [four, six, ranks] of [
			[yes, no, { 4: 0, 6: 3 }],
			[no, yes, { 4: 3, 6: 0 }]
		]) {
			const world = createWorld({ probe: probes({ 4: four, 6: six }).probe });
			world.servers.families.addresses(both);
			await world.clock.run(0);
			expect(world.call().ranks).toEqual(ranks);
		}
	});

	it("W17: ends a rest only by one question of its own, never by a client's call", async () => {
		let good = false;
		let release = null;
		const { calls, probe } = probes({
			4: yes,
			6: () => (good ? new Promise((resolve) => (release = resolve)) : Promise.resolve(false))
		});
		const world = createWorld({ probe });
		world.servers.families.addresses(both);
		await world.clock.run(0);
		const before = world.call();
		world.servers.families.answered(before, SIX);
		expect(world.servers.families.state()).toEqual({ 4: "works", 6: "rests" });
		good = true;
		world.clock.advance(299_999);
		world.call();
		expect(calls).toEqual([4, 6]);
		world.clock.advance(1);
		world.call({ isolated: true });
		expect(calls).toEqual([4, 6]);
		world.call();
		world.call();
		expect(calls).toEqual([4, 6, 6]);
		release(true);
		await world.clock.run(0);
		expect(world.servers.families.state()).toEqual({ 4: "works", 6: "works" });
		// The call that was under way keeps its order.
		expect(before.ranks).toEqual({ 4: 0, 6: 3 });
	});

	it("rule 19: counts IPv6 only with a public address and IPv4 only past loopback and link-local", async () => {
		const { calls, probe } = probes({ 4: yes, 6: yes });
		const world = createWorld({ probe });
		world.servers.families.addresses(["127.0.0.1", "169.254.1.1", "::1", "fe80::1%eth0", "fd00::1"]);
		expect(world.servers.families.state()).toEqual({ 4: "absent", 6: "absent" });
		expect(calls).toEqual([]);
		world.servers.families.addresses(["10.0.10.2", "2001:db8::2"]);
		await world.clock.run(0);
		expect(calls).toEqual([4, 6]);
		expect(world.servers.families.state()).toEqual({ 4: "works", 6: "works" });
	});

	it("rule 19: runs one probe for each family at a time, and takes a probe that throws as false", async () => {
		const calls = [];
		const world = createWorld({
			probe: (family) => {
				calls.push(family);
				if (family === 6) throw new Error("no");
				return new Promise(() => {});
			}
		});
		world.servers.families.addresses(both);
		await world.clock.run(0);
		world.servers.families.addresses(both);
		await world.clock.run(0);
		expect(calls.filter((family) => family === 4)).toEqual([4]);
		expect(world.servers.families.state()).toEqual({ 4: "unknown", 6: "rests" });
	});

	it("rests a family after five failures in a row from different servers, while the other works", async () => {
		const world = createWorld({ probe: no });
		const call = world.call();
		const six = (n) => server(`2001:db8::${n}`);
		const state = () => world.servers.families.state()[6];
		for (let i = 0; i < 9; i++) world.servers.families.failed(call, six(1));
		world.servers.families.answered(call, S);
		for (const n of [2, 3, 4]) world.servers.families.failed(call, six(n));
		await world.clock.run(0);
		expect(state()).toBe("unknown");
		world.servers.families.failed(call, six(5));
		await world.clock.run(0);
		expect(state()).toBe("rests");
		expect(world.call().ranks).toEqual({ 4: 0, 6: 3 });
		expect(world.call({ ipv6: "on" }).ranks).toEqual({ 4: 0, 6: 0 });
	});
});

describe("the running counts", () => {
	it("gives 50 places to a public address and 400 to a route's, and each place back once", () => {
		const world = createWorld();
		const take = (to, count) => Array.from({ length: count }, () => world.servers.place(to));
		const open = take(S, 50);
		expect(open.every((release) => release !== null)).toBe(true);
		expect(world.servers.place(S)).toBeNull();
		const route = take(server("10.0.10.1", { origin: "route#a", route: "forward" }), 400);
		expect(route.every((release) => release !== null)).toBe(true);
		expect(world.servers.place(server("10.0.10.1", { origin: "route#a", route: "forward" }))).toBeNull();
		open[0]();
		open[0]();
		expect(world.servers.status().running.total).toBe(449);
		expect(world.servers.place(S)).not.toBeNull();
		expect(world.servers.place(S)).toBeNull();
	});
});
