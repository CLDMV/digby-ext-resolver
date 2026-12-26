/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/join-4.test.vitest.mjs
 *	@Date: 2026-12-26T02:00:00-08:00 (1798279200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T02:00:00-08:00 (1798279200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Where the root key entered by hand (CLDMV/digby#109) meets the second set of parts while the forwarders are down
 * (CLDMV/digby#119): an offered key goes to the set that answers, every other set looks again, and the forwarders' set does so once one of them is back.
 */

import { describe, expect, it } from "vitest";
import { createAnchors } from "../src/lib/anchors.mjs";
import { createFallback } from "../src/lib/fallback.mjs";
import { createFollow } from "../src/lib/follow.mjs";
import { createStore } from "../src/lib/store.mjs";
import { createAnchorWorld } from "./helpers/anchors.mjs";
import { decode } from "./helpers/asking.mjs";
import { behind, came, createWorld, forwardTo, FWD, tree, WWW } from "./helpers/resolving.mjs";
import { rootServer, serveAll, watch } from "./helpers/root.mjs";
import { type } from "./helpers/sign.mjs";

/** createFallback for one unencrypted forwarder over the sets that `create` gives. */
const over = (create, clock = {}) =>
	createFallback({
		options: { policy: { mode: "forward", forward: { to: [{ address: FWD }], fallback: false } } },
		create,
		entries: () => ({}),
		homes: { holds: () => false },
		apart: (fn) => fn(),
		clock,
		time: { wall: () => 0 },
		warn: () => {}
	});

/**
 * Over stand-in sets, the forwarders' first. `seen` has for each what it was told, in order: who offered a key, and "again". `state.lost`:
 * are the forwarders down; `state.rooted`: has the own set found the root. An offer is answered by `answer()`.
 */
function standing({ lost = false, answer }) {
	const seen = [];
	const state = { lost, rooted: true };
	const create = () => {
		const told = [];
		seen.push(told);
		return {
			start() {},
			stop() {},
			own() {},
			lost: () => state.lost,
			rooted: () => state.rooted,
			running: () => 0,
			again: () => told.push("again"),
			offer: (records, by) => (told.push(by), answer())
		};
	};
	const set = over(create, { timers: { set: () => 1, clear() {} } });
	return { set, seen, state };
}

const TAKEN = Object.freeze({ taken: { tag: 1, digest: "a" }, reason: null });
const REFUSED = Object.freeze({ taken: null, reason: "absent" });

/**
 * Over two real anchors.mjs that share their keys, for a root that has a new key only: the forwarders' asks FORWARDERS, silent while
 * `state.silent`, the own one the root. `planned()` is how many rounds the forwarders' has planned: 0 while one runs.
 */
const FORWARDERS = ["203.0.113.53", "203.0.113.54"];
function rolled({ silent = false } = {}) {
	const world = createAnchorWorld();
	const { clock } = world;
	const { a, c } = world.signers;
	world.zone.keys = [c.key];
	world.zone.signers = [c];
	const state = { lost: true, silent };
	serveAll(world, FORWARDERS, (query) => {
		if (state.silent) return null;
		const wanted = decode(query).questions[0].type;
		if (wanted === type.DNSKEY) return world.keyReply(query);
		return wanted === type.SOA ? world.soaReply(query) : null;
	});
	world.build();
	const { keys, time, verify } = world.made;
	const follow = createFollow({ keys, verify, time, ds: [a.ds(2)] });
	const made = [];
	const create = () => {
		const forwarded = made.length === 0;
		const each = { planned: 0 };
		const later = (ms, fn) => {
			each.planned++;
			const id = clock.timers.set(() => (each.planned--, fn()), ms);
			return () => (each.planned--, clock.timers.clear(id));
		};
		each.anchors = createAnchors({
			ask: world.ask,
			root: world.root,
			keys,
			verify,
			time,
			follow,
			later,
			store: createStore({ clock, size: 4_000_000 }),
			random: world.random,
			world: forwarded ? () => ({ list: FORWARDERS.map(rootServer) }) : undefined
		});
		made.push(each);
		const { start, stop, offer, again } = each.anchors;
		return { start, stop, offer, again, own() {}, lost: () => state.lost, rooted: () => true, running: () => 0 };
	};
	const set = over(create, clock);
	const states = () => made.map(({ anchors }) => anchors.status().state);
	return { world, clock, set, follow, state, states, key: c.ds(2), made, planned: () => made[0].planned };
}

describe("a key for the root with forwarders", () => {
	it("J1: is answered by the resolver, also in the mode forward", async () => {
		const world = await createWorld({ texts: behind(tree(), FWD) }).start(forwardTo(FWD));
		await world.clock.run(1_000);
		expect(await world.resolver.offer([], "person")).toEqual({ taken: null, reason: "known" });
	});

	it.each([
		["the forwarders are there", false, TAKEN, [["person"]]],
		["Digby looks up itself and takes it", true, TAKEN, [["again"], ["person"]]],
		["Digby looks up itself and refuses it", true, REFUSED, [[], ["person"]]]
	])("J2: goes to the set that answers, and when it is taken the other looks again: %s", async (what, lost, answer, expected) => {
		const { set, seen } = standing({ lost, answer: async () => answer });
		set.look();
		expect(await set.offer([], "person")).toBe(answer);
		expect(seen).toEqual(expected);
	});

	it("J2b: goes to the forwarders' set while no root server answers, and the own one looks again", async () => {
		const { set, seen, state } = standing({ lost: true, answer: async () => TAKEN });
		state.rooted = false;
		await set.offer([], "person");
		expect(seen).toEqual([["person"], ["again"]]);
	});

	it("J3: a set that was made while the key was tried looks again too", async () => {
		let answer;
		const { set, seen, state } = standing({ answer: () => new Promise((resolve) => (answer = resolve)) });
		const out = set.offer([], "person");
		state.lost = true;
		set.look();
		answer(TAKEN);
		await out;
		expect(seen).toEqual([["person"], ["again"]]);
	});

	it("J3b: so does the forwarders' set when one of them is back while the own set tries it", async () => {
		let answer;
		const { set, seen, state } = standing({ lost: true, answer: () => new Promise((resolve) => (answer = resolve)) });
		const out = set.offer([], "person");
		state.lost = false;
		set.look();
		const before = seen[0].length;
		answer(TAKEN);
		await out;
		expect([seen[0].slice(before), seen[1]]).toEqual([["again"], ["person"]]);
	});

	it("J4: the note on it doesn't come back once an administrator has read it, and both sets have it", async () => {
		const { world, clock, set, follow, states, key } = rolled();
		world.root.start();
		set.start();
		set.look();
		await clock.run(0);
		expect(states()).toEqual(["lost", "lost"]);
		// Read as soon as the answer is there.
		const out = watch(set.offer([key], "person").then((each) => [each.reason, follow.taken()?.by, follow.noted()]));
		await clock.run(0);
		expect([out.value, follow.taken(), states()]).toEqual([[null, "person", null], null, ["known", "known"]]);
		set.stop();
	});
});

describe("the root's keys when a forwarder is back", () => {
	it("J5: the forwarders' set looks again then, and at no other change", () => {
		const { set, seen, state } = standing({});
		set.look();
		state.lost = true;
		state.rooted = false;
		set.look();
		state.rooted = true;
		set.look();
		expect(seen).toEqual([[], []]);
		state.lost = false;
		set.look();
		set.look();
		expect(seen).toEqual([["again"], []]);
	});

	it("J6: has a key that was taken in the outage at once, not after its pause", async () => {
		const { world, clock, set, state, states, key, planned } = rolled({ silent: true });
		world.root.start();
		set.start();
		set.look();
		await clock.run(0);
		const out = watch(set.offer([key], "person"));
		await clock.run(120_000);
		expect([out.value?.reason, states()]).toEqual([null, ["none", "known"]]);
		// Just after a round: the next one is at least 5 s away.
		for (let i = 0; i < 1_000 && planned() !== 0; i++) await clock.run(250);
		for (let i = 0; i < 1_000 && planned() !== 1; i++) await clock.run(250);
		expect([planned(), states()[0]]).toEqual([1, "none"]);
		state.silent = false;
		state.lost = false;
		set.look();
		await clock.run(0);
		expect(states()[0]).toBe("known");
		set.stop();
	});

	it("J7: names are checked again as soon as it is back, when all were down from the start", async () => {
		const down = new Set([FWD]);
		const change = (message, { address }) => (down.has(address) ? null : message);
		const world = await createWorld({ texts: behind(tree(), FWD), tree: { change } }).start(forwardTo(FWD));
		const fallback = () => world.resolver.status().forward.fallback?.state ?? null;
		for (let i = 0; i < 60 && fallback() !== "on"; i++) {
			await world.question(`o${i}.example.com.`);
			await world.clock.run(3_000);
		}
		expect(fallback()).toBe("on");
		down.clear();
		for (let i = 0; i < 400 && fallback() !== null; i++) await world.clock.run(250);
		await world.clock.run(0);
		expect([fallback(), world.resolver.status().anchors.state]).toEqual([null, "known"]);
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
	});

	it("J8: nothing is asked while the keys are in date, nor after stop", async () => {
		const world = createAnchorWorld();
		await world.start();
		const { anchors } = world.made;
		const count = () => world.asked(type.DNSKEY).length;
		const before = count();
		anchors.again();
		await world.clock.run(0);
		expect([before > 0, count()]).toEqual([true, before]);

		// The same without a set in date, stopped.
		anchors.stop();
		world.store.root.set({ ...world.store.root.get(), keys: null });
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		world.build();
		world.made.anchors.start();
		await world.clock.run(0);
		world.made.anchors.stop();
		const after = count();
		world.made.anchors.again();
		await world.clock.run(120_000);
		expect([count(), world.planned.size]).toEqual([after, 0]);
	});
});
