/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/fallback.test.vitest.mjs
 *	@Date: 2026-12-26T00:00:00-08:00 (1798272000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T00:00:00-08:00 (1798272000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview All the forwarders are down (CLDMV/digby#119): Digby looks names up itself where it may, asks a forwarder first, keeps
 * the names of the house in, and goes back by itself. "Down" is brought about with questions and time.
 */

import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { createFallback } from "../src/lib/fallback.mjs";
import { alone } from "../src/lib/forward.mjs";
import { limits } from "../src/lib/limits.mjs";
import { read, TEXTS } from "../src/lib/policy.mjs";
import { view } from "../src/lib/view.mjs";
import { createRandom } from "./helpers/random.mjs";
import {
	asksBack,
	behind,
	came,
	createWorld,
	forwardTo,
	FWD,
	INTERFACES,
	LISTENERS,
	OURS,
	PLAIN,
	ROOT,
	SECOND,
	tree,
	watched,
	WWW
} from "./helpers/resolving.mjs";
import { qname, respond, types } from "./helpers/walking.mjs";
import { forwarder } from "./helpers/forwarding.mjs";
import { wire } from "./helpers/codec.mjs";

const PUBLIC = "203.0.113.53";
const HOUSE = "10.0.20.5";
/** A stub zone that anybody may see, with an alias that leads out of it. */
const CORP = "203.0.113.70";
const STUB = { name: "corp.example.", kind: "stub", to: [CORP] };
const ROUTED = "alias.corp.example.";
const corp = { "corp.example.": { at: CORP, zone: "alias CNAME www.example.com." } };
const BOTH = () => forwardTo(FWD, SECOND);
const unchecked = (...addresses) => ({ ...forwardTo(...addresses), validation: "off" });

/** A world whose forwarders are the tree's servers: those in `dead` say nothing. */
async function signed({ next = BOTH(), dead = [], at = [FWD, SECOND, PUBLIC], ...more } = {}) {
	const down = new Set(dead);
	const change = (message, about) => (down.has(about.address) ? null : message);
	const world = createWorld({ texts: behind(tree(), ...at), tree: { change }, ...more });
	world.down = down;
	await world.start(next);
	return world;
}

const stateOf = (world) => world.resolver.status().forward.fallback?.state ?? null;
/** The packets to anyone but a forwarder, as "address name type". */
const outward = (world, since = 0) =>
	world.sent(since).filter((each) => ![FWD, SECOND, PUBLIC].some((at) => each.startsWith(`${at} `)));
/** Those whose name ends so. */
const naming = (lines, end) => lines.filter((each) => each.split(" ")[1].endsWith(end));
const lines = (world) => world.warnings.filter((line) => line.includes("DNS server") || line.includes("looks names up"));

let serial = 0;
/** One question and `ms` of time; the job's look after it. */
async function step(world, ms = 3_000, name = `o${serial++}.example.com.`) {
	const out = await world.question(name);
	await world.clock.run(ms);
	world.resolver.look();
	await world.clock.run(0);
	return out;
}
/** Questions until the state is `wanted`. */
async function until(world, wanted = "on", { most = 60, ms = 3_000 } = {}) {
	for (let i = 0; i < most; i++) {
		if (stateOf(world) === wanted) return i;
		await step(world, ms);
	}
	expect(stateOf(world), `the state after ${most} questions`).toBe(wanted);
	return most;
}

/**
 * A router that knows `names` itself (an address, "nodata" or "nxdomain"), answers checks as ever, and once `internet` is false says
 * nothing about any other name.
 */
function router(world, names, address = FWD) {
	const state = { up: true, internet: true };
	const soa = (name) => ({
		name,
		type: types.SOA,
		class: 1,
		ttl: 300,
		data: { mname: "ns.example.net.", rname: "hostmaster.example.net.", serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 }
	});
	const reply = (query) => {
		if (!state.up) return null;
		const name = qname(query);
		const { type } = wire.decode(query).questions[0];
		if (name === "." && type === types.SOA) return respond(query);
		const known = names[name];
		if (known === "nxdomain") return respond(query, { rcode: 3, aa: false, authorities: [soa(name)] });
		if (known === "nodata" || (known !== undefined && type !== types.A)) return respond(query, { aa: false, authorities: [soa(name)] });
		if (known !== undefined) {
			return respond(query, { aa: false, answers: [{ name, type, class: 1, ttl: 300, data: { address: known } }] });
		}
		if (!state.internet) return null;
		if (/^[0-9a-f]{32}\./.test(name)) return respond(query, { rcode: 3 });
		if (type !== types.A) return respond(query, { aa: false, authorities: [soa(name)] });
		return respond(query, { aa: false, answers: [{ name, type, class: 1, ttl: 300, data: { address: WWW } }] });
	};
	world.exchange.udp.answer({ address, port: 53 }, reply);
	world.exchange.tcp.answer({ address, port: 53 }, reply);
	return state;
}

/**
 * createFallback over sets that only wait, for unencrypted forwarders. `made` are the sets in order, the forwarders' first: `waiting` its
 * calls, `told` what `own` gave it, `test` the query it knows as its own. `turn(lost)` sets the forwarders' state and looks.
 */
function stand() {
	const made = [];
	const timers = new Map();
	let lost = false;
	let next = 0;
	const create = (options) => {
		const graph = {
			options,
			waiting: [],
			told: [],
			test: null,
			stopped: false,
			start() {},
			stop: () => (graph.stopped = true),
			own: (each) => graph.told.push(each),
			lost: () => lost,
			open: () => true,
			rooted: () => true,
			running: () => 0,
			again() {},
			first: async () => false,
			arrived: (bytes) => (bytes === graph.test ? "back" : false),
			resolve: () => new Promise((resolve, reject) => graph.waiting.push({ resolve, reject }))
		};
		made.push(graph);
		return graph;
	};
	const set = createFallback({
		options: { policy: { mode: "forward", forward: { to: [{ address: FWD }], fallback: false } } },
		create,
		entries: () => ({}),
		homes: { holds: () => false },
		apart: (fn) => fn(),
		clock: { timers: { set: (fn, ms) => (timers.set(++next, { fn, ms }), next), clear: (id) => timers.delete(id) } },
		time: { wall: () => 0 },
		warn: () => {}
	});
	const turned = () => new Promise((done) => setImmediate(done));
	const turn = (is) => {
		lost = is;
		set.look();
	};
	/** A call, as far as it goes by itself. */
	const ask = async () => {
		const call = watched(set.resolve({ name: "a.example.com.", type: 1, class: 1 }, { route: null }));
		await turned();
		return call;
	};
	return { set, made, timers, turn, ask, turned };
}

describe("when Digby looks up itself", () => {
	it("F30: not while one of two is there, and from the root once both are down", async () => {
		const world = await signed({ dead: [FWD, SECOND] });
		expect(came(await step(world, 0, "www.example.com."))[0]).not.toEqual([WWW]);
		await until(world);
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect([stateOf(world), world.resolver.status().ready, world.resolver.status().reason]).toEqual(["on", true, null]);
		expect(lines(world)).toHaveLength(1);
		expect(lines(world)[0]).not.toMatch(/\d+\.\d+|example/);
	});

	it("F30b: with one of two alive nothing ever goes to the root", async () => {
		const world = await signed({ dead: [FWD] });
		for (let i = 0; i < 20; i++) await step(world);
		expect([stateOf(world), outward(world)]).toEqual([null, []]);
	});

	it("F31a: encrypted servers only with the setting, which only goes with them", () => {
		const tls = [{ address: FWD, tls: {} }];
		const mixed = [...tls, { address: SECOND }];
		const plain = [{ address: FWD }];
		expect([
			alone({ to: tls, fallback: false }),
			alone({ to: tls, fallback: true }),
			alone({ to: tls }),
			alone({ to: mixed, fallback: true }),
			alone({ to: plain, fallback: false })
		]).toEqual([false, true, false, false, true]);
		const refused = { field: "forward.fallback", reason: "fallback" };
		expect(read({ mode: "forward", forward: { to: tls, fallback: true } }).policy.forward.fallback).toBe(true);
		for (const record of [
			{ mode: "forward", forward: { to: mixed, fallback: true } },
			{ mode: "forward", forward: { to: plain, fallback: true } },
			{ mode: "recursive", forward: { to: tls, fallback: true } }
		]) {
			expect(read(record)).toEqual(refused);
		}
		expect(TEXTS.fallback).toBe("This only goes with encrypted servers.");
	});

	it("F31b: with encrypted servers and the setting off no second set is made", () => {
		const made = [];
		const warnings = [];
		const create = (options) => {
			made.push(options);
			return { lost: () => true, status: () => ({ forward: { mode: "forward" } }), start() {}, stop() {}, running: () => 0 };
		};
		let wall = 1_000;
		const set = createFallback({
			options: { policy: { mode: "forward", forward: { to: [{ address: FWD, tls: {} }], fallback: false } } },
			create,
			entries: () => ({}),
			homes: { holds: () => false },
			apart: (fn) => fn(),
			clock: {},
			time: { wall: () => wall },
			warn: (line) => warnings.push(line)
		});
		set.start();
		set.look();
		wall += 3_600;
		set.look();
		expect(set.status().forward.fallback).toEqual({ state: "off", since: 1_000 });
		expect([made.length, warnings.length]).toEqual([1, 1]);
	});

	it("F32: a forwarder that is back ends it, one whose checks fail doesn't", async () => {
		const world = await createWorld();
		const first = forwarder(world, FWD);
		const second = forwarder(world, SECOND);
		await world.start(unchecked(FWD, SECOND));
		await step(world);
		first.up = second.up = false;
		await until(world);
		first.up = true;
		first.internet = "servfail";
		for (let i = 0; i < 10; i++) await step(world, 30_000);
		expect(stateOf(world)).toBe("on");
		first.internet = "on";
		await until(world, null, { ms: 30_000 });
		const mark = world.mark();
		await world.question("back.example.com.");
		await world.clock.run(3_600_000);
		expect([outward(world, mark), world.sent(mark).some((each) => each === `${FWD} back.example.com. A`)]).toEqual([[], true]);
	});

	it.each([
		["one broken name", (state) => state.broken.add("x.example.com."), () => "x.example.com."],
		["five dead domains in a row", (state) => [0, 1, 2, 3, 4].forEach((i) => state.dead.add(`a.d${i}.example.`)), (i) => `a.d${i % 5}.example.`],
		["a damaged record", (state) => state.garbled.add("x.example.com."), () => "x.example.com."]
	])("F33: never starts for %s", async (what, spoil, name) => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		spoil(state);
		await world.start(unchecked(FWD));
		for (let i = 0; i < 15; i++) await step(world, 3_000, name(i));
		expect([stateOf(world), outward(world)]).toEqual([null, []]);
	});

	it("F33: never starts for a list that has an address of ours", async () => {
		const world = await signed({ next: forwardTo(FWD, OURS), dead: [FWD] });
		for (let i = 0; i < 15; i++) await step(world);
		expect([stateOf(world), outward(world)]).toEqual([null, []]);
	});

	it("F33b: nor for a forwarder that refuses every check and answers names, with one dead domain", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		state.checks = "refused";
		state.dead.add("a.dead.example.");
		await world.start(unchecked(FWD));
		for (let i = 0; i < 15; i++) await step(world, 3_000, i % 2 ? "a.dead.example." : `n${i}.example.com.`);
		expect([stateOf(world), outward(world)]).toEqual([null, []]);
	});

	it("F33b: nor for one that refuses every check and most names, as a filter may", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		state.checks = "refused";
		for (let i = 0; i < 15; i++) state.refused.add(`n${i}.example.com.`);
		await world.start(unchecked(FWD));
		for (let i = 0; i < 15; i++) await step(world, 3_000, `n${i}.example.com.`);
		expect([stateOf(world), outward(world)]).toEqual([null, []]);
	});

	it("F33c: nor for one that can look nothing up while a name it knows itself is asked in between", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		state.internet = "servfail";
		state.home.add("nas.home.example.");
		await world.start(unchecked(FWD));
		const seen = new Set();
		for (let i = 0; i < 24; i++) {
			await step(world, 3_000, i % 4 === 3 ? "nas.home.example." : `n${i}.example.com.`);
			seen.add(stateOf(world));
		}
		expect([[...seen], outward(world)]).toEqual([[null], []]);
	});

	it("F34c: starts for one that has said SERVFAIL to everything since Digby started, and ends when it can again", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		state.internet = "servfail";
		await world.start(unchecked(FWD));
		await until(world, "on", { most: 10 });
		expect(came(await world.question("www.example.com."))[0]).toEqual([WWW]);
		state.internet = "on";
		await until(world, null, { most: 5 });
	});

	it("F34d: goes on for longer than a day of SERVFAIL", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		await world.start(unchecked(FWD));
		await step(world);
		state.internet = "servfail";
		await until(world);
		const seen = new Set();
		// Around the end of the first day it is looked at every 2 s: what is forgotten then is found again by the next checks.
		for (let i = 0; i < 143; i++) {
			await step(world, 600_000);
			seen.add(stateOf(world));
		}
		for (let i = 0; i < 600; i++) {
			await world.clock.run(2_000);
			seen.add(stateOf(world));
		}
		expect([[...seen], lines(world).length]).toEqual([["on"], 1]);
	}, 120_000);

	it("F34: starts for a forwarder that answers nothing but the root's SOA", async () => {
		const world = await createWorld();
		const state = forwarder(world, FWD);
		await world.start(unchecked(FWD));
		await step(world);
		state.internet = "servfail";
		await until(world);
	});

	it("F34b: waits while no root server answers either, with nothing of a call sent there", async () => {
		const world = await signed({ dead: [FWD, SECOND, ROOT] });
		await until(world, "waiting");
		const mark = world.mark();
		const codes = [];
		for (let i = 0; i < 60; i++) codes.push(came(await step(world, 60_000, `w${i}.test.`))[0]);
		expect(codes).not.toContain("unready");
		expect([stateOf(world), world.resolver.status().ready, world.resolver.status().reason]).toEqual(["waiting", false, "down"]);
		expect(naming(outward(world, mark), "test.")).toEqual([]);
		world.down.delete(ROOT);
		await until(world, "on", { ms: 60_000 });
		expect(lines(world)).toHaveLength(1);
	});
});

describe("what stays in the house", () => {
	const ZONES = [
		{ name: "home.example.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.30.7"] },
		{ name: "corp.example.", kind: "forward", to: ["10.0.10.50"] }
	];

	it("F35: a hidden name, a zone's name and more than the first label don't go out", async () => {
		const world = await signed({ next: { ...BOTH(), minimise: false }, dead: [FWD, SECOND], zones: ZONES });
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("nas.home.example.com.", { client: "outside" }))).toEqual(["address"]);
		await world.question("db.corp.example.");
		await world.question("tv.lan.");
		const sent = outward(world, mark).filter((each) => !each.startsWith("10.0.10.50 "));
		expect([naming(sent, "home.example.com."), naming(sent, "corp.example."), naming(sent, "tv.lan.")]).toEqual([[], [], []]);
		expect(naming(sent, "lan.")).not.toEqual([]);
	});

	it("F35b: what the router knows it answers, the rest comes from the root", async () => {
		const world = await createWorld();
		const state = router(world, { "nas.home.example.": HOUSE, "ads.example.org.": "nxdomain" });
		await world.start(unchecked(FWD));
		await step(world);
		state.internet = false;
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("nas.home.example."))[0]).toEqual([HOUSE]);
		expect(came(await world.question("nas.home.example.", { type: "AAAA" }))[0]).toEqual([]);
		const ads = await world.question("ads.example.org.");
		expect(ads.value.rcode).toBe(3);
		expect(outward(world, mark)).toEqual([]);
		expect(came(await world.question("www.example.com."))[0]).toEqual([WWW]);
		expect(outward(world, mark)).not.toEqual([]);
	});

	it("F35b2: what the router says and the checking refuses is the end of it", async () => {
		let internet = true;
		const change = (message, about) => {
			if (about.address !== FWD) return message;
			if (about.name === "nas.lan.") {
				const record = { name: about.name, type: types.A, class: 1, ttl: 300, data: { address: HOUSE } };
				return { ...message, rcode: 0, answers: [record], authorities: [] };
			}
			// What the checking itself needs it goes on giving: it is the router's answer that is looked at.
			return internet || [".", "com.", "example.com.", "lan."].includes(about.name) ? message : null;
		};
		const world = createWorld({ texts: behind(tree(), FWD), tree: { change } });
		await world.start(forwardTo(FWD));
		await step(world);
		internet = false;
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("nas.lan."))).toEqual(["bogus"]);
		expect(naming(outward(world, mark), "lan.")).toEqual([]);
	});

	it.each([
		["is answered by the router while the proof that its domain is unsigned is kept", true],
		["fails without that proof", false]
	])("F35b2: with checking, a name of the house %s, and doesn't go out", async (what, proof) => {
		let internet = true;
		const change = (message, about) => {
			if (about.address !== FWD) return message;
			if (about.name === "nas.plain.com." && about.type === types.A) {
				const record = { name: about.name, type: types.A, class: 1, ttl: 300, data: { address: HOUSE } };
				return { ...message, rcode: 0, answers: [record], authorities: [] };
			}
			return internet ? message : null;
		};
		const world = createWorld({ texts: behind(tree(), FWD), tree: { change } });
		await world.start(forwardTo(FWD));
		await step(world);
		if (proof) expect(came(await world.question("mail.plain.com."))[0]).toEqual(["203.0.113.82"]);
		internet = false;
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("nas.plain.com."))[0]).toEqual(proof ? [HOUSE] : expect.any(String));
		expect(naming(outward(world, mark), "plain.com.")).toEqual([]);
	});

	it("F35e: the test of own keys sends the name to the forwarders only", async () => {
		const world = await signed({ dead: [FWD, SECOND] });
		await until(world);
		const mark = world.mark();
		const test = watched(world.resolver.check({ name: "house.com.", keys: [`12345 13 2 ${"ab".repeat(32)}`] }));
		await world.clock.run(30_000);
		expect(test.done?.value?.ok ?? false).toBe(false);
		expect(test.done).not.toBe(null);
		expect(naming(outward(world, mark), "house.com.")).toEqual([]);
		expect(naming(world.sent(mark), "house.com.")).not.toEqual([]);
	});

	it("F35c: names the router gave out stay in the house once it is dead, and so do names of one label", async () => {
		const world = await createWorld();
		const state = router(world, { "tv.home.example.": "10.0.20.6", "nas.home.example.": HOUSE });
		await world.start(unchecked(FWD));
		await world.question("tv.home.example.");
		await world.question("nas.home.example.");
		state.up = false;
		await until(world);
		const mark = world.mark();
		const got = [];
		for (const [name, type] of [["tv.", "A"], ["new.home.example.", "A"], ["nas.", "A"], ["nas.", "HTTPS"]]) {
			got.push(came(await world.question(name, { type }))[0]);
		}
		expect(got).toEqual(["address", "address", "address", "address"]);
		const sent = outward(world, mark);
		expect([naming(sent, "tv."), naming(sent, "home.example."), naming(sent, "nas.")]).toEqual([[], [], []]);
		expect(came(await world.question("www.example.com."))[0]).toEqual([WWW]);
		expect((await world.question("com.", { type: "SOA" })).error).toBeUndefined();
	});
});

describe("an alias that points into the house", () => {
	it("F35d: is not followed to the internet: the own set holds the names of the house", async () => {
		const zone = "www A 203.0.113.81\nalias CNAME tv.home.example.";
		const world = createWorld({ texts: tree({ "plain.com.": { at: PLAIN, zone } }) });
		const state = router(world, { "tv.home.example.": "10.0.20.6", "nas.home.example.": HOUSE });
		await world.start(unchecked(FWD));
		await world.question("tv.home.example.");
		await world.question("nas.home.example.");
		state.up = false;
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("alias.plain.com."))).toEqual(["address"]);
		expect(naming(outward(world, mark), "home.example.")).toEqual([]);
	});
});

describe("who asks", () => {
	const only = (address, outside) => ({ ...forwardTo(), mode: "forward", forward: { to: [{ address, ...(outside && { outside }) }], fallback: false } });

	it("F36: outside gets nothing where ordinary use gives nothing, else it is answered from the root", async () => {
		const home = await signed({ next: only(FWD), dead: [FWD] });
		await until(home);
		const mark = home.mark();
		expect(came(await home.question("www.example.com.", { client: "outside" }))).toEqual(["address"]);
		expect(home.sent(mark)).toEqual([]);
		for (const next of [only(FWD, true), only(PUBLIC)]) {
			const address = next.forward.to[0].address;
			const world = await signed({ next, dead: [address] });
			await until(world);
			expect(came(await world.question("www.example.com.", { client: "outside" }))).toEqual([[WWW], true]);
		}
	});

	it("F36c: outside, an alias in a zone with a route leads no further than before the outage", async () => {
		const world = await signed({ next: only(FWD), zones: [STUB], texts: behind(tree(corp), FWD) });
		const ask = (client) => world.question(ROUTED, { client });
		const before = came(await ask("outside"));
		world.down.add(FWD);
		await until(world);
		const mark = world.mark();
		expect([before, came(await ask("outside"))]).toEqual([["address"], ["address"]]);
		expect(outward(world, mark).filter((each) => !each.startsWith(`${CORP} `))).toEqual([]);
		// Inside, where the forwarder would be asked, it is followed.
		expect(came(await ask("inside"))[0]).toEqual([WWW]);
	});

	it("F36b: a forwarder that only asks us back counts as down, and gets a loop", async () => {
		const world = await signed({ next: forwardTo(FWD), dead: [FWD], exchange: asksBack(FWD) });
		await until(world);
		const mark = world.mark();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(outward(world, mark)).not.toEqual([]);
		expect(world.resolver.status().forward.servers[0].back).toBe(true);
		expect(came(await world.question("nb.example.com.", { asker: FWD }))).toEqual(["loop"]);
	});
});

describe("what is learnt, and what runs", () => {
	it("F38: a proof learnt on one way isn't used on the other", async () => {
		const world = await signed();
		await world.question("p1.example.com.");
		world.down.add(FWD).add(SECOND);
		await until(world);
		let mark = world.mark();
		await world.question("p2.example.com.");
		expect(naming(outward(world, mark), "p2.example.com.")).not.toEqual([]);
		await world.question("r1.com.");
		world.down.clear();
		await until(world, null, { ms: 30_000 });
		mark = world.mark();
		await world.question("r2.com.");
		expect(naming(world.sent(mark), "r2.com.")).not.toEqual([]);
		expect(outward(world, mark)).toEqual([]);
	});

	it("F38b: the own set has entries of its own: a name only the forwarders were asked for isn't for the repair check", async () => {
		const world = await signed();
		const now = Math.floor(world.clock.wall() / 1000);
		const exceptions = [{ name: "example.com.", kind: "unchecked", from: now, until: now + 86_400, sample: "secret.example.com." }];
		world.resolver.apply({ policy: BOTH(), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions });
		await world.clock.run(0);
		await world.question("secret.example.com.");
		expect(world.resolver.direct("example.com.", "secret.example.com.")).toBe(true);
		world.down.add(FWD).add(SECOND);
		await until(world);
		expect(world.resolver.direct("example.com.", "secret.example.com.")).toBe(false);
	});

	it("F38c: the repair check is told of the set that its round will run on, also just after the root was found", async () => {
		const world = await signed();
		const now = Math.floor(world.clock.wall() / 1000);
		const exceptions = [{ name: "example.com.", kind: "unchecked", from: now, until: now + 86_400, sample: "secret.example.com." }];
		world.resolver.apply({ policy: BOTH(), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions });
		await world.clock.run(0);
		await world.question("secret.example.com.");
		world.down.add(FWD).add(SECOND).add(ROOT);
		await until(world, "waiting");
		world.down.delete(ROOT);
		// Nothing looks meanwhile.
		await world.clock.run(120_000);
		expect(world.resolver.direct("example.com.", "secret.example.com.")).toBe(false);
	});

	it("F39: calls that are on their way when it starts end the old way, with an answer or without", async () => {
		const { made, turn, ask, turned } = stand();
		turn(false);
		const calls = [];
		for (let i = 0; i < 10; i++) calls.push(await ask());
		turn(true);
		made[0].waiting.forEach(({ resolve, reject }, i) => (i % 2 ? resolve("answer") : reject(new Error("silent"))));
		await turned();
		const ends = calls.map(({ done }) => done?.value ?? done?.error?.message ?? null);
		expect([ends, made.length, made[1].waiting]).toEqual([Array.from({ length: 10 }, (_, i) => (i % 2 ? "answer" : "silent")), 2, []]);
	});

	it("F39: a call that began while Digby looked up itself ends so, and at most one set is leaving", async () => {
		const { set, made, timers, turn, ask, turned } = stand();
		turn(true);
		const one = await ask();
		turn(false);
		expect([made[1].stopped, [...timers.values()].map((each) => each.ms), set.running()]).toEqual([false, [limits.drain], 1]);
		made[1].waiting[0].resolve("one");
		await turned();
		expect([one.done, made[1].stopped, timers.size]).toEqual([{ value: "one" }, true, 0]);
		turn(true);
		await ask();
		turn(false);
		turn(true);
		await ask();
		turn(false);
		expect([made[2].stopped, made[3].stopped, timers.size]).toEqual([true, false, 1]);
		timers.values().next().value.fn();
		expect(made[3].stopped).toBe(true);
		set.stop();
		expect([made[0].stopped, timers.size]).toEqual([true, 0]);
	});

	it("F42: new listeners reach every set there is and each one made later", async () => {
		const { set, made, turn, ask } = stand();
		turn(true);
		await ask();
		turn(false);
		turn(true);
		set.own({ listeners: ["new"] });
		expect(made.map((each) => each.told)).toEqual([[{ listeners: ["new"] }], [{ listeners: ["new"] }], [{ listeners: ["new"] }]]);
		turn(false);
		turn(true);
		expect(made[3].options.listeners).toEqual(["new"]);
	});

	it("F42: a test name of ours is known whichever set sent it", async () => {
		const { set, made, turn, ask } = stand();
		turn(true);
		await ask();
		turn(false);
		turn(true);
		made.forEach((each, i) => (each.test = `test ${i}`));
		expect([0, 1, 2, 3].map((i) => set.arrived(`test ${i}`, { address: FWD }))).toEqual(["back", "back", "back", false]);
	});

	it("F40: an outage of hours stays one, and ends when a public forwarder is back", async () => {
		const world = await signed({ next: forwardTo(PUBLIC), dead: [PUBLIC] });
		await until(world);
		for (let i = 0; i < 180; i++) await step(world, 60_000);
		expect([stateOf(world), lines(world).length]).toEqual(["on", 1]);
		world.down.clear();
		await until(world, null, { ms: 60_000, most: 10 });
	});

	it("F41: a forwarder that comes and goes leaves no timer after stop", async () => {
		const world = await signed({ next: forwardTo(FWD), dead: [FWD] });
		for (let i = 0; i < 100; i++) {
			if (i % 3 === 2) world.down.clear();
			else world.down.add(FWD);
			await step(world, 6_000);
		}
		world.resolver.stop();
		await world.clock.run(60_000);
		expect(world.clock.pending()).toBe(0);
	});

	it.each([
		["a change of the policy", (world) => world.apply(forwardTo(SECOND))],
		["a flush", (world) => world.resolver.flush()],
		["new listeners", (world) => world.listen([...LISTENERS, { address: "10.0.0.2", port: 53 }])],
		["stop", (world) => world.resolver.stop()]
	])("F42: %s during it", async (what, change) => {
		const world = await signed({ dead: [FWD, SECOND] });
		await until(world);
		const call = watched(world.resolve("www.example.com."));
		change(world);
		await world.clock.run(20_000);
		expect(call.done).not.toBe(null);
		world.resolver.stop();
		await world.clock.run(0);
		const mark = world.mark();
		await world.clock.run(86_400_000);
		expect([world.sent(mark), world.clock.pending()]).toEqual([[], 0]);
	});

	it("F43: the forwarders are waited for 200 ms, never beyond the caller's time", async () => {
		const world = await signed({ dead: [FWD, SECOND] });
		await until(world);
		await world.question("www.example.com.");
		let at = world.clock.now();
		await world.question("mail.example.com.");
		expect(world.clock.now() - at).toBeGreaterThanOrEqual(200);
		expect(world.clock.now() - at).toBeLessThan(400);
		at = world.clock.now();
		expect(came(await world.question("www.plain.com.", { deadline: at + 100 }))).toEqual(["timeout"]);
		expect(world.clock.now() - at).toBeLessThanOrEqual(110);
		const stopped = new AbortController();
		const call = watched(world.resolve("nc.example.com.", { signal: stopped.signal }));
		await world.clock.run(10);
		stopped.abort();
		await world.clock.run(0);
		expect(came(call.done)).toEqual(["timeout"]);
	});

	it("F44: the names of the house are in status for the administrator alone, and only when there are any", async () => {
		const world = await createWorld();
		router(world, { "tv.home.example.": "10.0.20.6", "nas.home.example.": HOUSE });
		await world.start(unchecked(FWD));
		expect(Object.keys(world.resolver.status())).not.toContain("homes");
		await world.question("tv.home.example.");
		await world.question("nas.home.example.");
		const full = world.resolver.status();
		const seen = (who) => view(full, { problem: null, stale: false }, who).homes;
		expect([seen("admin"), seen("health"), seen("everybody")]).toEqual([[{ name: "home.example.", address: FWD, port: 53 }], undefined, undefined]);
	});

	it("says in the docs that the list of names is learnt, and what is certain", async () => {
		const text = await readFile(new URL("../docs/forwarders.md", import.meta.url), "utf8");
		expect(text).toContain("That list is learnt");
		expect(text).toContain("give the house's domain its own forward zone");
	});
});

const RUNS = 300;
const STEPS = 30;
const NOTED = ["tv.home.example.", "nas.home.example."];
const SECRET = "nas.home.example.com.";
/** A public name that points into the house: no rule about the question itself keeps its target in. */
const ALIAS = "alias.plain.com.";

/**
 * One run. `told` false is the built-in fault: the forwarders give the names of the house a public address, so nothing is noted, while
 * the run still takes them for noted.
 * @returns {Promise<string[]>} what went wrong
 */
async function run(seed, met, { told = true } = {}) {
	const draw = createRandom({ seed });
	const pick = (list) => list[draw.int(list.length)];
	const list = pick([
		[FWD, SECOND],
		[FWD, PUBLIC],
		[FWD, SECOND, PUBLIC]
	]);
	const dead = new Set();
	const lossy = new Set();
	const change = (message, about) => {
		if (dead.has(about.address)) return null;
		if (!list.includes(about.address)) return message;
		if (about.name === "." && about.type === types.SOA) return message;
		if (NOTED.includes(about.name)) {
			const data = { address: told ? HOUSE : WWW };
			return { ...message, rcode: 0, answers: [{ name: about.name, type: types.A, class: 1, ttl: 300, data }], authorities: [] };
		}
		return lossy.has(about.address) ? null : message;
	};
	const plain = { at: PLAIN, zone: "www A 203.0.113.81\nalias CNAME tv.home.example." };
	const world = createWorld({ texts: behind(tree({ "plain.com.": plain, ...corp }), FWD, SECOND, PUBLIC), tree: { change }, zones: [
		{ name: "home.example.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.30.7"] },
		STUB
	], seed });
	const next = () => ({ ...forwardTo(...list), validation: "off" });
	await world.start(next());
	const wrong = [];
	const calls = [];
	let recursive = false;
	let serial = 0;
	for (const name of NOTED) await world.question(name);

	const bad = () => list.every((each) => dead.has(each) || lossy.has(each));
	/** Forwarders are back: questions until Digby has seen it, which nothing is said about. */
	const back = async () => {
		for (let i = 0; i < 8 && stateOf(world) !== null; i++) await step(world, 61_000);
	};
	for (let at = 0; at < STEPS; at++) {
		const what = draw.int(10);
		if (what < 2) {
			const each = pick(list);
			(draw.int(2) ? dead : lossy).add(each);
			if (bad()) for (let i = 0; i < 8; i++) await step(world);
		} else if (what === 2) {
			const each = pick(list);
			dead.delete(each);
			lossy.delete(each);
			if (!bad()) await back();
		} else if (what === 3) {
			if (dead.has(ROOT)) dead.delete(ROOT);
			else dead.add(ROOT);
		} else if (what === 4 && draw.int(3) === 0) {
			recursive = !recursive;
			world.apply(recursive ? undefined : next());
			await world.clock.run(100);
		} else {
			const outside = draw.int(4) === 0;
			const own = `f${serial++}.example.com.`;
			const name = outside && draw.int(3) === 0 ? SECRET : pick([own, own, "tv.", ALIAS, ROUTED, ...NOTED]);
			const usable = !recursive && !bad() && stateOf(world) === null;
			const mark = world.mark();
			const call = watched(world.resolve(name, { client: outside ? "outside" : "inside" }));
			calls.push(call);
			await world.clock.run(pick([50, 1_000, 5_000]));
			world.resolver.look();
			const out = outward(world, mark);
			const state = stateOf(world);
			met.add(`${state} ${outside ? "outside" : "inside"} ${name === own ? "own" : name} ${usable}`);
			const say = (rule) => wrong.push(`seed ${seed} step ${at}: ${rule} ${name} ${out.join(", ")}`);
			if (usable && state === null && name === own && naming(out, name).length > 0) say("past the forwarders");
			if (!recursive && ![own, SECRET, ROUTED].includes(name) && naming(out, name === ALIAS ? "home.example." : name).length > 0) say("a name of the house went out");
			if (name === SECRET && naming(world.sent(mark), name).length > 0) say("a hidden name went out");
			if (!recursive && outside && !list.includes(PUBLIC) && call.done?.value !== undefined) say("outside got an answer");
		}
	}
	await world.clock.run(30_000);
	world.resolver.stop();
	await world.clock.run(0);
	const mark = world.mark();
	await world.clock.run(86_400_000);
	if (world.sent(mark).length > 0 || world.clock.pending() !== 0) wrong.push(`seed ${seed}: something is left after stop`);
	if (calls.some((call) => call.done === null)) wrong.push(`seed ${seed}: a call without an outcome`);
	return wrong;
}

describe("at random", () => {
	it("keeps its rules over many runs", async () => {
		const met = new Set();
		const wrong = [];
		for (let seed = 1; seed <= RUNS; seed++) wrong.push(...(await run(seed, met)));
		console.log(`fallback random: ${RUNS} runs, ${met.size} different cases`);
		expect(wrong.slice(0, 5)).toEqual([]);
		expect([...met].some((each) => each.startsWith("on inside"))).toBe(true);
		expect([...met].some((each) => each.startsWith("on outside"))).toBe(true);
	}, 600_000);

	it("finds a name of the house that nothing keeps in", async () => {
		const met = new Set();
		const wrong = [];
		for (let seed = 1; seed <= 60; seed++) wrong.push(...(await run(seed, met, { told: false })));
		expect(wrong.some((each) => each.includes("a name of the house went out"))).toBe(true);
	}, 600_000);
});
