/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/homes.test.vitest.mjs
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
 * @fileoverview Names that only the forwarder knows (CLDMV/digby#119): what is noted of its replies, and that no other server is
 * asked for such a name. F35b and on.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createExchange } from "./helpers/exchange.mjs";
import { forwarder } from "./helpers/forwarding.mjs";
import { EXAMPLE, signedTree, STUB } from "./helpers/owned.mjs";
import { createRandom } from "./helpers/random.mjs";
import { came, createWorld, forwardTo, FWD, policy, tree, watched } from "./helpers/resolving.mjs";
import { respond } from "./helpers/walking.mjs";
import { internet, route } from "./helpers/watching.mjs";
import { createAsk } from "../src/lib/ask.mjs";
import { createRanges } from "../src/lib/ranges.mjs";
import { createServers, globalAt } from "../src/lib/servers.mjs";
import { createStore } from "../src/lib/store.mjs";
import { createWhere } from "../src/lib/where.mjs";

/** What the sets of the resolver under test are made with: part A wires `homes` in the tests only. */
const wired = vi.hoisted(() => ({ homes: undefined, held: false }));

vi.mock("../src/lib/graph.mjs", async (original) => {
	const real = await original();
	return { ...real, createGraph: (options) => real.createGraph({ ...options, homes: wired.homes, held: wired.held }) };
});

beforeEach(() => Object.assign(wired, { homes: undefined, held: false }));

/** Imported where it is used, so that each row fails by itself where the file isn't there. */
const made = async () => (await import("../src/lib/homes.mjs")).createHomes();

const types = wire.constants.type();
const ROUTER = "10.0.10.1";
const FILTER = "10.0.10.2";

const address = (name, value, type = "A") => ({ name, type: types[type], class: 1, ttl: 300, data: { address: value } });
const alias = (name, target) => ({ name, type: types.CNAME, class: 1, ttl: 300, data: { target } });

/** A forwarder's reply to a question for `name`, as `learn` hands it over. */
const tells = (homes, name, value, { server = ROUTER, owner = name } = {}) =>
	homes.told({ server: globalAt({ address: server, port: 53 }), name, message: { answers: [address(owner, value)] } });

/** Which of the names are held. */
const held = (homes, ...names) => names.filter((name) => homes.holds(name));

const HOME = ["tv.home.example.", "nas.home.example.", "new.home.example.", "a.b.home.example.", "home.example."];

/** The router gave two devices below home.example. */
async function house() {
	const homes = await made();
	tells(homes, "tv.home.example.", "10.0.20.5");
	tells(homes, "nas.home.example.", "10.0.20.6");
	return homes;
}

describe("what is held", () => {
	it("F35c-1: holds the names the router gave, their domain and what is below it", async () => {
		const homes = await house();
		expect(held(homes, ...HOME, "www.example.com.", "example.")).toEqual(HOME);
		expect(homes.list()).toEqual([{ name: "home.example.", address: ROUTER, port: 53 }]);
		homes.clear();
		expect(held(homes, ...HOME)).toEqual([]);
		expect(homes.list()).toEqual([]);
	});

	it("F35d: holds a domain only with two names directly below it, and only with two labels", async () => {
		const homes = await made();
		tells(homes, "box.example.org.", "10.0.20.5");
		expect(held(homes, "box.example.org.", "a.box.example.org.", "example.org.", "other.example.org.")).toEqual(["box.example.org.", "a.box.example.org."]);
		expect(homes.list()).toEqual([]);
		tells(homes, "deep.more.example.org.", "10.0.20.6");
		expect(homes.holds("other.example.org."), "not directly below").toBe(false);
		tells(homes, "lamp.example.org.", "10.0.20.7");
		expect(held(homes, "example.org.", "other.example.org.")).toEqual(["example.org.", "other.example.org."]);
		tells(homes, "one.example.", "10.0.20.8");
		tells(homes, "two.example.", "10.0.20.9");
		expect(held(homes, "one.example.", "two.example.", "example.", "three.example.")).toEqual(["one.example.", "two.example."]);
	});

	it("F35e: takes an address given under more than three domains for a block page, with what it noted", async () => {
		const homes = await made();
		const page = (name) => tells(homes, name, "10.0.99.1", { server: FILTER });
		page("ads1.co.uk.");
		page("ads2.co.uk.");
		expect(homes.holds("co.uk.")).toBe(true);
		page("ads.example.com.");
		page("ads.example.net.");
		expect(homes.holds("co.uk."), "three domains are no block page yet").toBe(true);
		page("ads.example.org.");
		expect(held(homes, "co.uk.", "ads1.co.uk.", "ads.example.com.", "ads.example.net.", "ads.example.org.")).toEqual([]);
		page("late.co.uk.");
		expect(homes.holds("late.co.uk.")).toBe(false);
		// The same address from another forwarder is another matter.
		tells(homes, "tv.home.example.", "10.0.99.1");
		expect(homes.holds("tv.home.example.")).toBe(true);
	});

	it("F35f: counts the domains of one address, not names or addresses, also beside a block page", async () => {
		const homes = await made();
		for (let i = 1; i <= 5; i++) tells(homes, `d${i}.home.example.`, `10.0.20.${i}`);
		for (let i = 1; i <= 5; i++) tells(homes, `s${i}.lan.example.`, "10.0.30.1");
		for (const tld of ["com", "net", "org"]) tells(homes, `x.example.${tld}.`, "10.0.99.1", { server: FILTER });
		tells(homes, "x.co.uk.", "10.0.99.1", { server: FILTER });
		const names = ["d1", "d2", "d3", "d4", "d5"].map((each) => `${each}.home.example.`).concat(["s1", "s5"].map((each) => `${each}.lan.example.`));
		expect(held(homes, ...names, "home.example.", "lan.example.")).toEqual([...names, "home.example.", "lan.example."]);
		expect(homes.holds("x.example.com.")).toBe(false);
	});

	it("F35f2: a stranger's domain can't make a device's address a block page, however many names it has in between", async () => {
		const homes = await house();
		for (let i = 0; i < 10; i++) tells(homes, `a.x${i}.example.net.`, "10.0.20.5");
		expect(held(homes, ...HOME)).toEqual(HOME);
		// One domain, not none: with two more it is one.
		for (const name of ["ads.example.com.", "ads.example.org."]) tells(homes, name, "10.0.20.5");
		expect(homes.holds("ads.example.org.")).toBe(false);
	});

	it("F35g: keeps a name that another address speaks for", async () => {
		const homes = await made();
		tells(homes, "box.home.example.", "10.0.99.1");
		tells(homes, "box.home.example.", "10.0.20.5");
		for (const tld of ["com", "net", "org"]) tells(homes, `x.example.${tld}.`, "10.0.99.1");
		expect(held(homes, "box.home.example.", "x.example.com.")).toEqual(["box.home.example."]);
	});

	it("F35h: notes only what a private forwarder says of a private address", async () => {
		const homes = await made();
		tells(homes, "tv.home.example.", "10.0.20.5", { server: "203.0.113.9" });
		tells(homes, "tv.home.example.", "203.0.113.20");
		tells(homes, "tv.home.example.", "2001:db8::5");
		expect(held(homes, "tv.home.example.")).toEqual([]);
		homes.told({
			server: globalAt({ address: ROUTER, port: 53 }),
			name: "tv.",
			message: { answers: [alias("tv.", "box.home.example."), address("box.home.example.", "10.0.20.5")] }
		});
		expect(held(homes, "tv.", "box.home.example.")).toEqual(["tv.", "box.home.example."]);
		tells(homes, "NAS.Home.Example.", "::ffff:10.0.20.6");
		expect(held(homes, "nas.home.example.", "Nas.HOME.example.")).toEqual(["nas.home.example.", "Nas.HOME.example."]);
	});

	it("F35i: never holds more than 64 names, and a busy domain doesn't push the others out", async () => {
		const homes = await made();
		for (let i = 0; i < 100; i++) tells(homes, `a${i}.home.example.`, "10.0.20.1");
		// Under one label, so that only being noted holds them.
		for (let i = 0; i < 3; i++) tells(homes, `b${i}.example.`, "10.0.20.2");
		for (let i = 100; i < 200; i++) tells(homes, `a${i}.home.example.`, "10.0.20.1");
		const noted = (prefix, domain, count) => Array.from({ length: count }, (_, i) => `${prefix}${i}.${domain}`).filter((name) => homes.holds(name));
		expect(noted("b", "example.", 3)).toHaveLength(3);
		// Each of home.example. is held by its domain, noted or not.
		expect(noted("a", "home.example.", 200)).toHaveLength(200);
		// One domain alone shows the count: with one name a domain nothing is held by another.
		const other = await made();
		for (let i = 0; i < 100; i++) tells(other, `n.d${i}.example.`, `10.0.21.${i}`);
		const names = Array.from({ length: 100 }, (_, i) => `n.d${i}.example.`);
		expect(held(other, ...names)).toEqual(names.slice(36));
	});

	it("F35i2: a stranger's domain pushes out no name of the house, however many names it has in between", async () => {
		const homes = await made();
		// Under one label, so that only being noted holds each.
		const devices = Array.from({ length: 32 }, (_, i) => `h${i}.example.`);
		for (const [i, name] of devices.entries()) tells(homes, name, `10.0.20.${i}`);
		for (let i = 0; i < 200; i++) tells(homes, `a.x${i}.example.net.`, `10.0.21.${i}`);
		expect(held(homes, ...devices)).toEqual(devices);
		expect(held(homes, "a.x0.example.net.", "a.x199.example.net.")).toEqual(["a.x199.example.net."]);
	});

	it("keeps the block page of an address for as long as it is among the last 64", async () => {
		const homes = await made();
		for (let i = 0; i < 64; i++) tells(homes, "one.example.com.", `10.0.40.${i}`);
		tells(homes, "one.example.net.", "10.0.40.0");
		tells(homes, "one.example.org.", "10.0.40.0");
		tells(homes, "one.co.uk.", "10.0.40.0");
		tells(homes, "later.co.uk.", "10.0.40.0");
		expect(homes.holds("later.co.uk."), "a block page").toBe(false);
		tells(homes, "one.example.com.", "10.0.41.1");
		tells(homes, "after.co.uk.", "10.0.40.0");
		expect(homes.holds("after.co.uk."), "the oldest address is forgotten").toBe(true);
	});
});

/** `createAsk` alone, with a server that gives a private address for every name. */
function asking({ told }) {
	const clock = createClock();
	const exchange = createExchange({ clock });
	const random = createRandom({ seed: 1 });
	const store = createStore({ clock, size: 4_000_000 });
	const servers = createServers({ clock, random, store, marked: () => false });
	const ask = createAsk({ exchange, clock, random, servers, may: () => true, told });
	const reply = (query) => {
		const { name } = wire.decode(query).questions[0];
		return respond(query, { aa: false, answers: [address(name, "10.0.20.5")] });
	};
	for (const at of [ROUTER, "10.0.10.3"]) exchange.udp.answer({ address: at, port: 53 }, reply);
	const one = async (server, how = {}) => {
		const call = ask.begin({ lan: true, ...how });
		const out = watched(ask.one(call, { name: "tv.home.example.", type: types.A, server, cut: "." }));
		await clock.run(0);
		ask.end(call);
		return out.done.value?.reply?.message.answers.map((record) => record.data.address);
	};
	return { ask, clock, exchange, one };
}

const forwards = globalAt({ address: ROUTER, port: 53 });

describe("what `ask` hands on", () => {
	it("F35j: tells of a global forwarder's reply to a client's question, once", async () => {
		const told = [];
		const { one } = asking({ told: (each) => told.push(each) });
		expect(await one(forwards)).toEqual(["10.0.20.5"]);
		expect(told.map(({ server, name }) => [server.address, name])).toEqual([[ROUTER, "tv.home.example."]]);
	});

	it.each([
		["an isolated call", forwards, { isolated: true }],
		["a check or a test name of ours", forwards, { ours: true, isolated: true }],
		["a check of ours that isn't isolated", forwards, { ours: true }],
		["a server of a stub zone", route("10.0.10.3", { zone: "home.example." }), {}],
		["a server of the internet", internet(ROUTER), {}]
	])("F35j: tells nothing of %s", async (label, server, how) => {
		const told = [];
		const { one } = asking({ told: (each) => told.push(each) });
		await one(server, how);
		expect(told).toEqual([]);
	});

	it("F35j: tells nothing of a copy", async () => {
		const told = [];
		const { ask, clock, exchange } = asking({ told: (each) => told.push(each) });
		const call = ask.begin({ lan: true });
		const out = watched(ask.copy(call, { name: "tv.home.example.", type: types.A, server: forwards }, new AbortController().signal));
		await clock.run(0);
		expect(out.done).not.toBe(null);
		expect(exchange.calls.map((call) => call.to.address)).toEqual([ROUTER]);
		expect(told).toEqual([]);
	});

	it("F35j: answers as before when `told` throws", async () => {
		let called = 0;
		const { one } = asking({
			told: () => {
				called++;
				throw new Error("broken");
			}
		});
		expect(await one(forwards)).toEqual(["10.0.20.5"]);
		expect(called).toBe(1);
	});
});

const HOUSE = { id: "a", kind: "forward", zone: "home.example.", to: ["10.0.10.3"] };

/** `where` with the names of the house and `box.corp.example.net.` noted. A call carries its own `address` here. */
async function placed() {
	const homes = await house();
	tells(homes, "box.corp.example.net.", "10.0.20.9");
	const where = createWhere({ ranges: createRanges({ list: ["10.0.0.0/8"] }), question: (call) => call.address, kept: homes.holds });
	where.own.set({ listeners: [{ address: "10.0.10.11", port: 53 }], outside: [], interfaces: ["10.0.10.11"] });
	return where;
}

describe("`where` alone", () => {
	it("says no to a server without a route, and leaves a route's and our own checks alone", async () => {
		const where = await placed();
		const asked = { name: "tv.home.example.", type: types.A };
		const call = { lan: true, isolated: false, address: () => null };
		expect(where.may(asked, internet("203.0.113.5"), call)).toBe("may");
		expect(where.may({ name: "www.example.com.", type: types.A }, internet("203.0.113.5"), call)).toBe(true);
		expect(where.may(asked, route("10.0.10.3", { zone: "home.example." }), call)).toBe(true);
		where.own.call(call);
		expect(where.may(asked, internet("203.0.113.5"), call)).toBe(true);
	});

	it.each([
		["nobody it knows", undefined],
		["the zone's own server", HOUSE],
		["our own zones", { kind: "server", name: "ns.example.org." }],
		["another route", { id: "b", kind: "stub", zone: "example.org.", to: [] }]
	])("F35n: on the way of a route a server without one gets the zone's names, whoever named it: %s", async (_, from) => {
		const where = await placed();
		const call = { lan: true, isolated: false, address: () => null };
		const server = { ...internet("203.0.113.5"), from };
		const may = (name, of = call) => where.may({ name, type: types.A }, server, of);
		expect(may("tv.home.example."), "before the walk").toBe("may");
		where.start("tv.home.example.", { ...call, route: HOUSE });
		expect(may("tv.home.example.")).toBe(true);
		expect(may("box.corp.example.net."), "a name of the house outside the zone").toBe("may");
		expect(may("tv.home.example.", { ...call, address: () => null }), "another call").toBe("may");
	});

	it("F35o: names above a zone go out only where its DS may be asked for in public", async () => {
		const answers = [];
		for (const above of [undefined, "none", "signed", "public"]) {
			const where = await placed();
			const call = { lan: true, isolated: false, address: () => null };
			where.start("a.lab.home.example.", { ...call, route: { ...HOUSE, zone: "lab.home.example.", above } });
			// A lookup over the same zone's route, as `address` gives it, takes nothing back.
			where.start("ns.lab.home.example.", { ...call, route: { ...HOUSE, zone: "lab.home.example." } });
			const may = (name) => where.may({ name, type: types.DS }, internet("203.0.113.5"), call);
			answers.push([may("lab.home.example."), may("home.example."), may("tv.home.example.")]);
		}
		expect(answers).toEqual([
			[true, "may", "may"],
			[true, "may", "may"],
			[true, true, "may"],
			[true, true, "may"]
		]);
	});

	it("refuses to begin a walk without a route", async () => {
		const where = await placed();
		const options = { lan: true, isolated: false, route: null, address: () => null };
		expect(() => where.start("tv.home.example.", options)).toThrow(expect.objectContaining({ code: "address" }));
		expect(() => where.start("ns.home.example.", options, "public")).toThrow(expect.objectContaining({ code: "address" }));
		expect(where.start("www.example.com.", options)).toEqual({ start: null, apart: false });
		expect(where.start("tv.home.example.", { ...options, route: HOUSE }).start.zone).toBe("home.example.");
	});
});

/** The tree with a public alias to a name at home, and a domain one of whose name servers is at home. */
const texts = () =>
	tree({
		"com.": {
			...tree()["com."],
			zone: `${tree()["com."].zone}\ncam.com. NS ns.home.example.\ncam.com. NS ns1.cam.com.\nns1.cam.com. A 203.0.113.96\nden.com. NS ns.home.example.`
		},
		"plain.com.": { at: "203.0.113.9", zone: "www A 203.0.113.81\nalias CNAME tv.home.example." },
		"cam.com.": { at: "203.0.113.96", zone: "www A 203.0.113.97" }
	});

/** A resolver that looks up itself, with the names of the house noted. */
async function itself({ keeps = true, zones = [], more = {}, homes, served = texts() } = {}) {
	Object.assign(wired, { homes: homes ?? (await house()), held: keeps });
	const world = createWorld({ texts: served, zones });
	await world.start(policy(more));
	world.got = async (name, options) => came(await world.question(name, options));
	/** The packets that name something at home. */
	world.homely = () => world.sent().filter((line) => line.split(" ")[1].endsWith("home.example."));
	return world;
}

describe("a set that obeys the names", () => {
	it("F35k: sends no packet with a name at home, however it comes to it", async () => {
		const world = await itself();
		expect(await world.got("tv.home.example.")).toEqual(["address"]);
		expect(await world.got("alias.plain.com.")).toEqual(["address"]);
		expect(await world.got("www.cam.com.")).toEqual([["203.0.113.97"], false]);
		expect(await world.got("home.example.", { type: "DS" })).toEqual(["address"]);
		// Its only name server is at home, so that one is looked for, and nobody is left to ask.
		expect(await world.got("www.den.com.")).toEqual(["address"]);
		expect(world.sent().some((line) => line.split(" ")[1] === "alias.plain.com.")).toBe(true);
		expect(world.homely()).toEqual([]);
	});

	it("F35l: asks a forward zone for such a name, and nobody else", async () => {
		const world = await itself({ zones: [{ name: "home.example.", kind: "forward", to: [FWD] }], more: { validation: "off" } });
		forwarder(world, FWD, { records: { "tv.home.example.": [["A", "10.0.20.5"]] } });
		expect(await world.got("tv.home.example.")).toEqual([["10.0.20.5"], false]);
		expect(world.homely().length).toBeGreaterThan(0);
		expect(world.homely().filter((line) => !line.startsWith(`${FWD} `))).toEqual([]);
	});

	it("F35l2: asks a server that the zone referred to and whose address is from our own zones", async () => {
		const zones = [
			{ name: "home.example.", kind: "stub", to: ["10.0.10.3"] },
			{ name: "corp.example.net.", kind: "hosted", records: ["ns A 10.0.10.40"] }
		];
		const served = {
			...texts(),
			"home.example.": { at: "10.0.10.3", zone: "sub NS ns.corp.example.net." },
			"sub.home.example.": { at: "10.0.10.40", zone: "tv A 10.0.20.7" }
		};
		const world = await itself({ zones, served, more: { validation: "off" } });
		expect(await world.got("tv.sub.home.example.")).toEqual([["10.0.20.7"], false]);
		expect(world.homely().filter((line) => !line.startsWith("10.0.10."))).toEqual([]);
	});

	it.each([
		["in the zone", ["tv.lan.example.com.", "nas.lan.example.com."]],
		["above the zone too", ["tv.example.com.", "nas.example.com."]]
	])("F35p: a signed forward zone with `above: public` stays checked, with noted names %s", async (_, noted) => {
		const homes = await made();
		for (const [i, name] of noted.entries()) tells(homes, name, `10.0.20.${5 + i}`);
		const zones = [{ name: "lan.example.com.", kind: "forward", to: [STUB] }];
		const world = await itself({ zones, homes, served: signedTree({ parent: "ds" }) });
		const asking = { route: { ...world.engine.route(true, "www.lan.example.com."), above: "public" } };
		expect(await world.got("www.lan.example.com.", asking)).toEqual([["10.0.30.7"], true]);
		// Nobody outside sees more than the zone's own name, for its DS, and those above it.
		const outside = world.sent().filter((line) => !line.startsWith("10."));
		expect(outside).toContain(`${EXAMPLE} lan.example.com. DS`);
		expect(outside.filter((line) => line.split(" ")[1].endsWith(".example.com.") && !line.endsWith(" lan.example.com. DS"))).toEqual([]);
		// The next call has no route: nothing stays open for it.
		const mark = world.mark();
		expect(await world.got(noted[0], { route: null })).toEqual(["address"]);
		expect(world.sent(mark)).toEqual([]);
	});

	it("F35m: does as ever without `held`", async () => {
		const run = async (homes) => {
			if (homes) Object.assign(wired, { homes: await house(), held: false });
			else Object.assign(wired, { homes: undefined, held: false });
			const world = createWorld({ texts: texts() });
			await world.start(policy());
			return [came(await world.question("alias.plain.com.")), world.sent()];
		};
		const without = await run(false);
		expect(without[1].some((line) => line.split(" ")[1].endsWith("example."))).toBe(true);
		expect(await run(true)).toEqual(without);
	});

	it("notes what the forwarder of a set says, which a client asks", async () => {
		const homes = await made();
		Object.assign(wired, { homes });
		const world = createWorld();
		forwarder(world, FWD, { records: { "tv.home.example.": [["A", "10.0.20.5"]], "nas.home.example.": [["A", "10.0.20.6"]] } });
		await world.start({ ...forwardTo(FWD), validation: "off" });
		expect(came(await world.question("tv.home.example."))).toEqual([["10.0.20.5"], false]);
		await world.question("nas.home.example.", { isolated: true });
		expect(held(homes, "tv.home.example.", "nas.home.example.")).toEqual(["tv.home.example."]);
	});
});

/* ---- the random run ---- */

const DOMAINS = ["", "example.", "home.example.", "a.home.example.", "lan.example.", "example.com.", "example.net.", "example.org.", "co.uk."];
const FORWARDERS = [ROUTER, FILTER, "203.0.113.9"];
const VALUES = ["10.0.20.1", "10.0.20.2", "10.0.99.1", "198.51.100.1", "203.0.113.20"];

/**
 * Rules 2 to 5 again, from the text, in the plainest way: lists that are searched. `limit` is how many domains an address may have.
 */
function plainly(limit) {
	let noted = [];
	let dropped = 0;
	const addresses = new Map();
	const above = (name) => name.slice(name.indexOf(".") + 1) || ".";
	/** The last two labels of what is above it. */
	const domain = (name) => above(name).split(".").slice(-3).join(".");
	const labels = (name) => (name === "." ? 0 : name.split(".").length - 1);
	return {
		tell(forwarderAt, name, value) {
			if (!forwarderAt.startsWith("10.") || !value.startsWith("10.")) return;
			const key = name.toLowerCase();
			const of = addresses.get(forwarderAt) ?? [];
			addresses.set(forwarderAt, of);
			let entry = of.find((each) => each.value === value);
			if (entry === undefined) {
				if (of.length === 64) of.shift();
				entry = { value, domains: [] };
				of.push(entry);
			}
			if (entry.domains.length <= limit && !entry.domains.includes(domain(key))) entry.domains.push(domain(key));
			const reason = `${forwarderAt} ${value}`;
			if (entry.domains.length > limit) {
				for (const each of noted) each.by = each.by.filter((other) => other !== reason);
				noted = noted.filter((each) => each.by.length > 0);
				return;
			}
			const found = noted.find((each) => each.name === key);
			if (found !== undefined) {
				if (!found.by.includes(reason)) found.by.push(reason);
				return;
			}
			if (noted.length === 64) {
				const every = [...noted.map((each) => each.name), key];
				const count = (name) => every.filter((each) => domain(each) === domain(name)).length;
				const most = Math.max(...every.map(count));
				noted.splice(noted.findIndex((each) => count(each.name) === most), 1);
				dropped++;
			}
			noted.push({ name: key, by: [reason] });
		},
		holds(name) {
			for (let at = name.toLowerCase(); at !== "."; at = above(at)) {
				if (noted.some((each) => each.name === at)) return true;
				if (labels(at) >= 2 && noted.filter((each) => above(each.name) === at).length >= 2) return true;
			}
			return false;
		},
		full: () => dropped > 0,
		blocked: () => [...addresses.values()].some((of) => of.some((each) => each.domains.length > limit))
	};
}

/** What one seed tells, and what it asks about afterwards. */
function script(seed) {
	const pick = createRandom({ seed: seed + 1 });
	// A few seeds have two domains, so that no address is a block page and more names are noted than are kept; the others wander.
	const crowded = seed % 5 === 0;
	const domains = crowded ? [DOMAINS[1 + pick.int(4)], DOMAINS[5 + pick.int(4)]] : DOMAINS;
	const name = () => `${"abcdefgh"[pick.int(8)]}${pick.int(12)}.${domains[pick.int(domains.length)]}`;
	const count = crowded ? 100 + pick.int(200) : 5 + pick.int(30);
	const forwarders = pick.int(3) === 0 ? FORWARDERS : [ROUTER];
	const values = VALUES.slice(0, 1 + pick.int(VALUES.length));
	const list = Array.from({ length: count }, () => [forwarders[pick.int(forwarders.length)], name(), values[pick.int(values.length)]]);
	const asked = Array.from({ length: 50 }, (_, i) => (i < 20 ? list[pick.int(list.length)][1] : i < 40 ? name() : DOMAINS[1 + pick.int(DOMAINS.length - 1)]));
	return { tells: list, asked };
}

describe("homes against a second version of its rules", () => {
	it("agrees on what is held, and the run finds a built-in fault", async () => {
		const counts = { cases: 0, blocked: 0, full: 0, held: 0, free: 0, faults: 0 };
		const cases = new Set();
		for (let seed = 0; seed < 300; seed++) {
			const { tells: list, asked } = script(seed);
			cases.add(JSON.stringify(list));
			const homes = await made();
			const second = plainly(3);
			const faulty = plainly(4);
			for (const [forwarderAt, name, value] of list) {
				tells(homes, name, value, { server: forwarderAt });
				second.tell(forwarderAt, name, value);
				faulty.tell(forwarderAt, name, value);
			}
			const got = asked.map((name) => homes.holds(name));
			const expected = asked.map((name) => second.holds(name));
			expect([seed, got]).toEqual([seed, expected]);
			counts.held += got.filter(Boolean).length;
			counts.free += got.filter((each) => !each).length;
			if (second.blocked()) counts.blocked++;
			if (second.full()) counts.full++;
			if (asked.some((name, i) => faulty.holds(name) !== got[i])) counts.faults++;
		}
		counts.cases = cases.size;
		console.log(`homes random ${JSON.stringify(counts)}`);
		expect(counts.cases).toBe(300);
		expect(counts.blocked).toBeGreaterThan(20);
		expect(counts.full).toBeGreaterThan(20);
		expect(counts.held).toBeGreaterThan(1_000);
		expect(counts.free).toBeGreaterThan(1_000);
		expect(counts.faults).toBeGreaterThan(0);
	}, 120_000);
});
