/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/join.test.vitest.mjs
 *	@Date: 2026-12-25T18:00:00-08:00 (1798250400)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T18:00:00-08:00 (1798250400)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What checking answers and sharing exchanges owe each other: what `notice` says of a shared reply, what two calls may
 * share, who a check's own questions belong to, and which server is asked after a reply that didn't hold.
 */

import { describe, expect, it } from "vitest";
import { answer, server, settle, types } from "./helpers/asking.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createExchange } from "./helpers/exchange.mjs";
import { createRandom } from "./helpers/random.mjs";
import { optionsFor, says, zones } from "./helpers/answering.mjs";
import { ended, signedWorld } from "./helpers/answering-signed.mjs";
import { createRig, question, route, serve as serveRoute, settled, stateOf, until, ZONE } from "./helpers/watching.mjs";
import { packet } from "./helpers/root.mjs";
import { chain, SIGN } from "./helpers/trusting.mjs";
import { answered, asked, createWorld as createTreeWorld } from "./helpers/walking.mjs";
import { createAsk } from "../src/lib/ask.mjs";
import { createWalk } from "../src/lib/iterate.mjs";
import { createRanges } from "../src/lib/ranges.mjs";
import { createServers } from "../src/lib/servers.mjs";
import { shareKey } from "../src/lib/share.mjs";
import { createStore } from "../src/lib/store.mjs";
import { createWhere } from "../src/lib/where.mjs";

const NAME = "somewhere.example.com.";
const CUT = "example.com.";
const S = server("198.51.100.1");

/** `servers` with the notes of a usable reply counted. */
function createWorld({ notice, may = () => true, gate } = {}) {
	const clock = createClock();
	const random = createRandom({ seed: 1 });
	const exchange = createExchange({ clock });
	const store = createStore({ clock, size: 4_000_000 });
	const real = createServers({ clock, random, store });
	const noted = { replied: 0, good: 0, answered: 0 };
	const counting = (name) => [name, (...args) => (noted[name]++, real[name](...args))];
	const servers = { ...real, ...Object.fromEntries(Object.keys(noted).map(counting)) };
	const ask = createAsk({ exchange, clock, random, servers, may, notice, gate });
	exchange.udp.answer(S.address, answer);
	exchange.tcp.answer(S.address, answer);
	return { clock, exchange, noted, ask };
}

/** One question each for these calls at the same moment, the reply held until all have asked. */
async function together(world, asks) {
	const hold = world.exchange.hold(S.address);
	const out = asks.map(({ call = {}, cut = CUT } = {}) =>
		world.ask.one(world.ask.begin({ lan: true, ...call }), { name: NAME, type: types.A, server: S, cut })
	);
	const all = Promise.all(out);
	await world.clock.run(0);
	const packets = world.exchange.calls.length;
	hold.release();
	const done = await settle(world, all);
	return { packets, error: done.error, results: done.value?.map((each) => each.next ?? each.reply.kind) };
}

describe("what `notice` says of a reply that two calls share", () => {
	it.each([
		["drops it", () => false],
		[
			"throws",
			() => {
				throw new Error("broken");
			}
		]
	])("J1: it is asked once, and when it %s nothing is noted and both calls learn that", async (_, verdict) => {
		let times = 0;
		const world = createWorld({ notice: (...args) => (times++, verdict(...args)) });
		const out = await together(world, [{}, {}]);
		expect([out.packets, times, out.error, out.results]).toEqual([1, 1, undefined, ["foreign", "foreign"]]);
		expect(world.noted).toEqual({ replied: 1, good: 0, answered: 0 });
	});

	it("J1: one that it takes is noted once and answers both", async () => {
		let times = 0;
		const world = createWorld({ notice: () => (times++, true) });
		const out = await together(world, [{}, {}]);
		expect([out.packets, times, out.results]).toEqual([1, 1, ["answer", "answer"]]);
		expect(world.noted).toEqual({ replied: 1, good: 1, answered: 1 });
	});

	it("J2: a question about another zone is a packet of its own, and `notice` hears each with its zone", async () => {
		const heard = [];
		const world = createWorld({ notice: ({ cut }) => (heard.push(cut), cut !== "com.") });
		const out = await together(world, [{}, { cut: "com." }]);
		expect([out.packets, heard.sort(), out.results]).toEqual([2, ["com.", CUT], ["answer", "foreign"]]);
	});

	it("J4: two checks of the root's own send a packet each", async () => {
		const world = createWorld();
		const out = await together(world, [{ call: { through: true } }, { call: { through: true } }]);
		expect([out.packets, out.results]).toEqual([2, ["answer", "answer"]]);
	});

	it("J4: there is no key for a call that goes through", () => {
		const sent = { entry: "recursion", transport: "udp", name: NAME, type: 1, rd: false, cd: false, edns: null, letters: "mixed", cut: CUT };
		expect([shareKey({ lan: true }, S, sent) === null, shareKey({ lan: true, through: true }, S, sent)]).toEqual([false, null]);
	});
});

/** The two calls' outcomes as `[code or rcode, authenticated, addresses]`. */
const told = (out) =>
	out.error !== undefined
		? [out.error.code]
		: [out.value.rcode, out.value.authenticated, out.value.answers.flatMap((each) => (each.data.address ? [each.data.address] : []))];

const INSIDE = "10.0.10.5";
const PRIVATE = "10.0.10.99";
const NET = "203.0.113.5";
const WWW = "www.example.net.";
const STUB = Object.freeze({ kind: "stub", id: "a", zone: "example.net.", to: [INSIDE] });

/** The signed tree, with where.mjs in front and a server of our own that says something else of example.net. */
async function site({ tree, resolver } = {}) {
	const signed = zones({ net: "www A 203.0.113.80\nftp A 203.0.113.81" });
	for (const zone of Object.values(signed)) zone.sign = { ...SIGN };
	const world = await signedWorld(signed, { tree });
	says(world, INSIDE, {
		[WWW]: { answers: [{ name: WWW, type: types.A, class: 1, ttl: 300, data: { address: PRIVATE } }] }
	});
	const where = createWhere({ ranges: createRanges({ list: ["10.0.0.0/8"] }), question: (call) => world.walk.question(call) });
	where.own.set({ listeners: [{ address: "10.0.10.11", port: 53 }], outside: [], interfaces: ["10.0.10.11"] });
	world.resolve = world.resolver({ start: where.start, hidden: where.hidden, ...resolver });
	/** Questions at the same moment, run to their ends. `between` runs after each has begun. */
	world.all = async (questions, between = async () => {}) => {
		const out = [];
		for (const { name = WWW, lan = true, route = null } of questions) {
			const asked = { name, type: types.A, class: 1 };
			const promise = world.resolve(asked, optionsFor({ lan, route }));
			out.push(
				promise.then(
					(value) => ({ value }),
					(error) => ({ error })
				)
			);
			await between();
		}
		const done = await ended(world, Promise.all(out));
		return done.value;
	};
	return world;
}

/** How many of the questions so far asked for this type. */
const typed = (world, type) => world.asked().filter((each) => each.endsWith(` ${type}`)).length;

describe("checking a reply that two calls share", () => {
	it.each([
		["a name that is there", WWW],
		["a name that is proven not to be", "nope.example.net."]
	])("J5: two calls for %s are both checked, with the same times to live", async (_, name) => {
		const alone = await site();
		const [one] = await alone.all([{ name }]);
		const world = await site();
		const both = await world.all([{ name }, { name }]);
		expect(both.map(told)).toEqual([told(one), told(one)]);
		expect(told(one)[1]).toBe(true);
		const ttls = ({ value }) => [...value.answers, ...value.authorities].map((each) => each.ttl);
		expect(both.map(ttls)).toEqual([ttls(one), ttls(one)]);
		expect(world.asked().length).toBeLessThan(2 * alone.asked().length);
	});

	it("J6: behind a route of our own nothing is asked about keys, neither alone nor shared", async () => {
		const world = await site();
		const both = await world.all([{ route: STUB }, { route: STUB }]);
		expect(both.map(told)).toEqual([
			[0, false, [PRIVATE]],
			[0, false, [PRIVATE]]
		]);
		expect([typed(world, "DS"), typed(world, "DNSKEY"), world.asked().filter((each) => !each.startsWith(INSIDE))]).toEqual([0, 0, []]);
	});

	it("J6: the two sides ask their own questions about keys", async () => {
		const alone = await site();
		await alone.all([{}]);
		const world = await site();
		const both = await world.all([{}, { lan: false }]);
		expect(both.map(told)).toEqual([
			[0, true, ["203.0.113.80"]],
			[0, true, ["203.0.113.80"]]
		]);
		expect([typed(world, "DS"), typed(world, "DNSKEY")]).toEqual([2 * typed(alone, "DS"), 2 * typed(alone, "DNSKEY")]);
	});
});

describe("the second question after a reply that didn't hold", () => {
	const FIRST = "10.0.10.21";
	const OTHER = "10.0.10.22";

	/** A stub zone of two servers, the second of them down unless `up`. Then the question again, without the first one. */
	async function again({ up }) {
		const rig = createRig();
		serveRoute(rig, FIRST);
		const other = serveRoute(rig, OTHER);
		const ask = (list, label) => settled(rig, question(rig, list, `${label}.${ZONE}`));
		await ask([route(OTHER)], "known");
		await rig.clock.run(10_000);
		if (!up) {
			other.up = false;
			const start = rig.clock.now();
			await ask([route(OTHER)], "dead");
			await until(rig, start + 3200);
		}
		const down = stateOf(rig, OTHER).down;
		const call = rig.ask.begin({ lan: true });
		rig.asking.set(call, () => null);
		const from = rig.exchange.calls.length;
		const start = rig.clock.now();
		const list = [route(FIRST), route(OTHER)];
		const out = await settle(
			rig,
			rig.ask.cut(call, { name: `www.${ZONE}`, type: types.A, list, cut: ZONE, origin: list[0].origin, again: { server: list[0] } })
		);
		const took = rig.clock.now() - start;
		const sent = rig.exchange.calls.slice(from).filter((each) => each.to.address === FIRST);
		return { down, out, took, transports: sent.map((each) => each.transport), first: stateOf(rig, FIRST)?.down ?? false };
	}

	it("J7: a server that is down isn't chosen for it: the one that was asked before is asked over TCP", async () => {
		const got = await again({ up: false });
		expect([got.down, got.out.value?.server.address, got.took, got.first]).toEqual([true, FIRST, 0, false]);
		expect(got.transports).toContain("tcp");
	});

	it("J7: while another server is up it is that one", async () => {
		const got = await again({ up: true });
		expect([got.down, got.out.value?.server.address, got.transports]).toEqual([false, OTHER, []]);
	});
});

describe("a rule of one line, reached through the code of the other", () => {
	const HOST = "ns.corp.example.org.";
	const ALIAS = "www.corp.example.org.";
	const CORP = Object.freeze({ kind: "stub", id: "corp", zone: "corp.example.org.", to: [INSIDE] });
	const FOUR = "203.0.113.6";
	const SIX = "2001:db8:1::6";

	/** example.net. has one name server, whose addresses a route of ours has. `shut` are the families the gate shuts. */
	function createShut() {
		const world = createTreeWorld({
			".": { at: ["198.51.100.1", "2001:db8::1"], zone: "net. NS a.nic.net.\na.nic.net. A 198.51.100.2\na.nic.net. AAAA 2001:db8::2" },
			"net.": { at: ["198.51.100.2", "2001:db8::2"], zone: `example.net. NS ${HOST}` },
			"example.net.": { at: [FOUR, SIX], zone: "www A 203.0.113.80" },
			[CORP.zone]: { at: INSIDE, zone: `ns A ${FOUR}\nns AAAA ${SIX}` }
		});
		const { exchange, clock, random, servers, cuts, ranges, root, store } = world;
		const shut = new Set();
		const gate = { shut: (family) => shut.has(family), held: () => false, settled: async () => {} };
		const ask = createAsk({ exchange, clock, random, servers, may: () => true, gate });
		let walk;
		const where = createWhere({ ranges, question: (call) => walk.question(call) });
		where.own.set({ listeners: [{ address: "10.0.10.11", port: 53 }], outside: [], interfaces: ["10.0.10.11"] });
		walk = createWalk({ ask, cuts, ranges, root, store, where });
		const address = (host) => (host.toLowerCase() === HOST ? { route: CORP } : null);
		const find = () => walk.run({ lan: true, ipv6: "on", address }, (call) => walk.find(call, { name: WWW, type: types.A }));
		return { ...world, shut, find };
	}
	const toInside = (list) => list.filter((line) => line.startsWith(`${INSIDE} `));

	it("J8: while IPv4 is shut a route is asked for the IPv6 address of a name server, and for no other", async () => {
		const world = createShut();
		world.shut.add(4);
		const out = await settle(world, world.find());
		expect([out.error?.code, answered(out)]).toEqual([undefined, ["203.0.113.80"]]);
		expect(toInside(asked(world))).toEqual([`${INSIDE} ${HOST} AAAA`]);
	});

	it("J8: IPv4 is shut after a route gave that address: it is asked for the other one then", async () => {
		const world = createShut();
		// The question has to be put once more, over TCP, and by then the family is shut.
		world.exchange.udp.answer(FOUR, (query) => packet(query, { tc: true }));
		const slow = world.exchange.hold(FOUR);
		const running = world.find();
		running.catch(() => {});
		await world.clock.run(0);
		expect(asked(world).at(-1)).toBe(`${FOUR} ${WWW} A`);
		world.shut.add(4);
		slow.release();
		const out = await settle(world, running);
		expect([out.error?.code, answered(out)]).toEqual([undefined, ["203.0.113.80"]]);
		expect(toInside(asked(world))).toEqual([`${INSIDE} ${HOST} A`, `${INSIDE} ${HOST} AAAA`]);
	});

	it("J9: a server whose family is shut while the question waits doesn't hide that the other one is ourselves", async () => {
		const self = server("2001:db8::1");
		let over = false;
		const gate = {
			shut: (family) => family === 4 && over,
			held: (family) => family === 4 && !over,
			settled: async () => {
				over = true;
			}
		};
		const world = createWorld({ gate, may: (_, to) => (to.address === self.address ? "loop" : true) });
		const call = world.ask.begin({ lan: true, ipv6: "on" });
		const out = await settle(world, world.ask.cut(call, { name: NAME, type: types.A, list: [S, self], cut: CUT }));
		expect([out.error?.code, world.exchange.calls.length]).toEqual(["loop", 0]);
	});

	/** A name of the route that leads to a public one, asked in a signed world. `held` is what the memory has, before and after. */
	async function led({ tree } = {}) {
		const world = await site({ tree });
		says(world, INSIDE, { [ALIAS]: { answers: [{ name: ALIAS, type: types.CNAME, class: 1, ttl: 300, data: { target: WWW } }] } });
		const held = () =>
			world.store
				.entries()
				.filter((entry) => entry.kind !== "server")
				.map((entry) => `${entry.side} ${entry.kind} ${entry.key} ${entry.origin}`)
				.sort();
		const before = held();
		const [out] = await world.all([{ name: ALIAS, route: CORP }]);
		return { world, out, before, after: held() };
	}

	it("J10: a target outside the route is checked in public, and nothing of it is kept", async () => {
		const { world, out, before, after } = await led();
		expect(told(out)).toEqual([0, false, ["203.0.113.80"]]);
		expect(typed(world, "DNSKEY")).toBeGreaterThan(0);
		expect(toInside(world.asked())).toEqual([`${INSIDE} ${ALIAS} A`]);
		expect(after).toEqual(before);
	});

	it("J10: one that doesn't hold is asked for twice and fails, and nothing of it is kept", async () => {
		const change = (message, about) => {
			if (about.address !== NET || about.name.toLowerCase() !== WWW) return message;
			const answers = message.answers.map((each) => (each.type === types.A ? { ...each, data: { address: "203.0.113.66" } } : each));
			return { ...message, answers };
		};
		const { world, out, before, after } = await led({ tree: { change } });
		expect(told(out)).toEqual(["bogus"]);
		expect(world.asked().filter((line) => line === `${NET} ${WWW} A`)).toHaveLength(2);
		expect(toInside(world.asked())).toEqual([`${INSIDE} ${ALIAS} A`]);
		expect(after).toEqual(before);
	});
});

describe("what a client outside must not get by a later way round", () => {
	const HOST = "ns.hosting.example.net.";
	const NAME_THERE = "www.corp.example.org.";
	const CORP = Object.freeze({ kind: "delegation", id: "corp", zone: "corp.example.org.", servers: [{ name: HOST }] });
	const FOUR = "203.0.113.6";
	const SIX = "2001:db8:1::6";
	const LISTED = "2001:db8:bad::6";

	/**
	 * A route of ours whose only name server is known by name, asked from outside. Its IPv4 address is public, and the memory has the
	 * IPv6 address `kept` for it, put there as a lookup without the route's rule would.
	 */
	async function outside(kept) {
		const world = createTreeWorld(
			{
				".": { at: "198.51.100.1", zone: "net. NS a.nic.net.\na.nic.net. A 198.51.100.2" },
				"net.": { at: "198.51.100.2", zone: "example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.5" },
				"example.net.": { at: "203.0.113.5", zone: `ns.hosting A ${FOUR}` },
				[CORP.zone]: { at: [FOUR, SIX, LISTED], zone: "www A 203.0.113.80" }
			},
			{ list: ["2001:db8:bad::/48"] }
		);
		const { exchange, clock, random, servers, cuts, ranges, root, store } = world;
		const shut = new Set([6]);
		const gate = { shut: (family) => shut.has(family), held: () => false, settled: async () => {} };
		let walk;
		const where = createWhere({ ranges, question: (call) => walk.question(call) });
		where.own.set({ listeners: [{ address: "10.0.10.11", port: 53 }], outside: [], interfaces: ["10.0.10.11"] });
		const ask = createAsk({ exchange, clock, random, servers, may: where.may, gate });
		walk = createWalk({ ask, cuts, ranges, root, store, where });
		cuts.address.keep(store.for(false), HOST, 6, { addresses: [kept], origin: "public", found: "public", ttl: 300, said: [] });

		// The question has to be put once more, over TCP, and by then IPv4 is shut and IPv6 is open.
		exchange.udp.answer(FOUR, (query) => packet(query, { tc: true }));
		const slow = exchange.hold(FOUR);
		const running = walk.run({ lan: false, ipv6: "on", address: () => null }, (call) => {
			const { start } = where.start(NAME_THERE, { route: CORP, address: walk.question(call), lan: false }, undefined);
			return walk.find(call, { name: NAME_THERE, type: types.A, start });
		});
		running.catch(() => {});
		await clock.run(0);
		const before = asked(world).at(-1);
		shut.delete(6);
		shut.add(4);
		slow.release();
		const out = await settle(world, running);
		const over = asked(world).filter((line) => line.startsWith(`${kept} `));
		return { before, answered: answered(out), over };
	}

	it("J11: an address from memory that the route takes is asked when the other family is shut", async () => {
		const got = await outside(SIX);
		expect(got).toEqual({ before: `${FOUR} ${NAME_THERE} A`, answered: ["203.0.113.80"], over: [`${SIX} ${NAME_THERE} A`] });
	});

	it("J11: one that the route's rule turns down is not asked, though it comes after the visit began", async () => {
		const got = await outside(LISTED);
		expect(got).toEqual({ before: `${FOUR} ${NAME_THERE} A`, answered: undefined, over: [] });
	});

	const DEEP = "a.b.nothing.example.com.";
	const HIDDEN = "ftp.example.com.";

	/** A name that is proven not to be, found by a shortened question. `ftp` is a name of ours that is hidden outside. */
	async function denied(lan) {
		const world = await signedWorld(chain(), {});
		const resolve = world.resolver({ minimise: true, hidden: (name, options) => options.lan !== true && name === HIDDEN });
		const out = await world.ask(DEEP, { resolve, lan, wanted: true });
		const owners = [...new Set(out.value?.authorities.map((record) => record.name.toLowerCase()))].sort();
		const whole = world.asked().filter((line) => line.split(" ")[1] === DEEP);
		return { came: [out.value?.rcode, out.value?.authenticated], owners, whole };
	}

	it("J12: a proof that ends the walk early gives a client outside no record of a hidden owner", async () => {
		expect([await denied(true), await denied(false)]).toEqual([
			{ came: [3, true], owners: ["example.com.", HIDDEN], whole: [] },
			{ came: [3, true], owners: ["example.com."], whole: [] }
		]);
	});
});

describe("a random run: several calls at once, two sides, a server that lies", () => {
	const NAMES = [WWW, "ftp.example.net.", "nope.example.net."];
	const LIES = ["never", "udp", "always"];
	const LIE = "203.0.113.66";

	/** The server of example.net. gives another address for a name it lies about, under the signature of the true one. */
	const lying = (lies) => (message, about) => {
		const lie = lies[about.name.toLowerCase()];
		if (about.address !== NET || lie === undefined || lie === "never" || (lie === "udp" && about.transport !== "udp")) return message;
		const answers = message.answers.map((each) => (each.type === types.A ? { ...each, data: { address: LIE } } : each));
		return { ...message, answers };
	};

	/** One seed's questions, and what the server lies about. */
	function drawn(seed) {
		const random = createRandom({ seed });
		const pick = (list) => list[random.int(list.length)];
		const lies = { [NAMES[0]]: pick(LIES), [NAMES[1]]: pick(LIES) };
		const questions = Array.from({ length: 2 + random.int(3) }, () => {
			const kind = pick(["inside", "outside", "routed"]);
			const name = kind === "routed" || random.int(2) === 0 ? WWW : pick(NAMES);
			return { name, lan: kind !== "outside", route: kind === "routed" ? STUB : null };
		});
		const holds = ["198.51.100.1", "198.51.100.2", INSIDE, NET].filter(() => random.int(2) === 0);
		return { lies, questions, holds };
	}

	const alone = new Map();
	/** What a question gets when it is the only one. */
	async function single(lies, asked) {
		const key = JSON.stringify([lies, asked]);
		if (!alone.has(key)) {
			const world = await site({ tree: { change: lying(lies) } });
			const [out] = await world.all([asked]);
			alone.set(key, { told: told(out), packets: world.asked().length });
		}
		return alone.get(key);
	}

	/** What is wrong with a batch, as words. `fault` builds one in. */
	async function run(seed, fault) {
		const { lies, questions, holds } = drawn(seed);
		const world = await site({
			tree: { change: lying(lies) },
			resolver: fault === "unchecked" ? { validation: "off" } : {}
		});
		const held = holds.map((address) => world.exchange.hold(address));
		const asked = fault === "leak" ? questions.map((each) => (each.lan ? each : { ...each, lan: false, route: STUB })) : questions;
		const promise = world.all(asked, () => world.clock.run(1));
		await world.clock.run(5);
		for (const each of held) {
			each.release();
			await world.clock.run(5);
		}
		const out = (await promise).map(told);
		const wrong = [];
		let packets = 0;
		for (const [i, one] of questions.entries()) {
			const model = await single(lies, one);
			packets += model.packets;
			if (JSON.stringify(out[i]) !== JSON.stringify(model.told)) wrong.push("not as alone");
			const addresses = out[i][2] ?? [];
			if (!one.lan && addresses.includes(PRIVATE)) wrong.push("inside seen outside");
			if (one.route === null && (addresses.includes(LIE) || (out[i].length > 1 && out[i][1] !== true))) wrong.push("unchecked");
		}
		return { wrong, fewer: world.asked().length < packets, bogus: out.some((each) => each[0] === "bogus"), lies, questions };
	}

	it("300 seeds: each call gets what it would have got alone", async () => {
		const seen = new Set();
		/* `fewer`: packets than the questions send one by one, by sharing an exchange or by what another left behind. */
		const counts = { fewer: 0, bogus: 0, both: 0 };
		const failed = [];
		for (let seed = 1; seed <= 300; seed++) {
			const got = await run(seed);
			seen.add(JSON.stringify([got.lies, got.questions]));
			if (got.fewer) counts.fewer++;
			if (got.bogus) counts.bogus++;
			if (got.questions.some((each) => each.lan) && got.questions.some((each) => !each.lan)) counts.both++;
			if (got.wrong.length > 0) failed.push([seed, got.wrong]);
		}
		console.log(`join random: ${seen.size} different cases, ${JSON.stringify(counts)}`);
		expect(failed).toEqual([]);
		expect(seen.size).toBeGreaterThan(150);
		for (const count of Object.values(counts)) expect(count).toBeGreaterThan(30);
	}, 600_000);

	it.each(["unchecked", "leak"])("the run finds a built-in fault: %s", async (fault) => {
		let found = 0;
		for (let seed = 1; seed <= 40; seed++) if ((await run(seed, fault)).wrong.length > 0) found++;
		console.log(`join random, fault ${fault}: found in ${found} of 40 seeds`);
		expect(found).toBeGreaterThan(0);
	}, 600_000);
});
