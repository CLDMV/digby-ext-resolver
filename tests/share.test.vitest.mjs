/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/share.test.vitest.mjs
 *	@Date: 2026-12-25T15:00:00-08:00 (1798239600)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T15:00:00-08:00 (1798239600)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Calls that want the same exchange at the same moment share it (design 5.6; rows W18 and P1b).
 */

import { getEventListeners } from "node:events";
import { setImmediate } from "node:timers/promises";
import v8 from "node:v8";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { answer, decode, entriesOf, held, nameOf, reply, server, settle, types } from "./helpers/asking.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createExchange } from "./helpers/exchange.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createWorld as createWalking, respond } from "./helpers/walking.mjs";
import { createAsk } from "../src/lib/ask.mjs";
import { limits } from "../src/lib/limits.mjs";
import { createServers } from "../src/lib/servers.mjs";
import { shareKey } from "../src/lib/share.mjs";
import { createStore } from "../src/lib/store.mjs";

v8.setFlagsFromString("--expose-gc");
const gc = vm.runInNewContext("gc");

const NAME = "somewhere.example.com.";
/** A public server, a server of a stub zone and one of a forward zone. */
const S = server("198.51.100.1");
const R = server("10.0.10.1", { origin: "route#a", route: "stub" });
const F = server("10.0.10.1", { origin: "route#a", route: "forward" });

/** The servers' notes that are counted, each with the call that made it. */
const COUNTED = ["answered", "replied", "good", "silent", "fault"];

/** As asking.mjs makes a world, with the hooks of this file: a counting `servers`, `watch`, `back`, and the asker's own clock. */
function createWorld({ may = () => true, watch, back, exchange: own, clockOfAsk } = {}) {
	const clock = createClock();
	const random = createRandom({ seed: 1 });
	const exchange = createExchange({ clock });
	const store = createStore({ clock, size: 4_000_000 });
	const real = createServers({ clock, random, store });
	const noted = Object.fromEntries(COUNTED.map((name) => [name, []]));
	const counting = (name) => [name, (...args) => (noted[name].push(args[0]), real[name](...args))];
	const servers = { ...real, ...Object.fromEntries(COUNTED.map(counting)) };
	const ask = createAsk({ exchange: own ?? exchange, clock: clockOfAsk?.(clock) ?? clock, random, servers, may, watch, back });
	const world = { clock, random, exchange, store, servers: real, noted, ask };
	world.call = (options = {}) => ask.begin({ lan: true, ...options });
	return world;
}

function serve(world, to, fn) {
	const at = { address: to.address, port: to.port };
	world.exchange.udp.answer(at, fn);
	world.exchange.tcp.answer(at, fn);
}

/** One question of one call. `done` is null until it has ended, then `{ value }` or `{ error }`. */
function put(world, to, { call = world.call(), name = NAME, type = types.A, ...extra } = {}) {
	const asked = { call, done: null };
	asked.promise = world.ask.one(call, { name, type, server: to, cut: "example.com.", ...extra }).then(
		(value) => (asked.done = { value }),
		(error) => (asked.done = { error })
	);
	return asked;
}

const run = (world, ms = 0) => world.clock.run(ms);
const finish = (world, ...asked) => settle(world, Promise.all(asked.map((each) => each.promise)));
const kindOf = (asked) => asked.done?.value?.reply?.kind ?? asked.done?.value?.next ?? asked.done?.error?.code;
const sent = (world) => world.exchange.calls.length;
/** Which of the asked each named call is: calls of the same kind are equal to the eye. */
const who = (calls, asked) => calls.map((call) => asked.findIndex((each) => each.call === call));
/** A caller's own end. */
const caller = (world, options) => {
	const controller = new AbortController();
	return { controller, call: world.call({ signal: controller.signal, ...options }) };
};

describe("the key (rules 1 and 2)", () => {
	const CALL = { lan: true, isolated: false };
	const SERVER = { address: "198.51.100.1", port: 53, origin: "public", route: null };
	const EDNS = { udpSize: 1232, dnssecOk: false };
	const SENT = { entry: "recursion", transport: "udp", name: "a.example.com.", type: 1, rd: false, cd: false, edns: EDNS, letters: "mixed", copy: false };
	const keyOf = ({ call = {}, to = {}, ...packet } = {}) => shareKey({ ...CALL, ...call }, { ...SERVER, ...to }, { ...SENT, ...packet });

	it.each([
		["the side", { call: { lan: false } }],
		["the server's origin", { to: { origin: "route#a" } }],
		["the address", { to: { address: "198.51.100.2" } }],
		["the port", { to: { port: 5353 } }],
		["the transport", { transport: "tcp" }],
		["the entry", { entry: "forward" }],
		["the name", { name: "b.example.com." }],
		["the type", { type: 28 }],
		["RD", { rd: true }],
		["CD", { cd: true }],
		["DO", { edns: { ...EDNS, dnssecOk: true } }],
		["whether EDNS is sent", { edns: null }],
		["the EDNS size", { edns: { ...EDNS, udpSize: 4096 } }]
	])("the key: %s sets two questions apart", (_, other) => {
		expect(typeof keyOf()).toBe("string");
		expect(keyOf(other)).not.toBe(keyOf());
	});

	it("the key: mixed letters, lower case and the letters as given are three", () => {
		expect(new Set(["mixed", "lower", "given"].map((letters) => keyOf({ letters }))).size).toBe(3);
	});

	it("the key: is the same when no part differs, whatever case the name came in", () => {
		expect([keyOf(), keyOf({ name: "A.Example.COM." })]).toEqual([keyOf(), keyOf()]);
		expect(typeof keyOf()).toBe("string");
	});

	it.each([
		["an isolated call", { call: { isolated: true } }],
		["a server of origin none", { to: { origin: "none" } }],
		["a call of our own", { call: { ours: true } }],
		["a copy", { copy: true }]
	])("the key: there is none for %s", (_, alone) => {
		expect(keyOf(alone)).toBeNull();
	});
});

describe("what two calls share", () => {
	/** Two questions at the same moment; how many packets went. */
	async function packets(first, second, between = () => {}) {
		const world = createWorld();
		const make = ({ to = S, lan = true, checking = false, ...question } = {}) => [to, { call: world.call({ lan, checking }), ...question }];
		const one = make(first);
		const two = make(second);
		for (const [to] of [one, two]) serve(world, to, answer);
		const hold = world.exchange.hold({ address: one[0].address, port: one[0].port });
		const a = put(world, ...one);
		between(world, a.call);
		const b = put(world, ...two);
		await run(world);
		const count = sent(world);
		hold.release();
		await finish(world, a, b);
		// What each makes of the reply is not what is looked at here.
		expect([a, b].map((each) => each.done?.value !== undefined)).toEqual([true, true]);
		return count;
	}

	it("W18: one address on two ports is two exchanges and two healths", async () => {
		const world = createWorld();
		const b = server(R.address, { port: 5353, origin: "route#a", route: "stub" });
		serve(world, R, () => null);
		serve(world, b, answer);
		const first = put(world, R);
		const second = put(world, b);
		await finish(world, first, second);
		expect([sent(world), kindOf(first), kindOf(second)]).toEqual([2, "timeout", "answer"]);
		expect([held(world, b)?.srtt, held(world, R)?.srtt]).toEqual([0, undefined]);
	});

	it("W18: a question with DO and one without are exchanges of their own", async () => {
		expect(await packets({ checking: true }, {})).toBe(2);
	});

	it.each([
		["the side", {}, { lan: false }],
		["the origin", { to: R }, { to: server(R.address, { origin: "route#b", route: "stub" }) }],
		["the address", { to: R }, { to: server("10.0.10.2", { origin: "route#a", route: "stub" }) }],
		["the type", {}, { type: types.AAAA }],
		["the name", {}, { name: "other.example.com." }],
		["the transport", { to: R }, { to: R, transport: "tcp" }],
		["the EDNS size", {}, { size: limits.edns.large }],
		["RD", { to: R }, { to: F }],
		["the entry", { to: R, transport: "tcp" }, { to: server(R.address, { origin: "route#a" }), transport: "tcp" }],
		["the lower-case try", {}, { lower: true }],
		["the lower-case try over TCP, beside the letters as given", { name: "Some.example.com.", transport: "tcp" }, { name: "Some.example.com.", transport: "tcp", lower: true }]
	])("through ask: %s sets two calls apart", async (_, first, second) => {
		expect(await packets(first, second)).toBe(2);
	});

	it("through ask: a server that gets no EDNS any more is asked in an exchange of its own", async () => {
		expect(await packets({}, {}, (world, call) => world.servers.note(call, S, "edns"))).toBe(2);
	});

	it.each([
		["nothing differs", {}, {}],
		["only the capitals of a name that goes out mixed differ", {}, { name: "SomeWhere.Example.com." }],
		["only the capitals of a name that goes out over TCP differ", { transport: "tcp" }, { transport: "tcp", name: "SomeWhere.Example.com." }]
	])("through ask: one exchange when %s", async (_, first, second) => {
		expect(await packets(first, second)).toBe(1);
	});

	it("P1b: inside and outside at the same moment make two exchanges, and outside notices nothing of one held back", async () => {
		for (const lans of [
			[true, false],
			[false, true]
		]) {
			const world = createWorld();
			serve(world, S, answer);
			const holds = [];
			const asked = lans.map((lan) => {
				holds.push(world.exchange.hold(S));
				return put(world, S, { call: world.call({ lan }) });
			});
			await run(world);
			expect(sent(world), `${lans}`).toBe(2);
			// The second one's reply comes while the first one's is held back.
			holds[1].release();
			await run(world);
			expect(asked.map(kindOf), `${lans}`).toEqual([undefined, "answer"]);
			holds[0].release();
			await finish(world, ...asked);
		}
	});

	it("200 calls for 200 names under a cold com. share one exchange for the cut and take one place", async () => {
		const ROOT = "198.51.100.1";
		const COM = "198.51.100.7";
		const world = createWalking({
			".": { at: ROOT, zone: `com. NS a.nic.com.\na.nic.com. A ${COM}` },
			"com.": { at: COM, zone: "example.com. NS ns1.example.com.\nns1.example.com. A 203.0.113.7" },
			"example.com.": { at: "203.0.113.7", zone: "" }
		});
		const to = (address) => world.exchange.calls.filter((call) => call.to.address === address).length;
		const root = world.exchange.hold(ROOT);
		const controller = new AbortController();
		const calls = Array.from({ length: 200 }, (_, i) =>
			world.walk
				.run({ lan: true, address: () => null, signal: controller.signal }, (call) =>
					world.walk.find(call, { name: `n${i}.example.com.`, type: types.A })
				)
				.catch((error) => error.code)
		);
		await run(world);
		expect([to(ROOT), world.servers.status().running.total]).toEqual([1, 1]);
		const com = world.exchange.hold(COM);
		root.release();
		await run(world);
		expect([to(ROOT), to(COM), world.servers.status().running.total]).toEqual([1, 1, 1]);
		controller.abort();
		com.release();
		await settle(world, Promise.all(calls));
	});
});

describe("alone (rule 2)", () => {
	/** `first` and `second` ask the same at the same moment; how many packets went. */
	async function count(world, first, second) {
		const a = first();
		const b = second();
		await run(world);
		const packets = sent(world);
		await finish(world, ...[a, b].filter((each) => each !== undefined));
		return packets;
	}

	it("an isolated call beside a normal one goes alone, both ways round", async () => {
		for (const order of [
			[false, true],
			[true, false],
			[true, true]
		]) {
			const world = createWorld();
			serve(world, S, answer);
			const [first, second] = order.map((isolated) => () => put(world, S, { call: world.call({ isolated }) }));
			expect(await count(world, first, second), `${order}`).toBe(2);
		}
	});

	it("a server of origin none is asked alone by each call", async () => {
		const world = createWorld();
		const unnoted = server(S.address, { origin: "none" });
		serve(world, unnoted, answer);
		const one = () => put(world, unnoted);
		expect(await count(world, one, one)).toBe(2);
	});

	it("a call of our own shares with nobody, both ways round", async () => {
		for (const order of [
			[false, true],
			[true, false]
		]) {
			const world = createWorld();
			serve(world, R, answer);
			const [first, second] = order.map((ours) => () => put(world, R, { call: world.call({ ours }) }));
			expect(await count(world, first, second), `${order}`).toBe(2);
		}
	});

	it("a copy shares with nobody, both ways round", async () => {
		for (const copyFirst of [false, true]) {
			const world = createWorld();
			serve(world, R, answer);
			const client = () => put(world, R);
			const copy = () => {
				const promise = world.ask.copy(world.call(), { name: NAME, type: types.A, server: R }, new AbortController().signal);
				return { promise };
			};
			const order = copyFirst ? [copy, client] : [client, copy];
			expect(await count(world, ...order), `${copyFirst}`).toBe(2);
		}
	});
});

describe("what belongs to each call (rule 3)", () => {
	it("a call that may turns away never joins and never learns of the exchange", async () => {
		const world = createWorld({ may: (question, to, call) => call.barred ?? true });
		serve(world, S, answer);
		const hold = world.exchange.hold(S);
		const first = put(world, S);
		const barred = [false, "loop"].map((verdict) => put(world, S, { call: Object.assign(world.call(), { barred: verdict }) }));
		await run(world);
		expect(barred.map((each) => [kindOf(each), each.call.exchanges])).toEqual([
			["may", 0],
			["loop", 0]
		]);
		hold.release();
		await finish(world, first);
		expect([kindOf(first), sent(world)]).toEqual(["answer", 1]);
	});

	it("a call that has used up its exchanges or its time is turned away although one is running", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const hold = world.exchange.hold(S);
		const first = put(world, S);
		const spent = put(world, S, { call: Object.assign(world.call(), { exchanges: limits.call.exchanges }) });
		const late = put(world, S, { call: world.call({ deadline: world.clock.now() + limits.call.margin - 1 }) });
		await run(world);
		expect([kindOf(spent), kindOf(late)]).toEqual(["limit", "timeout"]);
		hold.release();
		await finish(world, first);
	});

	it("a joined exchange counts as a call's own, among its repeats too, and takes no place", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const hold = world.exchange.hold(S);
		const calls = [put(world, S), put(world, S), put(world, S)];
		await run(world);
		expect(calls.map((each) => [each.call.exchanges, [...each.call.repeats.values()]])).toEqual(Array(3).fill([1, [1]]));
		expect([sent(world), world.servers.status().running.total]).toEqual([1, 1]);
		hold.release();
		await finish(world, ...calls);
	});

	it("with 1,500 exchanges running a call joins one of them, and a new question gets limit", async () => {
		const world = createWorld();
		const many = Array.from({ length: 30 }, (_, i) => server(`198.51.100.${i + 1}`));
		for (const to of many) serve(world, to, answer);
		for (const to of many.slice(0, 29)) world.exchange.silent(to);
		const hold = world.exchange.hold(many[29]);
		const running = many.flatMap((to) => Array.from({ length: 50 }, (_, i) => put(world, to, { name: `n${i}.example.com.` })));
		expect(world.exchange.running()).toBe(limits.exchange.total);
		const more = server("198.51.100.31");
		serve(world, more, answer);
		const joins = put(world, many[29], { name: "n0.example.com." });
		const fresh = put(world, more);
		await run(world);
		expect([kindOf(fresh), kindOf(joins), sent(world)]).toEqual(["limit", undefined, limits.exchange.total]);
		hold.release();
		await run(world);
		expect(kindOf(joins)).toBe("answer");
		await finish(world, ...running);
		expect(world.servers.status().running.total).toBe(0);
	});
});

describe("leaving (rules 5 and 6)", () => {
	/** Three calls on one held exchange. */
	async function three(world = createWorld()) {
		serve(world, S, answer);
		const hold = world.exchange.hold(S);
		const callers = [caller(world), caller(world), caller(world)];
		const asked = callers.map(({ call }) => put(world, S, { call }));
		await run(world);
		return { world, hold, callers, asked };
	}

	it.each([
		["first", 0],
		["last", 2]
	])("the %s of three leaves and takes nothing from the others", async (_, gone) => {
		const { world, hold, callers, asked } = await three();
		callers[gone].controller.abort();
		await run(world);
		expect([asked[gone].done?.error?.aborted, world.exchange.running(), sent(world)]).toEqual([true, 1, 1]);
		hold.release();
		await finish(world, ...asked);
		expect(asked.map(kindOf)).toEqual(asked.map((_, i) => (i === gone ? "timeout" : "answer")));
	});

	it("all three leave in one tick: the exchange is aborted in that tick and its key is free", async () => {
		const { world, hold, callers, asked } = await three();
		for (const { controller } of callers) controller.abort();
		expect([world.exchange.running(), world.exchange.calls[0].ended, world.servers.status().running.total]).toEqual([0, "aborted", 0]);
		const next = put(world, S);
		expect(sent(world)).toBe(2);
		hold.release();
		await finish(world, ...asked, next);
		expect(kindOf(next)).toBe("answer");
	});

	it("a joined call leaves at the end of its own wait, with its full time waited, and the exchange goes on", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const first = put(world, S);
		const second = put(world, S, { call: world.call({ wait: 300 }) });
		await run(world, 301);
		expect([second.done, first.done, world.exchange.running()]).toEqual([{ value: { next: "timeout" } }, null, 1]);
		await finish(world, first);
		expect(who(world.noted.silent, [first, second])).toEqual([1, 0]);
	});

	it("a joined call that leaves takes along the packets turned away so far", async () => {
		const world = createWorld();
		// Other letters than were sent: turned away over UDP when they are mixed, taken over TCP.
		serve(world, S, (query) => answer(query, { lower: true }));
		const first = put(world, S);
		const second = put(world, S, { call: world.call({ wait: 300 }) });
		await run(world, 301);
		expect([kindOf(second), first.done, world.noted.silent]).toEqual(["answer", null, []]);
		await finish(world, first);
		expect(kindOf(first)).toBe("answer");
	});

	it("a wait that is not a whole number is not cut short by rounding", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		// Added to the clock and taken from it again, this wait comes out shorter.
		const first = put(world, S, { call: world.call({ wait: 800 + 2 ** -43 }) });
		await finish(world, first);
		expect([first.done, who(world.noted.silent, [first])]).toEqual([{ value: { next: "timeout" } }, [0]]);
	});

	it("a joined call whose deadline is earlier leaves then, cut short", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const first = put(world, S);
		const second = put(world, S, { call: world.call({ deadline: world.clock.now() + 300 }) });
		await run(world, 301);
		expect([second.done, first.done]).toEqual([{ value: { next: "timeout", clipped: true } }, null]);
		await finish(world, first);
		expect(who(world.noted.silent, [first, second])).toEqual([0]);
	});

	it("a joined call is cut short when the exchange times out, and nothing is noted about the server for it", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const first = put(world, S);
		await run(world, 100);
		const second = put(world, S);
		await finish(world, first, second);
		expect([first.done, second.done, sent(world)]).toEqual([{ value: { next: "timeout" } }, { value: { next: "timeout", clipped: true } }, 1]);
		expect([who(world.noted.silent, [first, second]), first.call.silent.size, second.call.silent.size]).toEqual([[0], 1, 0]);
	});

	it("a joined call that is cut short has all its tries left", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const call = world.call({ deadline: world.clock.now() + 20_000 });
		const ends = [];
		for (let i = 0; i < limits.call.repeats; i++) {
			const first = put(world, S);
			await run(world, 100);
			const joins = put(world, S, { call });
			await finish(world, first, joins);
			ends.push(joins.done.value);
		}
		const last = put(world, S, { call });
		await finish(world, last);
		expect([ends, last.done.value]).toEqual([Array(limits.call.repeats).fill({ next: "timeout", clipped: true }), { next: "timeout" }]);
	});

	it("a call that joins within a timer's tick has waited its full time", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const first = put(world, S);
		world.clock.advance(0.25);
		const second = put(world, S);
		await finish(world, first, second);
		expect([sent(world), first.done, second.done]).toEqual([1, { value: { next: "timeout" } }, { value: { next: "timeout" } }]);
	});

	it("a joined call leaves no note about the cut when the one that began it has gone", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		const cut = (call) => world.ask.cut(call, { name: NAME, type: types.A, list: [S], cut: "example.com." }).catch((error) => error.code);
		const start = world.clock.now();
		const { controller, call } = caller(world);
		const first = cut(call);
		await run(world, 100);
		// Its own wait is the server's 800 ms, which the exchange it joins has 700 of left.
		const second = cut(world.call({ deadline: start + 930 }));
		await run(world, 100);
		controller.abort();
		const out = await settle(world, Promise.all([first, second]));
		expect(out.value).toEqual(["timeout", "timeout"]);
		expect([entriesOf(world, "failed"), held(world, S)?.names ?? []]).toEqual([[], []]);
	});

	it("the call that began it is not cut short on a clock that moves while it is read", async () => {
		let reads = 0;
		const world = createWorld({ clockOfAsk: (clock) => ({ now: () => clock.now() + ++reads / 1000, timers: clock.timers }) });
		serve(world, S, () => null);
		const first = put(world, S);
		await finish(world, first);
		expect([first.done, who(world.noted.silent, [first])]).toEqual([{ value: { next: "timeout" } }, [0]]);
	});
});

describe("the packet and the reply (rules 4 and 8)", () => {
	it("the packet, its id and its letters are the first call's, and every call gets the reply", async () => {
		const world = createWorld();
		world.random.next(7);
		serve(world, S, answer);
		const calls = [put(world, S), put(world, S), put(world, S)];
		await finish(world, ...calls);
		expect([sent(world), decode(world.exchange.calls[0].data).id]).toEqual([1, 7]);
		const names = calls.map((each) => each.done.value?.reply?.message.questions[0].name);
		expect(names).toEqual(Array(3).fill(nameOf(world.exchange.calls[0].data)));
	});

	it("each call tries an unsigned NXDOMAIN again in lower case, in one exchange together", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { rcode: 3 }));
		const calls = [put(world, S), put(world, S)];
		await finish(world, ...calls);
		expect([sent(world), calls.map(kindOf)]).toEqual([2, ["negative", "negative"]]);
		expect(calls[1].done.value.reply.message).toBe(calls[0].done.value.reply.message);
	});

	it("there is one decoded message for all, and nobody can change it", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const calls = [put(world, S), put(world, S)];
		await finish(world, ...calls);
		const [first, second] = calls.map((each) => each.done.value.reply.message);
		expect(second).toBe(first);
		const [record] = first.answers;
		const parts = [first, first.flags, first.questions, first.questions[0], first.answers, record, record.data];
		parts.push(first.authorities, first.additionals, first.edns, first.edns.options);
		expect(parts.map((part) => Object.isFrozen(part))).toEqual(parts.map(() => true));
		expect(() => first.answers.push(record)).toThrow(TypeError);
	});
});

describe("noted once (rule 7)", () => {
	/** A `watch` that only writes down who was named. */
	function watching() {
		const heard = { asked: [], silent: [], spoke: [] };
		const watch = {
			asked: (call) => (heard.asked.push(call), 0),
			silent: (call) => heard.silent.push(call),
			spoke: (call) => heard.spoke.push(call),
			passed: () => {}
		};
		return { watch, heard };
	}

	it("what a reply says about a server of the internet is noted once for five calls", async () => {
		const world = createWorld();
		serve(world, S, answer);
		world.exchange.delay(S, 100);
		const calls = Array.from({ length: 5 }, () => put(world, S));
		await finish(world, ...calls);
		const { answered, good, replied } = world.noted;
		expect([answered, good, replied].map((list) => list.length)).toEqual([1, 1, 1]);
		// A second measurement of the same time would have moved this.
		expect([held(world, S).srtt, held(world, S).spread]).toEqual([100, 50]);
	});

	it("a call that joins takes the trial of a rested server, when the one that began it could not", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		for (const name of ["a.example.com.", "b.example.com.", "c.example.com."]) world.servers.silent(world.call(), S, name);
		world.clock.advance(limits.rest.server.first + 1);
		// A shortened name's silence counts against nobody, so it claims nothing.
		const short = put(world, S, { short: true });
		expect(held(world, S).trial).toBe(false);
		const full = put(world, S);
		expect([sent(world), held(world, S).trial, held(world, S).until - world.clock.now()]).toEqual([1, true, limits.wait.first]);
		await finish(world, short, full);
	});

	it("a call that joins too late to end the trial of a rested server leaves it to others", async () => {
		const world = createWorld();
		serve(world, S, () => null);
		for (const name of ["a.example.com.", "b.example.com.", "c.example.com."]) world.servers.silent(world.call(), S, name);
		world.clock.advance(limits.rest.server.first + 1);
		const short = put(world, S, { short: true });
		await run(world, 100);
		const late = put(world, S);
		expect([sent(world), held(world, S).trial]).toEqual([1, false]);
		const other = put(world, S, { name: "other.example.com." });
		expect([sent(world), held(world, S).trial]).toEqual([2, true]);
		await finish(world, short, late, other);
	});

	it("what a reply says is noted although the first call ends while it is handed out", async () => {
		const controller = new AbortController();
		// The second call's timer is cleared when it gets the reply, after the first one has got it and before that one wakes up.
		const clockOfAsk = (clock) => ({
			now: clock.now,
			timers: { set: clock.timers.set, clear: (id) => (clock.timers.clear(id), controller.abort()) }
		});
		const world = createWorld({ clockOfAsk });
		serve(world, S, answer);
		const first = put(world, S, { call: world.call({ signal: controller.signal }) });
		const second = put(world, S, { call: world.call({ wait: 300 }) });
		await finish(world, first, second);
		expect([sent(world), first.done.error?.aborted, kindOf(second)]).toEqual([1, true, "answer"]);
		expect([who(world.noted.answered, [first, second]), who(world.noted.good, [first, second])]).toEqual([[0], [0]]);
	});

	it("the reply to a copy says that the server is there and nothing else", async () => {
		const { watch, heard } = watching();
		const world = createWorld({ watch });
		serve(world, R, answer);
		await settle(world, world.ask.copy(world.call(), { name: NAME, type: types.A, server: R }, new AbortController().signal));
		expect([heard.spoke.length, world.noted.answered.length, held(world, R)]).toEqual([1, 0, null]);
	});

	it("a server of a route is heard once, and each call is told to watch", async () => {
		const { watch, heard } = watching();
		const world = createWorld({ watch });
		serve(world, R, answer);
		const calls = [put(world, R), put(world, R), put(world, R)];
		expect(who(heard.asked, calls)).toEqual([0, 1, 2]);
		await finish(world, ...calls);
		expect([who(heard.spoke, calls), who(world.noted.answered, calls)]).toEqual([[0], [0]]);
	});

	it("when the call that began it has gone, the first that is left notes the reply", async () => {
		const { watch, heard } = watching();
		const world = createWorld({ watch });
		serve(world, R, answer);
		serve(world, S, answer);
		for (const [to, note] of [
			[R, () => heard.spoke],
			[S, () => world.noted.replied]
		]) {
			const hold = world.exchange.hold(to);
			const { controller, call } = caller(world);
			const calls = [put(world, to, { call }), put(world, to), put(world, to)];
			controller.abort();
			hold.release();
			await finish(world, ...calls);
			expect([who(note(), calls), who(world.noted.answered.slice(-1), calls)]).toEqual([[1], [1]]);
		}
	});

	it("watch hears the silence of every call that waited its full time, and of no other", async () => {
		const { watch, heard } = watching();
		const world = createWorld({ watch });
		serve(world, R, () => null);
		const first = put(world, R);
		const second = put(world, R);
		await run(world, 100);
		const third = put(world, R);
		await finish(world, first, second, third);
		expect([sent(world), who(heard.silent, [first, second, third])]).toEqual([1, [0, 1]]);
	});

	it("back is told of one exchange, and its end ends it as a loop for every call", async () => {
		const ends = [];
		let over = false;
		const world = createWorld({ back: { sent: (packet, to, end) => (ends.push(end), () => (over = true)) } });
		serve(world, R, () => null);
		const calls = [put(world, R), put(world, R)];
		await run(world);
		expect(ends.length).toBe(1);
		ends[0]();
		await run(world);
		expect([calls.map(kindOf), over, world.exchange.running()]).toEqual([["loop", "loop"], true, 0]);
	});

	it("a fault of this host is counted once and ends every call", async () => {
		const odd = () => Promise.reject(Object.assign(new Error("odd"), { code: "odd" }));
		const world = createWorld({ exchange: { udp: odd, tcp: odd } });
		const calls = [put(world, S), put(world, S), put(world, S)];
		await finish(world, ...calls);
		expect([calls.map(kindOf), world.servers.status().fault]).toEqual([["failed", "failed", "failed"], 1]);
	});
});

describe("letting go (rule 9)", () => {
	it("a repeat right after a reply that was no use is a new exchange", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { rcode: 5 }));
		const call = world.call();
		let again = null;
		// The repeat starts as the first call wakes up.
		const first = put(world, S);
		const woken = first.promise.then(() => (again = put(world, S, { call })));
		const second = put(world, S);
		await finish(world, first, second);
		await woken;
		await run(world);
		expect([sent(world), kindOf(second), kindOf(again)]).toEqual([2, "refused", "refused"]);
	});

	it("leaves no timer, no listener and no entry after the last call", async () => {
		const world = createWorld();
		serve(world, S, answer);
		world.exchange.delay(S, 100);
		const callers = [caller(world), caller(world, { wait: 300 }), caller(world)];
		const asked = callers.map(({ call }) => put(world, S, { call }));
		await run(world);
		callers[2].controller.abort();
		await run(world, 100);
		expect(asked.map(kindOf)).toEqual(["answer", "answer", "timeout"]);
		const listeners = callers.map(({ controller }) => getEventListeners(controller.signal, "abort").length);
		expect([world.clock.pending(), ...listeners]).toEqual([0, 0, 0, 0]);
		const next = put(world, S);
		expect(sent(world)).toBe(2);
		await finish(world, next);
	});

	it("a call that has left can be collected while the exchange still runs", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const hold = world.exchange.hold(S);
		/** A call of its own, asked and aborted: only a weak reference to it is left. */
		function left() {
			const { controller, call } = caller(world);
			const asked = put(world, S, { call });
			return { controller, promise: asked.promise, call: new WeakRef(call) };
		}
		// The one that began the exchange, and one that joined it.
		const gone = [left(), left()];
		const stays = put(world, S);
		for (const each of gone) each.controller.abort();
		await Promise.all(gone.map((each) => each.promise));
		await setImmediate();
		gc();
		expect([gone.map((each) => each.call.deref()), world.exchange.running()]).toEqual([[undefined, undefined], 1]);
		hold.release();
		await finish(world, stays);
		expect(kindOf(stays)).toBe("answer");
	});
});

const SEEDS = 300;
const QUESTIONS = 5;

/**
 * One random run: up to 30 calls on 5 questions, each to a forwarder of its own, so that a call's wait is its setting and nothing
 * learnt in between changes it. All times are chosen so that no two things happen in the same millisecond, but a wait that ends when
 * the exchange it joined does.
 */
function scene(seed) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	const questions = Array.from({ length: QUESTIONS }, (_, i) => ({
		to: server(`10.0.10.${i + 1}`, { origin: `route#q${i}`, route: "forward" }),
		name: `q${i}.example.com.`,
		kind: pick(["answer", "refused", "timeout"]),
		delay: 20 * random.int(100) + 5
	}));
	const calls = Array.from({ length: 2 + random.int(29) }, () => {
		const start = 20 * random.int(60);
		return {
			question: random.int(QUESTIONS),
			start,
			full: pick([510, 1010, 1510]),
			left: pick([310, 710, 1210, 5010]),
			abort: random.int(4) === 0 ? start + 20 * random.int(60) + 3 : Infinity
		};
	});
	return { questions, calls };
}

/** What has to come of a scene: each call's end and when, and the fewest exchanges the key allows. */
function expected({ questions, calls }) {
	const running = new Map();
	const ends = [];
	let exchanges = 0;
	const order = calls.map((call, i) => i).sort((a, b) => calls[a].start - calls[b].start || a - b);
	for (const i of order) {
		const call = calls[i];
		const { kind, delay } = questions[call.question];
		const time = Math.min(call.full, call.left);
		let exchange = running.get(call.question);
		// One that every user has left is over.
		if (exchange === undefined || call.start >= exchange.used) {
			const answered = kind !== "timeout" && delay <= time;
			exchange = { answered, end: call.start + (answered ? delay : time), used: 0 };
			running.set(call.question, exchange);
			exchanges++;
		}
		const at = Math.min(exchange.end, call.start + time, call.abort);
		exchange.used = Math.max(exchange.used, at);
		const cut = time < call.full || (at === exchange.end && exchange.end - call.start < time);
		const timeout = cut ? "timeout, cut short" : "timeout";
		const got = at === call.abort ? "aborted" : at === exchange.end && exchange.answered ? kind : timeout;
		ends[i] = { got, at };
	}
	return { ends, exchanges };
}

/** Run a scene and say what broke, and what happened. */
async function play(seed, options) {
	const made = scene(seed);
	const world = createWorld(options);
	for (const { to, kind, delay } of made.questions) {
		serve(world, to, (query) => (kind === "answer" ? answer(query) : reply(query, { rcode: 5 })));
		if (kind === "timeout") world.exchange.silent(to);
		else world.exchange.delay(to, delay);
	}
	const base = world.clock.now();
	const ends = [];
	made.calls.forEach((each, i) => {
		const { to, name } = made.questions[each.question];
		const controller = new AbortController();
		world.clock.timers.set(() => {
			const call = world.call({ timeout: each.full, deadline: base + each.start + each.left, signal: controller.signal });
			const asked = put(world, to, { call, name });
			asked.promise.then(() => {
				const { value, error } = asked.done;
				const timeout = value?.clipped ? "timeout, cut short" : "timeout";
				const got = error?.aborted ? "aborted" : value?.next === "timeout" ? timeout : kindOf(asked);
				ends[i] = { got, at: world.clock.now() - base };
			});
		}, each.start);
		if (each.abort !== Infinity) world.clock.timers.set(() => controller.abort(), each.abort);
	});
	await run(world, 100_000);

	const want = expected(made);
	const broken = [];
	const fail = (what) => broken.push(`seed ${seed}: ${what}`);
	want.ends.forEach((end, i) => {
		const got = ends[i];
		if (got?.got !== end.got || got.at !== end.at) fail(`call ${i} ${JSON.stringify(got)}, expected ${JSON.stringify(end)}`);
	});
	if (sent(world) !== want.exchanges) fail(`${sent(world)} exchanges, expected ${want.exchanges}`);
	if (world.clock.pending() !== 0 || world.exchange.running() !== 0 || world.servers.status().running.total !== 0) fail("something is left");
	const seen = {
		calls: made.calls.length,
		joined: made.calls.length - sent(world),
		aborted: want.ends.filter((end) => end.got === "aborted").length,
		cut: want.ends.filter((end) => end.got === "timeout, cut short").length
	};
	return { broken, seen, made };
}

describe("random calls", () => {
	it("300 seeds: each call gets what the key allows, when it allows, with the fewest exchanges", async () => {
		const total = { calls: 0, joined: 0, aborted: 0, cut: 0 };
		const scenes = new Set();
		const broken = [];
		for (let seed = 1; seed <= SEEDS && broken.length === 0; seed++) {
			const out = await play(seed);
			broken.push(...out.broken);
			scenes.add(JSON.stringify(out.made));
			for (const key of Object.keys(total)) total[key] += out.seen[key];
		}
		console.log(`random calls, seeds 1 to ${SEEDS}: ${scenes.size} different, ${JSON.stringify(total)}`);
		expect(broken.slice(0, 5)).toEqual([]);
		expect(scenes.size).toBe(SEEDS);
		expect(Object.values(total).every((value) => value > 100)).toBe(true);
	});

	it("finds a built-in fault: with a joined call's own wait ten times too long", async () => {
		const clockOfAsk = (clock) => ({ now: clock.now, timers: { set: (fn, ms) => clock.timers.set(fn, ms * 10), clear: clock.timers.clear } });
		const broken = [];
		for (let seed = 1; seed <= 20 && broken.length === 0; seed++) broken.push(...(await play(seed, { clockOfAsk })).broken);
		console.log(`random calls with the fault: ${broken[0]}`);
		expect(broken.length).toBeGreaterThan(0);
	});
});
