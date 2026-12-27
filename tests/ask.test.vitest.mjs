/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/ask.test.vitest.mjs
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
 * @fileoverview src/lib/ask.mjs: one question to one server and to the servers of a cut. The design's rows carry their numbers, the
 * rules of the slice theirs.
 */

import { getEventListeners } from "node:events";
import { afterEach, describe, expect, it } from "vitest";
import {
	answer,
	asked,
	checkQuestions,
	createWorld,
	decode,
	entriesOf,
	held,
	nameOf,
	rcodes,
	record,
	reply,
	serve,
	server,
	settle,
	transports,
	types
} from "./helpers/asking.mjs";
import { wire } from "./helpers/codec.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createAsk } from "../src/lib/ask.mjs";

afterEach(checkQuestions);

const S = server("198.51.100.1");
const T = server("198.51.100.2");
const U = server("198.51.100.3");
const NAME = "somewhere.example.com.";
const question = (to, extra = {}) => ({ name: NAME, type: types.A, server: to, cut: "example.com.", ...extra });
const cutOf = (list, extra = {}) => ({ name: NAME, type: types.A, list, cut: "example.com.", ...extra });

/** One question to one server, run to its end. */
const one = (world, call, to, extra) => settle(world, world.ask.one(call, question(to, extra)));
const cut = (world, call, list, extra) => settle(world, world.ask.cut(call, cutOf(list, extra)));
/** Silent to anything with a capital letter. */
const lowerOnly = (query) => (nameOf(query) === NAME ? answer(query) : null);
const silent = () => null;
const rcodeReply = (rcode) => (query) => reply(query, { rcode });
const signature = record("example.com.", types.RRSIG, {
	typeCovered: types.SOA,
	algorithm: 13,
	labels: 2,
	originalTtl: 300,
	expiration: 1_800_000_000,
	inception: 1_780_000_000,
	keyTag: 1,
	signerName: "example.com.",
	signature: new Uint8Array(64)
});

describe("the design's rows", () => {
	it("W9: asks over TCP after TC and takes nothing of the cut reply's records", async () => {
		const world = createWorld();
		const short = (query) => answer(query, { tc: true, answers: [record(nameOf(query), types.A, { address: "203.0.113.1" })] });
		serve(world, S, short, answer);
		const out = await one(world, world.call(), S);
		expect(transports(world)).toEqual(["udp", "tcp"]);
		expect(out.value?.reply?.transport).toBe("tcp");
		expect(out.value?.reply?.message.answers.map((each) => each.data.address)).toEqual(["203.0.113.80"]);
	});

	it("W9: goes to the next server when TCP stays silent, and doesn't count that towards down", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { tc: true }), silent);
		serve(world, T, answer);
		world.random.next(0);
		const out = await cut(world, world.call({ deadline: world.clock.now() + 1_000 }), [S, T]);
		expect(out.value?.server).toBe(T);
		expect(held(world, S).names).toEqual([]);
	});

	it("W10: asks once without EDNS after FORMERR, and remembers it for an hour", async () => {
		const world = createWorld();
		serve(world, S, (query) => (decode(query).edns === null ? answer(query) : reply(query, { rcode: rcodes.FORMERR })));
		await one(world, world.call(), S);
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.kind).toBe("answer");
		expect(world.exchange.calls.map((call) => decode(call.data).edns !== null)).toEqual([true, false, false]);
	});

	it("W10: doesn't remember a FORMERR without the question", async () => {
		const world = createWorld();
		serve(world, S, (query) => (decode(query).edns === null ? answer(query) : reply(query, { rcode: rcodes.FORMERR, bare: true })));
		await one(world, world.call(), S);
		await one(world, world.call(), S);
		expect(world.exchange.calls.map((call) => decode(call.data).edns !== null)).toEqual([true, false, true, false]);
		expect(entriesOf(world, "lame")).toEqual([]);
	});

	it("W10: never drops EDNS after silence", async () => {
		const world = createWorld();
		serve(world, S, (query) => (decode(query).edns === null ? answer(query) : null));
		const out = await cut(world, world.call(), [S]);
		expect(out.error?.code).toBe("timeout");
		expect(world.exchange.calls.map((call) => decode(call.data).edns !== null)).toEqual([true, true, true]);
	});

	it("W11: asks a server that changes the case over TCP, and then leaves the case alone", async () => {
		const world = createWorld();
		serve(world, S, (query) => answer(query, { lower: true }), answer);
		await one(world, world.call(), S);
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.transport).toBe("udp");
		expect(transports(world)).toEqual(["udp", "tcp", "udp"]);
		expect(nameOf(world.exchange.calls[2].data)).toBe(NAME);
	});

	it("W11: asks a server that drops mixed case once in lower case, and then leaves the case alone", async () => {
		const world = createWorld();
		serve(world, S, lowerOnly);
		const out = await cut(world, world.call(), [S]);
		expect(out.value?.server).toBe(S);
		expect(world.exchange.calls.map((call) => nameOf(call.data) === NAME)).toEqual([false, true]);
		await cut(world, world.call(), [S]);
		expect(world.exchange.calls.map((call) => nameOf(call.data) === NAME)).toEqual([false, true, true]);
	});

	it("W11: asks in lower case before it believes an unsigned NXDOMAIN", async () => {
		const world = createWorld();
		serve(world, S, (query) => (nameOf(query) === NAME ? answer(query) : reply(query, { rcode: rcodes.NXDOMAIN })));
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.rcode).toBe(rcodes.NOERROR);
		expect(world.exchange.calls.map((call) => nameOf(call.data) === NAME)).toEqual([false, true]);
		expect(held(world, S).case).toBeGreaterThan(world.clock.now());
	});

	it("rule 8: believes the second NXDOMAIN, a signed one at once, and one from a server that answered a mixed question", async () => {
		const world = createWorld();
		serve(world, S, rcodeReply(rcodes.NXDOMAIN));
		const twice = await one(world, world.call(), S);
		expect([twice.value?.reply?.kind, world.exchange.calls.length]).toEqual(["negative", 2]);
		expect(held(world, S).case).toBeUndefined();

		serve(world, T, (query) => reply(query, { rcode: rcodes.NXDOMAIN, authorities: [signature] }));
		await one(world, world.call(), T);
		expect(world.exchange.calls.length).toBe(3);

		serve(world, U, answer);
		await one(world, world.call(), U);
		serve(world, U, rcodeReply(rcodes.NXDOMAIN));
		await one(world, world.call(), U);
		expect(world.exchange.calls.length).toBe(5);
	});

	it("W12: doesn't use a reply after 4 forged packets, and asks over TCP", async () => {
		for (const [count, expected] of [
			[3, ["udp"]],
			[4, ["udp", "tcp"]]
		]) {
			const world = createWorld();
			const forged = (query) => {
				const packet = answer(query);
				packet[0] ^= 0xff;
				return packet;
			};
			for (let i = 0; i < count; i++) world.exchange.forge(S, forged);
			serve(world, S, answer);
			const out = await one(world, world.call(), S);
			expect(out.value?.reply?.kind).toBe("answer");
			expect(transports(world), `${count} forged`).toEqual(expected);
			expect(world.servers.notes(world.call(), S).mix).toBe(true);
		}
	});

	it("rule 3: notes nothing about the case after silence with packets that are not about it", async () => {
		const world = createWorld();
		world.exchange.forge(S, (query) => {
			const packet = answer(query);
			packet[1] ^= 0xff;
			return packet;
		});
		serve(world, S, silent, answer);
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.transport).toBe("tcp");
		expect(world.servers.notes(world.call(), S).mix).toBe(true);
	});

	it("rule 4: notes nothing when more than 3 packets changed the case", async () => {
		const world = createWorld();
		for (let i = 0; i < 4; i++) world.exchange.forge(S, (query) => answer(query, { lower: true }));
		serve(world, S, silent, answer);
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.transport).toBe("tcp");
		expect(world.servers.notes(world.call(), S).mix).toBe(true);
	});

	it("repeats once without EDNS after a forged FORMERR without a question, and notes nothing", async () => {
		const world = createWorld();
		world.exchange.forge(S, (query) => reply(query, { rcode: rcodes.FORMERR, bare: true }));
		serve(world, S, answer);
		const out = await one(world, world.call(), S);
		expect(out.value?.reply?.kind).toBe("answer");
		expect(world.exchange.calls.map((call) => decode(call.data).edns !== null)).toEqual([true, false]);
		expect(world.servers.notes(world.call(), S).edns).toBe(true);
		expect([...entriesOf(world, "lame"), ...entriesOf(world, "failed")]).toEqual([]);
	});

	it("W13: puts a server last after three unanswered names, and tries it once after 60 s", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, answer);
		for (const name of ["a.example.com.", "b.example.com.", "c.example.com."]) await one(world, world.call(), S, { name });
		world.random.next(0);
		await cut(world, world.call(), [S, T]);
		expect(asked(world).slice(3)).toEqual([T.address]);
		world.clock.advance(60_000);
		world.random.next(0);
		const first = world.ask.cut(world.call(), cutOf([S, T]));
		world.random.next(0);
		const second = world.ask.cut(world.call(), cutOf([S, T]));
		await settle(world, Promise.all([first, second]));
		expect(asked(world).slice(4).filter((address) => address === S.address)).toHaveLength(1);
	});

	it("W14b: asks com. at once after 20 minutes without a network, when the root answers again", async () => {
		const world = createWorld();
		const root = () => settle(world, world.ask.cut(world.call(), { name: ".", type: types.A, list: [S], cut: "." }));
		const com = (name = "com.") => settle(world, world.ask.cut(world.call(), { name, type: types.A, list: [T], cut: "com." }));
		serve(world, S, answer);
		serve(world, T, answer);
		await root();
		world.exchange.silent(S);
		world.exchange.silent(T);
		world.clock.advance(20 * 60_000);
		await com();
		await com("example.com.");
		const count = world.exchange.calls.length;
		expect([(await com("other.com.")).error?.code, world.exchange.calls.length]).toEqual(["timeout", count]);
		world.exchange.fail(S, null);
		world.exchange.fail(T, null);
		await root();
		const out = await com();
		expect(out.value?.server).toBe(T);
	});

	it("W16: sends RD to forwarders only, CD only there with checking, DO with checking and never a client subnet", async () => {
		const world = createWorld();
		const forwarder = server("10.0.10.1", { origin: "route#f", route: "forward" });
		const stub = server("10.0.10.2", { origin: "route#s", route: "stub" });
		for (const to of [S, forwarder, stub]) serve(world, to, answer);
		for (const checking of [false, true]) for (const to of [S, forwarder, stub]) await one(world, world.call({ checking }), to);
		const flags = world.exchange.calls.map((call) => {
			const message = decode(call.data);
			return [message.flags.rd, message.flags.cd, message.edns.dnssecOk, message.edns.udpSize];
		});
		expect(flags).toEqual([
			[false, false, false, 1232],
			[true, false, false, 1232],
			[false, false, false, 1232],
			[false, false, true, 1232],
			[true, true, true, 1232],
			[false, false, true, 1232]
		]);
	});

	it("W17: asks IPv4 first and loses no time when IPv6 is announced and dead", async () => {
		const world = createWorld({ probe: (family) => Promise.resolve(family === 4) });
		world.servers.families.addresses(["203.0.113.1", "2001:db8::9"]);
		await world.clock.run(0);
		const six = server("2001:db8::1");
		serve(world, S, answer);
		world.exchange.silent(six);
		const before = world.clock.now();
		const out = await cut(world, world.call(), [six, S]);
		expect(out.value?.server).toBe(S);
		expect([asked(world), world.clock.now() - before]).toEqual([[S.address], 0]);
	});

	it("W18: keeps the health of two ports of one address apart", async () => {
		const world = createWorld();
		const a = server("10.0.10.53", { origin: "route#s", route: "stub" });
		const b = server("10.0.10.53", { origin: "route#s", route: "stub", port: 5353 });
		serve(world, a, silent);
		serve(world, b, answer);
		await one(world, world.call(), b);
		expect([held(world, b)?.srtt, held(world, a)]).toEqual([0, null]);
		// A draw for one of the slower ones: the port that was never measured. A stub server is never down.
		for (let i = 0; i < 3; i++) await one(world, world.call(), a);
		world.random.next(0);
		const out = await cut(world, world.call(), [a, b]);
		expect(out.value?.server).toBe(b);
		expect(world.exchange.calls.slice(4).map((call) => call.to.port)).toEqual([53, 5353]);
	});

	it("W18: sends a question with DO and one without as exchanges of their own", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const both = [world.ask.one(world.call({ checking: true }), question(S)), world.ask.one(world.call(), question(S))];
		await settle(world, Promise.all(both));
		expect(world.exchange.calls.map((call) => decode(call.data).edns.dnssecOk)).toEqual([true, false]);
	});

	it("C11: says busy to the 1,501st exchange", async () => {
		const world = createWorld();
		const calls = [];
		for (let address = 1; address <= 30; address++) {
			const to = server(`198.51.100.${address}`);
			serve(world, to, silent);
			for (let i = 0; i < 50; i++) calls.push(world.ask.one(world.call(), question(to, { name: `n${i}.example.com.` })));
		}
		const more = server("198.51.100.31");
		serve(world, more, answer);
		expect(world.exchange.running()).toBe(1_500);
		const over = world.ask.one(world.call(), question(more));
		const overCut = world.ask.cut(world.call(), cutOf([more]));
		overCut.catch(() => {});
		await settle(world, Promise.all(calls));
		expect((await settle(world, over)).value).toEqual({ next: "limit" });
		expect((await settle(world, overCut)).error?.code).toBe("busy");
		expect(entriesOf(world, "failed")).toEqual([]);
		expect(world.servers.status().running.total).toBe(0);
	});
});

describe("the question", () => {
	/** The octets of the question's name as sent to a server that stays silent. */
	async function sent(to, name, extra, call = {}) {
		const world = createWorld({ check: false });
		world.exchange.silent(to);
		world.exchange.fail(to, "unreachable");
		world.random.next(7, ...Array(20).fill(1));
		await settle(world, world.ask.one(world.call(call), { name, type: types.A, server: to, cut: ".", ...extra }));
		const data = world.exchange.calls[0]?.data ?? new Uint8Array(0);
		return String.fromCharCode(...data.subarray(12, 12 + name.length + 1));
	}

	it("rule 1: mixes the letters in the question and nothing else", async () => {
		const own = server("10.0.10.1", { origin: "route#f", route: "forward" });
		expect(await sent(S, "ab.c1-d.", {})).toBe("\x02AB\x04C1-D\x00");
		expect(await sent(own, "Ab.c1-d.", {})).toBe("\x02Ab\x04c1-d\x00");
		expect(await sent(S, "Ab.c1-d.", { lower: true })).toBe("\x02ab\x04c1-d\x00");
		expect(await sent(S, "Ab.c1-d.", { transport: "tcp" })).toBe("\x02Ab\x04c1-d\x00");
		expect(await sent(S, "12.3-4.", {})).toBe("\x0212\x033-4\x00");
	});

	it("starts over TCP when told to, and takes only the two sizes", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const out = await one(world, world.call(), S, { transport: "tcp" });
		expect([out.value?.reply?.transport, transports(world)]).toEqual(["tcp", ["tcp"]]);
		await one(world, world.call(), S, { size: 1452 });
		expect(decode(world.exchange.calls[1].data).edns.udpSize).toBe(1452);
		const bad = await one(world, world.call(), S, { size: 4096 });
		expect(bad.error).toBeInstanceOf(TypeError);
		expect(world.exchange.calls.length).toBe(2);
	});

	it("can't be made without may, an exchange or servers", () => {
		const { exchange, clock, random, servers } = createWorld();
		const may = () => true;
		expect(() => createAsk({ exchange, clock, random, servers })).toThrow(TypeError);
		expect(() => createAsk({ clock, random, servers, may })).toThrow(TypeError);
		expect(() => createAsk({ exchange, clock, random, may })).toThrow(TypeError);
	});

	it("rule 15: takes the entry by the route and the port", async () => {
		const world = createWorld();
		const stub = { origin: "route#s", route: "stub" };
		const list = [S, server("10.0.10.1", stub), server("10.0.10.1", { ...stub, port: 5353 })];
		for (const to of list) {
			serve(world, to, answer);
			await one(world, world.call(), to);
		}
		expect(world.exchange.calls.map((call) => call.entry)).toEqual(["recursion", "forward", "forward.any"]);
	});
});

describe("reading the reply", () => {
	it("rule 6: takes a TCP reply in any case of letters, and no other question or id", async () => {
		const world = createWorld();
		serve(world, S, silent, (query) => answer(query, { lower: true }));
		const lower = await settle(world, world.ask.one(world.call(), question(S, { name: "UPPER.example.com.", transport: "tcp" })));
		expect(lower.value?.reply?.kind).toBe("answer");
		const other = (query) => {
			const packet = answer(query);
			packet[0] ^= 0xff;
			return packet;
		};
		serve(world, T, silent, other);
		expect((await one(world, world.call(), T, { transport: "tcp" })).value).toEqual({ next: "bad" });
	});

	it("W11b: takes a reply that differs in case only wherever it didn't mix the letters", async () => {
		const changed = (query) => {
			const data = answer(query);
			data[13] ^= 0x20;
			return data;
		};
		const asked = { name: "NS1.Example.net." };
		for (const [way, to, extra] of [
			["forwarder", server("10.0.10.1", { origin: "route#f", route: "forward" }), asked],
			["stub server", server("10.0.10.2", { origin: "route#s", route: "stub" }), asked],
			["lower case", S, { ...asked, lower: true }]
		]) {
			const world = createWorld();
			serve(world, to, changed);
			const out = await one(world, world.call(), to, extra);
			expect([out.value?.reply?.transport, world.exchange.calls.length], way).toEqual(["udp", 1]);
		}
	});

	it("rule 7: takes a referral downwards, and calls one to the cut, above it or aside lame", async () => {
		const referral = (owner) => (query) =>
			reply(query, { aa: false, authorities: [record(owner, types.NS, { target: "ns1.example.com." })] });
		const results = [];
		for (const owner of ["example.com.", "somewhere.example.com.", "com.", ".", "other.com."]) {
			const world = createWorld();
			serve(world, S, referral(owner));
			const out = await settle(world, world.ask.one(world.call(), { ...question(S), cut: "com." }));
			results.push(out.value?.reply?.kind ?? out.value.next);
		}
		expect(results).toEqual(["referral", "referral", "lame", "lame", "lame"]);
	});

	it("uses a route's reply without AA, and calls a public one lame", async () => {
		const world = createWorld();
		const plain = (query) => answer(query, { aa: false });
		const forwarder = server("10.0.10.1", { origin: "route#f", route: "forward" });
		const stub = server("10.0.10.2", { origin: "route#s", route: "stub" });
		const results = [];
		for (const to of [S, forwarder, stub]) {
			serve(world, to, plain);
			const out = await one(world, world.call(), to);
			results.push(out.value?.reply?.kind ?? out.value.next);
		}
		expect(results).toEqual(["lame", "answer", "answer"]);
	});
});

describe("a cut", () => {
	it("rule 9: asks two servers in lower case before the cut fails, the one that refused first", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, rcodeReply(rcodes.REFUSED));
		serve(world, U, silent);
		world.random.next(0);
		await cut(world, world.call(), [S, T, U]);
		const lower = world.exchange.calls.filter((call) => nameOf(call.data) === NAME).map((call) => call.to.address);
		expect(lower).toHaveLength(2);
		expect(lower[0]).toBe(T.address);
	});

	it("rule 9: forgets that a server was lame when the lower-case question works", async () => {
		const world = createWorld();
		serve(world, S, (query) => (nameOf(query) === NAME ? answer(query) : reply(query, { rcode: rcodes.REFUSED })));
		const out = await cut(world, world.call(), [S]);
		expect(out.value?.server).toBe(S);
		expect(entriesOf(world, "lame")).toEqual([]);
		expect(held(world, S).case).toBeGreaterThan(world.clock.now());
	});

	it("rule 10: fails at once while the cut rests", async () => {
		const world = createWorld();
		serve(world, S, silent);
		await cut(world, world.call(), [S], { name: "a.example.com." });
		await cut(world, world.call(), [S], { name: "b.example.com." });
		const count = world.exchange.calls.length;
		serve(world, T, answer);
		expect((await cut(world, world.call(), [T])).error?.code).toBe("timeout");
		expect(world.exchange.calls.length).toBe(count);
		world.clock.advance(5_000);
		expect((await cut(world, world.call(), [T])).value?.server).toBe(T);
	});

	it("rule 11: asks a lame server last, and asks it when nobody else is left", async () => {
		const world = createWorld();
		serve(world, S, rcodeReply(rcodes.SERVFAIL));
		serve(world, T, answer);
		world.random.next(0);
		await cut(world, world.call(), [S, T]);
		world.random.next(0);
		await cut(world, world.call(), [S, T]);
		expect(asked(world)).toEqual([S.address, T.address, T.address]);
		const alone = await cut(world, world.call(), [S]);
		expect([alone.error?.code, world.exchange.calls.length]).toEqual(["failed", 4]);
	});

	it("rule 20: rejects with the code that says what happened", async () => {
		const code = async (prepare, may) => {
			const world = createWorld({ may });
			prepare(world);
			const out = await cut(world, world.call(), [S, T]);
			return [out.error?.code, entriesOf(world, "failed").length];
		};
		const fill = (world) => {
			for (let i = 0; i < 50; i++) world.servers.place(S);
		};
		expect(await code((world) => [fill(world), world.exchange.silent(T)])).toEqual(["busy", 0]);
		expect(await code((world) => [world.exchange.silent(S), world.exchange.refuse(T)])).toEqual(["timeout", 1]);
		expect(await code((world) => [world.exchange.refuse(S), world.exchange.refuse(T)])).toEqual(["unreachable", 0]);
		expect(await code(() => {}, () => false)).toEqual(["address", 0]);
		expect(await code((world) => [serve(world, S, rcodeReply(rcodes.SERVFAIL)), world.exchange.refuse(T)])).toEqual(["failed", 0]);
	});

	it("rule 2 of the store: notes no failed cut when its servers are of two origins", async () => {
		const world = createWorld();
		const own = server("10.0.10.1", { origin: "route#s" });
		world.exchange.silent(S);
		world.exchange.silent(own);
		await cut(world, world.call(), [S, own]);
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("asks a silent server of origin none last for the rest of the call", async () => {
		const world = createWorld();
		const a = server("10.0.10.1", { origin: "none" });
		const b = server("10.0.10.2", { origin: "none" });
		serve(world, a, silent);
		serve(world, b, answer);
		const call = world.call();
		world.random.next(0);
		await cut(world, call, [a, b]);
		world.random.next(0);
		await cut(world, call, [a, b], { name: "other.example.com." });
		expect(asked(world)).toEqual([a.address, b.address, b.address]);
		expect(world.store.entries()).toEqual([]);
	});

	it("asks the same question three times over one transport and no fourth time", async () => {
		const world = createWorld();
		world.exchange.refuse(S);
		const call = world.call();
		const results = [];
		for (const name of [NAME, NAME, NAME.toUpperCase(), NAME]) {
			results.push((await settle(world, world.ask.one(call, question(S, { name })))).value.next);
		}
		expect(results).toEqual(["unreachable", "unreachable", "unreachable", "repeats"]);
		expect(world.exchange.calls.length).toBe(3);
	});

	it("allows 80 exchanges in a call and no 81st", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const call = world.call();
		const codes = [];
		for (let i = 1; i <= 81; i++) {
			const out = await settle(world, world.ask.one(call, question(S, { name: `n${i}.example.com.` })));
			codes.push(out.error?.code ?? "reply");
		}
		expect([codes.slice(0, 80).every((code) => code === "reply"), codes[80], world.exchange.calls.length]).toEqual([true, "limit", 80]);
	});

	it("rule 16: starts nothing with less than 50 ms left, and waits no longer than what is left", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const short = await one(world, world.call({ deadline: world.clock.now() + 49 }), S);
		expect([short.error?.code, world.exchange.calls.length]).toEqual(["timeout", 0]);
		await one(world, world.call({ deadline: world.clock.now() + 50 }), S);
		await one(world, world.call({ deadline: world.clock.now() + 300 }), S);
		expect(world.exchange.calls.map((call) => call.timeout)).toEqual([50, 300]);
	});
});

describe("errors of the exchange", () => {
	it("rule 13: goes on after unreachable and limit, and never counts unreachable towards down", async () => {
		const world = createWorld();
		world.exchange.refuse(S);
		world.exchange.fail(T, "limit");
		serve(world, U, answer);
		for (let i = 0; i < 3; i++) await one(world, world.call(), S);
		expect((await one(world, world.call(), T)).value).toEqual({ next: "limit" });
		expect([held(world, S), held(world, T)]).toEqual([null, null]);
		expect((await cut(world, world.call(), [S, T, U])).value?.server).toBe(U);
	});

	it("rule 13: rejects read-only with where, aborted as a timeout, and denied as failed and counted", async () => {
		const run = async (code) => {
			const world = createWorld();
			world.exchange.fail(S, code);
			const out = await one(world, world.call(), S);
			return [out.error?.code, out.error?.to?.transport, world.servers.status().fault, held(world, S)];
		};
		expect(await run("read-only")).toEqual(["read-only", "udp", 0, null]);
		expect(await run("aborted")).toEqual(["timeout", undefined, 0, null]);
		expect(await run("denied")).toEqual(["failed", undefined, 1, null]);
	});

	it("rule 13: takes a code it doesn't know as a fault of this host", async () => {
		const world = createWorld();
		const odd = () => Promise.reject(Object.assign(new Error("odd"), { code: "odd" }));
		const ask = createAsk({
			exchange: { udp: odd, tcp: odd },
			clock: world.clock,
			random: world.random,
			servers: world.servers,
			may: () => true
		});
		const out = await settle(world, ask.one(ask.begin({ lan: true }), question(S)));
		expect([out.error?.code, world.servers.status().fault]).toEqual(["failed", 1]);
		expect(world.servers.status().running.total).toBe(0);
	});

	it("rule 13: goes to the next server when one closes over TCP, and notes nothing", async () => {
		const world = createWorld();
		serve(world, S, (query) => {
			world.exchange.fail(S, "closed");
			return reply(query, { tc: true });
		});
		serve(world, T, answer);
		world.random.next(0);
		const out = await cut(world, world.call(), [S, T]);
		expect(out.error).toBeUndefined();
		expect(out.value?.server).toBe(T);
		expect(held(world, S).names).toEqual([]);
		expect([...entriesOf(world, "lame"), ...entriesOf(world, "failed")]).toEqual([]);
		expect(world.servers.status().fault).toBe(0);
	});
});

describe("short names", () => {
	it("rule 18: counts nothing against a server, and keeps its time", async () => {
		const world = createWorld();
		serve(world, S, silent);
		for (let i = 0; i < 3; i++) await one(world, world.call(), S, { short: true });
		expect(held(world, S)).toBeNull();
		serve(world, T, rcodeReply(rcodes.SERVFAIL));
		const failed = await cut(world, world.call(), [T], { short: true });
		expect(failed.error?.code).toBe("failed");
		expect([...entriesOf(world, "lame"), ...entriesOf(world, "failed")]).toEqual([]);
		serve(world, U, answer);
		await one(world, world.call(), U, { short: true });
		expect(held(world, U).srtt).toBeDefined();
	});
});

describe("names and replies", () => {
	it("rule 1: sends a capitalised name in lower case to a server noted as not keeping case", async () => {
		const names = [];
		const world = createWorld({ may: (asking) => names.push(asking.name) > 0 });
		const capitals = "Somewhere.Example.com.";
		serve(world, S, (query) => (nameOf(query) === NAME ? answer(query) : null));
		await cut(world, world.call(), [S], { name: capitals });
		expect(names).toEqual([capitals, NAME]);
		const out = await cut(world, world.call(), [S], { name: capitals });
		expect(out.value?.server).toBe(S);
		expect(names).toEqual([capitals, NAME, NAME]);
		expect(nameOf(world.exchange.calls[2].data)).toBe(NAME);
	});

	it("takes any record of the name as an answer to ANY", async () => {
		const world = createWorld();
		serve(world, S, answer);
		const out = await one(world, world.call(), S, { type: types.ANY });
		expect(out.value?.reply?.kind).toBe("answer");
	});

	it("W10: asks once without EDNS after NOTIMP and after BADVERS", async () => {
		for (const rcode of [rcodes.NOTIMP, rcodes.BADVERS]) {
			const world = createWorld();
			serve(world, S, (query) => (decode(query).edns === null ? answer(query) : reply(query, { rcode })));
			const out = await one(world, world.call(), S);
			expect(out.value?.reply?.kind, `rcode ${rcode}`).toBe("answer");
			expect(world.exchange.calls.map((call) => decode(call.data).edns !== null)).toEqual([true, false]);
		}
	});
});

describe("what counts for a family", () => {
	const six = [1, 2, 3, 4, 5].map((n) => server(`2001:db8::${n}`));

	it("rule 19: takes a reply as the family working, and silence or unreachable from five servers as resting", async () => {
		for (const way of ["silent", "unreachable"]) {
			const world = createWorld({ probe: () => Promise.resolve(false) });
			serve(world, S, answer);
			await one(world, world.call(), S);
			expect(world.servers.families.state()[4], way).toBe("works");
			for (const to of six) {
				if (way === "silent") serve(world, to, silent);
				else world.exchange.refuse(to);
				await one(world, world.call(), to);
			}
			await world.clock.run(0);
			expect(world.servers.families.state()[6], way).toBe("rests");
		}
	});

	it("rule 18: counts a short name for no family, and calls nobody lame for its reply", async () => {
		const world = createWorld({ probe: () => Promise.resolve(false) });
		serve(world, S, answer);
		await one(world, world.call(), S, { short: true });
		expect(world.servers.families.state()[4]).toBe("unknown");
		await one(world, world.call(), S);
		for (const to of six) {
			serve(world, to, silent);
			await one(world, world.call(), to, { short: true });
		}
		expect(world.servers.families.state()[6]).toBe("unknown");
		serve(world, T, (query) => answer(query, { aa: false }));
		expect((await one(world, world.call(), T, { short: true })).value).toEqual({ next: "lame" });
		expect(entriesOf(world, "lame")).toEqual([]);
	});
});

describe("a wait cut short by the end of the call", () => {
	/** The server answers after 150 ms, the call has `time` left. */
	const slow = (time) => {
		const world = createWorld();
		serve(world, S, answer);
		world.exchange.delay(S, 150);
		return { world, short: () => cut(world, world.call({ deadline: world.clock.now() + time }), [S]) };
	};

	it("notes nothing, and the next call with full time asks at once and gets the answer", async () => {
		const { world, short } = slow(60);
		expect((await short()).error?.code).toBe("timeout");
		expect([held(world, S), entriesOf(world, "failed")]).toEqual([null, []]);
		expect((await cut(world, world.call(), [S])).value?.server).toBe(S);
		expect(world.exchange.calls.length).toBe(2);
	});

	it("puts no server down and fails no cut after three such calls", async () => {
		const { world, short } = slow(60);
		const codes = [];
		for (let i = 0; i < 3; i++) codes.push((await short()).error?.code);
		expect(codes).toEqual(["timeout", "timeout", "timeout"]);
		expect([held(world, S), entriesOf(world, "failed")]).toEqual([null, []]);
		expect((await cut(world, world.call({ lan: false }), [S])).value?.server).toBe(S);
		expect((await cut(world, world.call(), [S])).value?.server).toBe(S);
	});

	it("notes nothing about a server it has no time to ask, and fails no cut", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, answer);
		world.random.next(0);
		const out = await cut(world, world.call({ deadline: world.clock.now() + 820 }), [S, T]);
		expect([out.error?.code, asked(world)]).toEqual(["timeout", [S.address]]);
		expect([held(world, S).names.length, held(world, T)]).toEqual([1, null]);
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("notes a silence after the full wait as before, though the call ends right after", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const out = await cut(world, world.call({ deadline: world.clock.now() + 810 }), [S]);
		expect([out.error?.code, world.exchange.calls.map((call) => call.timeout)]).toEqual(["timeout", [800]]);
		expect([held(world, S)?.names.length, entriesOf(world, "failed").length]).toEqual([1, 1]);
	});

	it("fails no cut when the wait over TCP was cut short", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { tc: true }), silent);
		const call = world.call({ deadline: world.clock.now() + 150 });
		const out = await cut(world, call, [S]);
		expect([out.error?.code, transports(world)]).toEqual(["timeout", ["udp", "tcp"]]);
		expect([entriesOf(world, "failed"), call.silent.size]).toEqual([[], 0]);
	});

	it("takes no trial of a down server for a wait that is cut short", async () => {
		const world = createWorld();
		for (const name of ["a", "b", "c"]) world.servers.silent(world.call(), S, name);
		world.clock.advance(60_000);
		serve(world, S, silent);
		const before = held(world, S);
		await one(world, world.call({ deadline: world.clock.now() + 60 }), S);
		expect(held(world, S)).toEqual(before);
	});
});

describe("letting go", () => {
	const left = (world, signal) => [world.servers.status().running.total, world.clock.pending(), getEventListeners(signal, "abort").length];

	it("rule 17: holds nothing after any way a call ends", async () => {
		const ways = {
			answer: (world) => serve(world, S, answer),
			silence: (world) => serve(world, S, silent),
			refused: (world) => world.exchange.refuse(S),
			fault: (world) => world.exchange.fail(S, "denied")
		};
		for (const [way, prepare] of Object.entries(ways)) {
			const world = createWorld();
			prepare(world);
			const controller = new AbortController();
			await cut(world, world.call({ signal: controller.signal }), [S]);
			expect(left(world, controller.signal), way).toEqual([0, 0, 0]);
		}
	});

	it("rule 17: lets everything go in the same tick as an abort, and a second abort does nothing", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const controller = new AbortController();
		const call = world.call({ signal: controller.signal });
		const running = world.ask.cut(call, cutOf([S]));
		running.catch(() => {});
		expect(world.servers.status().running.total).toBe(1);
		controller.abort();
		expect(left(world, controller.signal)).toEqual([0, 0, 0]);
		controller.abort();
		expect((await settle(world, running)).error?.code).toBe("timeout");
		expect((await cut(world, call, [S])).error?.code).toBe("timeout");
		expect(world.exchange.calls.length).toBe(1);
		expect(entriesOf(world, "failed")).toEqual([]);
	});
});

describe("privacy", () => {
	/** Make a server lame, another down and a cut rest, as one call sees them. */
	async function learn(world, options, list) {
		serve(world, list[0], rcodeReply(rcodes.SERVFAIL));
		serve(world, list[1], silent);
		for (const name of ["a.example.com.", "b.example.com.", "c.example.com."]) await one(world, world.call(options), list[1], { name });
		await cut(world, world.call(options), [list[0]]);
		for (const name of ["d.example.com.", "e.example.com."]) await cut(world, world.call(options), [list[1]], { name });
	}

	it("keeps what a call inside learns from a call outside, and the other way round", async () => {
		for (const lan of [true, false]) {
			const world = createWorld();
			await learn(world, { lan }, [S, T]);
			expect(held(world, T, !lan)).toBeNull();
			serve(world, S, answer);
			expect((await cut(world, world.call({ lan: !lan }), [S])).value?.server).toBe(S);
		}
	});

	it("keeps what is learnt from one origin from another", async () => {
		const world = createWorld();
		const routed = (to) => server(to.address, { origin: "route#s" });
		await learn(world, {}, [S, T]);
		serve(world, U, answer);
		await one(world, world.call(), U);
		expect([held(world, routed(T)), world.servers.wait(world.call(), routed(U))]).toEqual([null, 800]);
		serve(world, S, answer);
		expect((await cut(world, world.call(), [routed(S)])).value?.server.origin).toBe("route#s");
	});

	it("lets an isolated call change nothing", async () => {
		const world = createWorld();
		await learn(world, {}, [S, T]);
		world.clock.advance(20_000);
		const before = [world.store.entries(), world.servers.status(), world.servers.families.state()];
		const behaviour = [answer, silent, rcodeReply(rcodes.SERVFAIL), rcodeReply(rcodes.FORMERR), lowerOnly, rcodeReply(rcodes.NXDOMAIN)];
		for (const [i, fn] of behaviour.entries()) {
			const to = server(`203.0.113.${i + 1}`);
			serve(world, to, fn);
			await cut(world, world.call({ isolated: true }), [to]);
		}
		world.exchange.fail(U, "denied");
		await cut(world, world.call({ isolated: true }), [U]);
		expect([world.store.entries(), world.servers.status(), world.servers.families.state()]).toEqual(before);
	});

	it("lets an isolated call ask over TCP and on any port, and still change nothing", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { tc: true }), answer);
		const other = server("10.0.10.1", { origin: "route#s", route: "stub", port: 5353 });
		serve(world, other, answer);
		const before = [world.store.entries(), world.servers.status(), world.servers.families.state()];
		const tcp = await one(world, world.call({ isolated: true }), S);
		expect(tcp.value?.reply?.transport).toBe("tcp");
		expect((await one(world, world.call({ isolated: true }), other)).value?.reply?.kind).toBe("answer");
		expect((await one(world, world.call({ isolated: true }), S, { transport: "tcp" })).value?.reply?.transport).toBe("tcp");
		expect(transports(world)).toEqual(["udp", "tcp", "udp", "tcp"]);
		expect([world.store.entries(), world.servers.status(), world.servers.families.state()]).toEqual(before);
	});

	it("sends nothing that may refuses: the first time", async () => {
		const world = createWorld({ may: () => false });
		serve(world, S, answer);
		expect((await one(world, world.call(), S)).value).toEqual({ next: "may" });
		expect(world.exchange.calls).toEqual([]);
	});

	it("takes a may that throws, or says anything but true, as no", async () => {
		for (const may of [() => 1, () => undefined, () => Promise.resolve(true), () => JSON.parse("{")]) {
			const world = createWorld({ may });
			serve(world, S, answer);
			expect((await one(world, world.call(), S)).value).toEqual({ next: "may" });
			expect(world.exchange.calls).toEqual([]);
		}
	});

	/** `may` says yes `times` times, then no. */
	function allow(times) {
		let count = 0;
		return () => ++count <= times;
	}

	it("sends nothing that may refuses: over TCP", async () => {
		const world = createWorld({ may: allow(1) });
		serve(world, S, (query) => reply(query, { tc: true }), answer);
		expect((await one(world, world.call(), S)).value).toEqual({ next: "may" });
		expect(transports(world)).toEqual(["udp"]);
	});

	it("sends nothing that may refuses: without EDNS", async () => {
		const world = createWorld({ may: allow(1) });
		serve(world, S, rcodeReply(rcodes.FORMERR));
		expect((await one(world, world.call(), S)).value).toEqual({ next: "may" });
		expect(world.exchange.calls.length).toBe(1);
	});

	it("sends nothing that may refuses: in lower case before the cut fails", async () => {
		const world = createWorld({ may: allow(1) });
		serve(world, S, lowerOnly);
		await cut(world, world.call(), [S]);
		expect(world.exchange.calls.length).toBe(1);
		// The one server stayed silent for its whole wait: the name is noted, and nothing rests.
		expect(entriesOf(world, "failed").map((entry) => entry.value.pause)).toEqual([0]);
	});

	it("sends nothing that may refuses: in lower case before an NXDOMAIN", async () => {
		const world = createWorld({ may: allow(1) });
		serve(world, S, rcodeReply(rcodes.NXDOMAIN));
		expect((await one(world, world.call(), S)).value).toEqual({ next: "may" });
		expect(world.exchange.calls.length).toBe(1);
	});

	it("sends nothing that may refuses: a repeat", async () => {
		const world = createWorld({ may: allow(2) });
		serve(world, S, silent);
		await cut(world, world.call(), [S]);
		expect(world.exchange.calls.length).toBe(2);
	});
});

describe("what a failure says, and about whom", () => {
	const F = server("10.0.10.1", { origin: "route#f", route: "forward" });
	const G = server("10.0.10.2", { origin: "route#f", route: "forward" });
	const named = (label) => `${label}.example.com.`;
	const asks = (world, list, label, extra = {}) => cut(world, world.call(), list, { name: named(label), ...extra });
	const labelled = (query, label) => nameOf(query).toLowerCase().startsWith(label);
	const notes = (world) => [...entriesOf(world, "lame"), ...entriesOf(world, "failed")];
	const key = () => wire.domain.key("example.com.");
	const ways = {
		servfail: rcodeReply(rcodes.SERVFAIL),
		refused: rcodeReply(rcodes.REFUSED),
		notimp: rcodeReply(rcodes.NOTIMP),
		garbage: (query) => answer(query).subarray(0, answer(query).length - 3),
		silence: silent
	};

	it("H1: keeps a forwarder in use after one name it can't answer", async () => {
		for (const way of ["servfail", "refused", "notimp", "garbage"]) {
			const world = createWorld();
			serve(world, F, (query) => (labelled(query, "broken") ? ways[way](query) : answer(query)));
			expect([(await asks(world, [F], "broken")).error?.code, notes(world)], way).toEqual(["failed", []]);
			expect((await asks(world, [F], "good")).value?.server, way).toBe(F);
			expect([notes(world), held(world, F)], way).toEqual([[], null]);
		}
	});

	it("H2: keeps a forwarder in use after names that stayed silent", async () => {
		const world = createWorld();
		serve(world, F, (query) => (labelled(query, "slow") ? null : answer(query)));
		expect((await asks(world, [F], "slow1")).error?.code).toBe("timeout");
		expect((await asks(world, [F], "good1")).value?.server).toBe(F);
		for (const i of [2, 3, 4]) expect((await asks(world, [F], `slow${i}`)).error?.code).toBe("timeout");
		expect((await asks(world, [F], "good2")).value?.server).toBe(F);
		expect([notes(world), held(world, F)]).toEqual([[], null]);
	});

	it("H3: the same with two forwarders, a forward zone and a stub zone", async () => {
		const stubs = [1, 2].map((n) => server(`10.0.10.${n + 2}`, { origin: "route#s", route: "stub" }));
		for (const [list, zone] of [
			[[F, G], "."],
			[[F, G], "example.com."],
			[stubs, "example.com."]
		]) {
			const world = createWorld();
			for (const to of list) serve(world, to, (query) => (labelled(query, "slow") ? null : labelled(query, "broken") ? ways.servfail(query) : answer(query)));
			await asks(world, list, "broken", { cut: zone });
			await asks(world, list, "slow", { cut: zone });
			const out = await asks(world, list, "good", { cut: zone });
			expect(out.value?.reply?.kind).toBe("answer");
			if (list[0] === F) expect(out.value?.server).toBe(F);
			expect(notes(world)).toEqual([]);
		}
	});

	it("H1: goes on at once after a forwarder changed the letters of a name, or cut a reply short without TCP", async () => {
		const changed = (query) => {
			const data = answer(query);
			// The first letter of the first label, in the other case.
			data[13] ^= 0x20;
			return data;
		};
		const ways = {
			letters: [changed, silent, undefined],
			truncated: [(query) => reply(query, { tc: true }), null, "unreachable"]
		};
		for (const [way, [udp, tcp, code]] of Object.entries(ways)) {
			const world = createWorld();
			const at = { address: F.address, port: F.port };
			world.exchange.udp.answer(at, (query) => (labelled(query, "broken") ? udp(query) : answer(query)));
			if (tcp !== null) world.exchange.tcp.answer(at, tcp);
			expect((await asks(world, [F], "broken")).error?.code, way).toBe(code);
			const count = world.exchange.calls.length;
			expect((await asks(world, [F], "good")).value?.server, way).toBe(F);
			expect([world.exchange.calls.length - count, notes(world), held(world, F)], way).toEqual([1, [], null]);
		}
	});

	it("takes NS records alone from a forwarder as an answer without records", async () => {
		const world = createWorld();
		serve(world, F, (query) => reply(query, { aa: false, authorities: [record(".", types.NS, { target: "ns1.example.com." })] }));
		expect((await one(world, world.call(), F, { cut: "." })).value?.reply?.kind).toBe("negative");
	});

	it("H4: keeps A in use when both servers of a zone fail another type", async () => {
		const bad = { notimp: ways.notimp, refused: ways.refused, servfail: ways.servfail, silence: ways.silence };
		for (const [way, fn] of Object.entries(bad)) {
			const world = createWorld();
			for (const to of [S, T]) serve(world, to, (query) => (decode(query).questions[0].type === 65 ? fn(query) : answer(query)));
			for (const label of ["a", "b", "c"]) await asks(world, [S, T], label, { type: 65 });
			expect((await asks(world, [S, T], "www")).value?.reply?.kind, way).toBe("answer");
		}
	});

	it("H5: asks lame servers again when all of them are lame", async () => {
		const world = createWorld();
		serve(world, S, (query) => (labelled(query, "good") ? answer(query) : ways.servfail(query)));
		serve(world, T, (query) => (labelled(query, "good") ? answer(query) : ways.servfail(query)));
		await asks(world, [S, T], "a");
		await asks(world, [S, T], "b");
		expect((await asks(world, [S, T], "good")).value?.reply?.kind).toBe("answer");
	});

	it("H6: asks the lame server in the same call when the good one goes silent", async () => {
		const world = createWorld();
		serve(world, S, ways.servfail);
		await asks(world, [S], "a");
		serve(world, S, answer);
		serve(world, T, silent);
		const count = world.exchange.calls.length;
		expect((await asks(world, [S, T], "b")).value?.server).toBe(S);
		expect(asked(world).slice(count)).toEqual([T.address, S.address]);
	});

	it("H7: rests a silent zone after a second name, not after one name again and again", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, silent);
		const pause = () => entriesOf(world, "failed")[0]?.value.pause;
		await asks(world, [S, T], "a");
		world.clock.advance(5_000);
		await asks(world, [S, T], "a");
		await asks(world, [S, T], "a", { type: types.AAAA });
		expect(pause()).toBe(0);
		await asks(world, [S, T], "b");
		expect(pause()).toBe(5_000);
		const count = world.exchange.calls.length;
		expect([(await asks(world, [S, T], "c")).error?.code, world.exchange.calls.length]).toEqual(["timeout", count]);
	});

	/** S has stayed silent for two names, and the rest of 5 s that started is `after` milliseconds old. */
	const rested = async (after = 5_000, options = {}) => {
		const world = createWorld(options);
		serve(world, S, silent);
		world.servers.failed.note(world.call(), key(), "public", named("a"));
		world.servers.failed.note(world.call(), key(), "public", named("b"));
		world.clock.advance(after);
		return world;
	};
	const running = (world, call = world.call(), extra = {}) => {
		const promise = world.ask.cut(call, cutOf([S], extra));
		promise.catch(() => {});
		return promise;
	};

	it("H8: lets one call of twenty try a cut whose rest is over", async () => {
		for (const after of [5_000, 9_000]) {
			const world = await rested(after);
			const calls = Array.from({ length: 20 }, () => running(world));
			expect(world.exchange.calls.length, `after ${after}`).toBe(1);
			await settle(world, Promise.allSettled(calls));
		}
	});

	it("H8b: gives the trial back after an abort", async () => {
		const world = await rested();
		const controller = new AbortController();
		const first = running(world, world.call({ signal: controller.signal }));
		controller.abort();
		await settle(world, first);
		running(world);
		expect(world.exchange.calls.length).toBe(2);
		expect(entriesOf(world, "failed")[0]?.value.pause).toBe(5_000);
	});

	it("H8b: gives the trial back at the end of a call that showed nothing", async () => {
		const world = await rested(5_000, { may: (question, to, call) => call.barred !== true });
		const first = world.call();
		first.barred = true;
		expect((await settle(world, running(world, first))).error?.code).toBe("address");
		world.ask.end(first);
		running(world);
		expect(world.exchange.calls.length).toBe(1);
		expect(entriesOf(world, "failed")[0]?.value.pause).toBe(5_000);
	});

	it("H8b: holds the trial for both questions of one call", async () => {
		const world = await rested();
		const call = world.call({ deadline: world.clock.now() + 8_000 });
		await settle(world, running(world, call, { name: named("short"), short: true }));
		const count = world.exchange.calls.length;
		await settle(world, running(world, call));
		expect(world.exchange.calls.length).toBeGreaterThan(count);
	});

	it("H8b: lets a call for another type ask beside the trial, without taking it", async () => {
		const world = await rested();
		running(world);
		const other = world.call();
		running(world, other, { type: 65 });
		expect([world.exchange.calls.length, other.trials.size]).toEqual([2, 0]);
	});

	it("does nothing when a call is ended twice, or holds no trial", async () => {
		const world = await rested();
		const first = world.call();
		await settle(world, running(world, first, { short: true }));
		world.ask.end(first);
		running(world);
		const before = world.store.entries();
		world.ask.end(first);
		world.ask.end(world.call());
		expect(world.store.entries()).toEqual(before);
	});

	it("gives back no trial another call has taken since", async () => {
		const world = await rested(5_000, { may: (question, to, call) => call.barred !== true });
		const first = world.call({ deadline: world.clock.now() + 100 });
		first.barred = true;
		await settle(world, running(world, first));
		world.clock.advance(100);
		running(world);
		world.ask.end(first);
		expect((await settle(world, running(world))).error?.code).toBe("timeout");
		expect(world.exchange.calls.length).toBe(1);
	});

	it("frees a trial at its call's deadline when the call is never ended", async () => {
		const world = await rested(5_000, { may: (question, to, call) => call.barred !== true });
		const first = world.call({ deadline: world.clock.now() + 3_000 });
		first.barred = true;
		await settle(world, running(world, first));
		world.clock.advance(2_999);
		expect((await settle(world, running(world))).error?.code).toBe("timeout");
		expect(world.exchange.calls.length).toBe(0);
		world.clock.advance(1);
		running(world);
		expect(world.exchange.calls.length).toBe(1);
	});

	it("H9: forgets the rest at any reply, and starts again at 5 s", async () => {
		const world = createWorld();
		world.servers.failed.note(world.call(), key(), "public", named("a"));
		for (const label of ["b", "c", "d", "e"]) {
			world.servers.failed.note(world.call(), key(), "public", named(label));
			world.clock.advance(entriesOf(world, "failed")[0].value.pause);
		}
		serve(world, S, ways.servfail);
		await asks(world, [S], "f");
		expect(entriesOf(world, "failed")).toEqual([]);
		serve(world, S, silent);
		await asks(world, [S], "g");
		await asks(world, [S], "h");
		expect(entriesOf(world, "failed")[0]?.value.pause).toBe(5_000);
	});

	it("H9: drops a first silent name at a reply that can't be read", async () => {
		const world = createWorld();
		world.servers.failed.note(world.call(), key(), "public", named("a"));
		serve(world, S, ways.garbage);
		await asks(world, [S], "b");
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("hears a server whose reply came among too many mismatched packets, whatever TCP then does", async () => {
		const world = createWorld();
		world.servers.failed.note(world.call(), key(), "public", named("a"));
		for (let i = 0; i < 4; i++) {
			world.exchange.forge(S, (query) => {
				const packet = answer(query);
				packet[0] ^= 0xff;
				return packet;
			});
		}
		serve(world, S, answer, silent);
		await asks(world, [S], "b");
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("H10: takes nothing as evidence unless every server was silent or unreachable", async () => {
		let count = 0;
		let other = 0;
		const cases = {
			"one answers SERVFAIL": [silent, ways.servfail],
			"one is never asked": [silent, silent, 820],
			"one is silent over TCP only": [silent, (query) => reply(query, { tc: true })],
			"silent, then SERVFAIL": [(query) => (count++ === 0 ? null : ways.servfail(query))],
			"silent, then a reply that can't be read": [(query) => (other++ === 0 ? null : ways.garbage(query))]
		};
		for (const [name, [first, second, time = 4_000]] of Object.entries(cases)) {
			const world = createWorld();
			serve(world, S, first);
			if (second !== undefined) serve(world, T, second, silent);
			world.random.next(0);
			await cut(world, world.call({ deadline: world.clock.now() + time }), second === undefined ? [S] : [S, T]);
			expect(entriesOf(world, "failed"), name).toEqual([]);
		}
	});

	it("H11: gives a forwarder the setting's wait, whatever its earlier times", async () => {
		const world = createWorld();
		serve(world, F, answer);
		world.exchange.delay(F, 1);
		for (const i of [1, 2, 3, 4, 5]) await asks(world, [F], `cached${i}`);
		world.exchange.delay(F, 1_200);
		expect((await asks(world, [F], "new")).value?.server).toBe(F);
		expect([world.exchange.calls.length, world.exchange.calls[5]?.timeout]).toEqual([6, 1_500]);
	});

	it("H12: doubles the wait for each silence of a server in one call", async () => {
		const world = createWorld();
		serve(world, S, answer);
		world.exchange.delay(S, 20);
		await one(world, world.call(), S);
		serve(world, S, silent);
		const call = world.call();
		for (let i = 0; i < 3; i++) await one(world, call, S);
		await one(world, world.call(), S);
		expect(world.exchange.calls.slice(1).map((each) => each.timeout)).toEqual([200, 400, 800, 200]);
	});

	it("H12: doubles the wait after a silence over TCP too", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { tc: true }), silent);
		const call = world.call();
		await one(world, call, S);
		await one(world, call, S);
		expect(world.exchange.calls.map((each) => each.timeout)).toEqual([800, 400, 400, 800]);
	});

	it("H12: takes a TCP reply that needs two round trips at the first try, and gives a forwarder the setting", async () => {
		const world = createWorld();
		const slow = (query) => new Promise((resolve) => world.clock.timers.set(() => resolve(answer(query)), 150));
		serve(world, S, (query) => reply(query, { tc: true }), slow);
		world.exchange.delay(S, 150);
		for (let i = 0; i < 20; i++) world.servers.answered(world.call(), S, 150);
		expect((await one(world, world.call(), S)).value?.reply?.transport).toBe("tcp");
		serve(world, F, (query) => reply(query, { tc: true }), answer);
		await one(world, world.call(), F);
		expect(world.exchange.calls.map((each) => each.timeout)).toEqual([200, 400, 1_500, 1_500]);
	});

	it("H13: puts a server down for three different names of type A or PTR in a row, and for nothing else", async () => {
		const down = async (questions) => {
			const world = createWorld();
			serve(world, S, (query) => (labelled(query, "fails") ? ways.servfail(query) : labelled(query, "junk") ? ways.garbage(query) : null));
			for (const [label, type = types.A] of questions) await one(world, world.call(), S, { name: named(label), type });
			return held(world, S)?.until > world.clock.now();
		};
		expect([
			await down([["a"], ["a"], ["a"]]),
			await down([["a"], ["b"], ["c"]]),
			await down([["a", 65], ["b", 65], ["c", 65]]),
			await down([["a"], ["b"], ["fails"], ["c"]]),
			await down([["a"], ["b"], ["junk"], ["c"]])
		]).toEqual([false, true, false, false, false]);
	});

	it("H14: lets servers in the house say nothing about a family or an outage", async () => {
		const world = createWorld({ probe: () => Promise.resolve(false) });
		const six = server("2001:db8::1");
		serve(world, six, answer);
		await one(world, world.call(), six);
		for (const n of [1, 2, 3, 4, 5]) {
			const stub = server(`10.0.10.${n + 10}`, { origin: "route#s", route: "stub" });
			serve(world, stub, silent);
			await one(world, world.call(), stub);
		}
		await world.clock.run(0);
		expect(world.servers.families.state()[4]).toBe("unknown");
		const house = server("10.0.10.1", { origin: "public", route: "forward" });
		serve(world, house, answer);
		await one(world, world.call(), house);
		expect(world.servers.families.state()[4]).toBe("unknown");
		world.clock.advance(1);
		// Another zone's, so that no reply in here takes it back: only the end of an outage may.
		world.servers.failed.note(world.call(), wire.domain.key("example.net."), "public", named("a"));
		world.clock.advance(15_000);
		await one(world, world.call(), house);
		expect(entriesOf(world, "failed")).toHaveLength(1);
		await one(world, world.call(), six);
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("H15: rests a family only when its own question fails too", async () => {
		for (const [good, state] of [
			[true, "works"],
			[false, "rests"]
		]) {
			const world = createWorld({ probe: () => Promise.resolve(good) });
			serve(world, S, answer);
			await one(world, world.call(), S);
			for (const n of [1, 2, 3, 4, 5]) {
				const to = server(`2001:db8::${n}`);
				serve(world, to, silent);
				await one(world, world.call(), to);
			}
			await world.clock.run(0);
			expect(world.servers.families.state()[6]).toBe(state);
		}
	});

	const formerr = (query) => (decode(query).edns !== null && labelled(query, "formerr") ? reply(query, { rcode: rcodes.FORMERR }) : answer(query));
	/** The names asked one after another, each with whether its questions had EDNS and DO. */
	const edns = async (to, labels) => {
		const world = createWorld();
		serve(world, to, formerr);
		for (const label of labels) await one(world, world.call({ checking: true }), to, { name: named(label) });
		return world.exchange.calls.map((call) => decode(call.data).edns?.dnssecOk ?? false);
	};

	it("H16: never drops EDNS for a forwarder", async () => {
		expect(await edns(F, ["signed", "formerr", "signed"])).toEqual([true, true, false, true]);
		expect(await edns(F, ["formerr", "signed"])).toEqual([true, false, true]);
	});

	it("H16: drops EDNS for an internet server only when it never used it", async () => {
		expect(await edns(S, ["signed", "formerr", "signed"])).toEqual([true, true, false, true]);
		expect(await edns(S, ["formerr", "signed"])).toEqual([true, false, false]);
	});

	it("H17: goes on mixing for a server that has answered a mixed question", async () => {
		const world = createWorld();
		serve(world, S, answer);
		await one(world, world.call(), S);
		for (const to of [S, T]) {
			serve(world, to, lowerOnly);
			expect((await cut(world, world.call(), [to])).value?.server).toBe(to);
		}
		expect([world.servers.notes(world.call(), S).mix, world.servers.notes(world.call(), T).mix]).toEqual([true, false]);
	});

	it("H21: asks the forwarders in the administrator's order, for each question anew", async () => {
		const world = createWorld({ probe: (family) => Promise.resolve(family === 4) });
		world.servers.families.addresses(["203.0.113.1", "2001:db8::9"]);
		await world.clock.run(0);
		const list = [server("fd00::1", { origin: "route#f", route: "forward" }), F, G];
		serve(world, list[0], (query) => (labelled(query, "broken") ? ways.servfail(query) : answer(query)));
		world.exchange.delay(list[0], 50);
		serve(world, F, answer);
		serve(world, G, answer);
		for (const i of [1, 2, 3, 4, 5, 6, 7, 8]) await asks(world, list, `n${i}`);
		await asks(world, list, "broken");
		await asks(world, list, "after");
		const first = list[0].address;
		expect(asked(world)).toEqual([...Array(9).fill(first), F.address, first]);
	});

	it("L1: says timed out when a call asks a silent question again after its repeats", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const call = world.call({ deadline: world.clock.now() + 20_000 });
		for (let i = 0; i < 3; i++) await one(world, call, S);
		expect((await cut(world, call, [S])).error?.code).toBe("timeout");
	});

	it("L1: says failed when the server has replied and only its repeats over TCP are used up", async () => {
		const world = createWorld();
		serve(world, S, (query) => reply(query, { tc: true }), silent);
		const call = world.call({ deadline: world.clock.now() + 20_000 });
		for (let i = 0; i < 3; i++) await one(world, call, S, { transport: "tcp" });
		expect((await cut(world, call, [S])).error?.code).toBe("failed");
		expect(transports(world)).toEqual(["tcp", "tcp", "tcp", "udp"]);
	});

	it("lets a shortened name's silence double no wait, so that a dead zone still rests through a deeper name", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, silent);
		for (const label of ["deep", "deeper"]) {
			const call = world.call();
			for (const to of [S, T]) await one(world, call, to, { name: named(label), short: true });
			await cut(world, call, [S, T], { name: named(`www.${label}`) });
		}
		expect(entriesOf(world, "failed").map((entry) => entry.value.pause)).toEqual([5_000]);
	});

	it("L2: takes a reply as taking back an earlier silence", async () => {
		const world = createWorld();
		let count = 0;
		serve(world, S, (query) => (count++ === 0 ? null : ways.servfail(query)));
		expect((await cut(world, world.call(), [S])).error?.code).toBe("failed");
	});

	it("L3: ends a call as timed out when only TCP stayed silent", async () => {
		const world = createWorld();
		serve(world, S, silent);
		// Replies with another number come over UDP, so that the question goes over TCP and nothing was ever said.
		world.exchange.forge(S, (sent) => {
			const data = answer(sent);
			data[0] ^= 1;
			return data;
		});
		expect((await cut(world, world.call(), [S])).error?.code).toBe("timeout");
		expect(entriesOf(world, "failed")).toEqual([]);
	});
});

describe("a random run", () => {
	it("ends every call of 200 seeds, keeps the limits and sends nothing to a server may refuses", async () => {
		const counts = { answer: 0, silent: 0, shorten: 0, forge: 0, refused: 0, servfail: 0, unreachable: 0, lower: 0, barred: 0, forwarder: 0, hurried: 0 };
		const ends = {};
		const behaviours = Object.keys(counts).filter((key) => !["barred", "forwarder", "hurried"].includes(key));
		const wrong = [];
		const made = new Set();
		for (let seed = 0; seed < 200; seed++) {
			const draw = createRandom({ seed: 10_000 + seed });
			const barred = new Set();
			const world = createWorld({ seed, may: (q, to) => !barred.has(to.address) });
			const plan = [];
			// One seed in four has a single forwarder, one in four a call with little time.
			const forwarded = draw.int(4) === 0;
			const time = draw.int(4) === 0 ? 60 + draw.int(900) : 4_000;
			if (forwarded) counts.forwarder++;
			if (time !== 4_000) counts.hurried++;
			const list = Array.from({ length: forwarded ? 1 : 1 + draw.int(5) }, (_, i) => {
				const to = forwarded ? server("10.0.10.1", { origin: "route#f", route: "forward" }) : server(`198.51.100.${i + 1}`);
				const how = behaviours[draw.int(behaviours.length)];
				counts[how]++;
				plan.push(how);
				if (how === "answer") serve(world, to, answer);
				if (how === "silent") serve(world, to, silent);
				if (how === "shorten") serve(world, to, (query) => reply(query, { tc: true }), draw.int(2) === 0 ? answer : silent);
				if (how === "forge") {
					for (let n = 1 + draw.int(6); n > 0; n--) {
						world.exchange.forge(to, (query) => {
							const packet = answer(query);
							packet[0] ^= 0xff;
							return packet;
						});
					}
					serve(world, to, draw.int(2) === 0 ? answer : silent, answer);
				}
				if (how === "refused") serve(world, to, rcodeReply(rcodes.REFUSED));
				if (how === "servfail") serve(world, to, rcodeReply(rcodes.SERVFAIL));
				if (how === "unreachable") world.exchange.refuse(to);
				if (how === "lower") serve(world, to, (query) => answer(query, { lower: true }), answer);
				if (draw.int(6) === 0) {
					barred.add(to.address);
					counts.barred++;
					plan.push("barred");
				}
				return to;
			});
			made.add(`${forwarded} ${time} ${plan.join(" ")}`);
			const controller = new AbortController();
			const out = await cut(world, world.call({ signal: controller.signal, deadline: world.clock.now() + time }), list);
			const end = out === null ? "hangs" : (out.error?.code ?? "reply");
			ends[end] = (ends[end] ?? 0) + 1;
			const each = {};
			for (const call of world.exchange.calls) {
				const key = `${call.to.address} ${call.transport}`;
				each[key] = (each[key] ?? 0) + 1;
				if (barred.has(call.to.address)) wrong.push([seed, "barred", call.to.address]);
			}
			if (Object.values(each).some((count) => count > 3) || world.exchange.calls.length > 80) wrong.push([seed, "limit"]);
			if (world.servers.status().running.total !== 0 || world.clock.pending() !== 0) wrong.push([seed, "held"]);
			if (getEventListeners(controller.signal, "abort").length !== 0 || end === "hangs") wrong.push([seed, "open"]);
			const noted = [...entriesOf(world, "lame"), ...entriesOf(world, "failed")];
			if (forwarded && (noted.length !== 0 || held(world, list[0])?.names !== undefined)) wrong.push([seed, "noted"]);
		}
		console.log("random run: servers of each kind", counts, "ends", ends, "different plans", made.size);
		expect(wrong).toEqual([]);
		expect(Object.values(counts).every((count) => count > 30)).toBe(true);
		expect(made.size).toBeGreaterThan(120);
		expect(ends.reply).toBeGreaterThan(50);
	});
});
