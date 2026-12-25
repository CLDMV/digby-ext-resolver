/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/back.test.vitest.mjs
 *	@Date: 2026-12-25T14:00:00-08:00 (1798236000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T14:00:00-08:00 (1798236000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Questions of ours that come back (design 7.5, P20 to P20i): the one answer of `arrived`, the test names, the marks,
 * and what a marked server is left out of.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { qname, respond } from "./helpers/walking.mjs";
import { createSite } from "./helpers/zones.mjs";
import {
	HEX,
	OURS,
	createRig,
	internet,
	question,
	questions,
	queryFor,
	reasked,
	route,
	routerAsks,
	serve,
	settled,
	tests,
	types
} from "./helpers/watching.mjs";

const HOME = "home.example.";
const R = "10.0.10.1";
const P = "203.0.113.80";
const OUTBOUND = "10.0.10.200";
const STRANGER = "198.51.100.66";
/** The router's other address. */
const V6 = "2001:db8::53";

const ask = (rig, list, name, options) => settled(rig, question(rig, list, name, options));
const forward = (address, options) => route(address, { kind: "forward", zone: HOME, ...options });
/** Everything `arrived` said, by the name of the query. */
const said = (log) => log.map(({ name, result }) => `${name.replace(HEX, "*.")} ${result}`);

/** A server that hands the packets of our queries back to `arrived`, as `from`. `which` says of which names. */
function echo(rig, address, from, which = () => true) {
	const log = [];
	const answer = (query) => {
		const name = qname(query);
		if (which(name)) log.push({ name, result: rig.back.arrived(query, { address: from }) });
		return null;
	};
	rig.exchange.udp.answer(address, answer);
	rig.exchange.tcp.answer(address, answer);
	return log;
}

/** A router of a home zone that knows `tv` and asks Digby for the rest, asked for `tv` once. */
async function router({ lan = true } = {}) {
	const rig = createRig();
	const state = serve(rig, R);
	const log = routerAsks(rig, state, R, [`tv.${HOME}`]);
	const list = [forward(R)];
	const tv = await ask(rig, list, `tv.${HOME}`, { lan });
	return { rig, state, log, list, tv, lan };
}

/** A router whose running question a stranger has hit, and the test name that went to it then. It keeps silent about test names. */
async function hit() {
	const rig = createRig();
	serve(rig, R).back = (name) => (HEX.test(name) ? null : undefined);
	rig.exchange.delay(R, 100);
	const pending = question(rig, [forward(R)], `nas.${HOME}`);
	await rig.clock.run(0);
	const result = rig.back.arrived(questions(rig, R)[0].data, { address: STRANGER });
	await settled(rig, pending);
	return { rig, result, test: tests(rig, R).at(-1), ours: () => rig.where.own.has({ address: R, port: 53 }) };
}

describe("a query that is ours", () => {
	for (const [label, list, from] of [
		["a server of the internet (RD 0)", [internet(P)], "."],
		["a forwarder (RD 1)", [route(P, { kind: "forward", zone: "." })], "."]
	]) {
		it(`P20: with the id of a running exchange to ${label}: the exchange ends as a loop and the address becomes our own`, async () => {
			const rig = createRig();
			const log = echo(rig, P, OUTBOUND);
			const out = await ask(rig, list, "www.example.com.", { zone: from });
			expect([out.error?.code, out.took]).toEqual(["loop", 0]);
			expect(said(log)).toContain("www.example.com. true");
			expect(rig.where.own.has({ address: P, port: 53 })).toBe(true);
			const before = rig.exchange.calls.length;
			const again = await ask(rig, list, "other.example.com.", { zone: from });
			expect([again.error?.code, rig.exchange.calls.length - before]).toEqual(["loop", 0]);
		});

		it(`P20: a test name that comes back from the asked address makes no address of ${label} ours`, async () => {
			const rig = createRig();
			const log = echo(rig, P, P);
			await ask(rig, list, "www.example.com.", { zone: from });
			await rig.clock.run(10_000);
			expect([said(log).some((line) => line === "*.invalid. back"), rig.where.own.has({ address: P, port: 53 })]).toEqual([true, false]);
		});
	}

	it("P20: a test name that never comes back makes no address ours", async () => {
		const rig = createRig();
		echo(rig, P, OUTBOUND, (name) => !HEX.test(name));
		const out = await ask(rig, [internet(P)], "www.example.com.", { zone: "." });
		await rig.clock.run(20_000);
		expect([out.error?.code, tests(rig).length, rig.where.own.has({ address: P, port: 53 })]).toEqual(["loop", 1, false]);
	});

	it("P20: with the address set as one of ours it is never asked", async () => {
		const rig = createRig({ listen: { listeners: [{ address: OURS, port: 53 }], outside: [P], interfaces: [OURS] } });
		const out = await ask(rig, [internet(P)], "www.example.com.", { zone: "." });
		expect([out.error?.code, rig.exchange.calls.length]).toEqual(["loop", 0]);
	});

	it("P20b: a stranger who hits id and question ends the exchange every time, the server stays in use, one test name a minute", async () => {
		const rig = createRig();
		let hits = true;
		rig.exchange.udp.answer(P, (query) => {
			if (hits && !HEX.test(qname(query))) {
				rig.back.arrived(query, { address: STRANGER });
				return null;
			}
			const answers = [{ name: qname(query), type: types.A, class: 1, ttl: 300, data: { address: "203.0.113.81" } }];
			return respond(query, { answers });
		});
		const codes = [];
		for (let i = 0; i < 101; i++) {
			codes.push((await ask(rig, [internet(P)], `n${i}.example.com.`, { zone: "." })).error?.code);
			await rig.clock.run(500);
		}
		expect([codes.length, codes.every((code) => code === "loop"), tests(rig).length]).toEqual([101, true, 1]);
		await rig.clock.run(10_000);
		await ask(rig, [internet(P)], "later.example.com.", { zone: "." });
		hits = false;
		const out = await ask(rig, [internet(P)], "last.example.com.", { zone: "." });
		expect([tests(rig).length, out.error?.code, rig.where.own.has({ address: P, port: 53 })]).toEqual([2, undefined, false]);
	});

	it("P20: a router that asks for the test name from another of its addresses, with an id of its own, isn't Digby", async () => {
		const { rig, result, test, ours } = await hit();
		expect([result, rig.back.arrived(reasked(test.data), { address: V6 }), ours()]).toEqual([true, "back", false]);
	});

	it("P20: a test name that also comes from the asked address makes no address ours, whichever copy comes first", async () => {
		for (const [order, between] of [
			[[V6, R], true],
			[[R, V6], false]
		]) {
			const { rig, test, ours } = await hit();
			rig.back.arrived(test.data, { address: order[0] });
			const first = ours();
			rig.back.arrived(test.data, { address: order[1] });
			expect([first, ours(), rig.back.has(R, 53)]).toEqual([between, false, true]);
		}
	});

	it("P20f: a resolver that never asks back is answered, at its address and on another port of loopback", async () => {
		const rig = createRig();
		serve(rig, "10.0.10.5");
		serve(rig, "127.0.0.1", { port: 5353 });
		const lists = [
			[route("10.0.10.5", { kind: "forward", zone: ".", id: "a" })],
			[route("127.0.0.1", { kind: "forward", zone: ".", id: "b", port: 5353 })]
		];
		const codes = [];
		for (let i = 0; i < 20; i++) codes.push((await ask(rig, lists[i % 2], `n${i}.example.com.`)).error?.code);
		expect([codes.filter((code) => code !== undefined), rig.back.has("10.0.10.5"), rig.back.has("127.0.0.1")]).toEqual([[], false, false]);
	});

	it("P20f: a query with the question and another id is not ours, and one from an unmarked server's address is a client's", async () => {
		const rig = createRig();
		serve(rig, R);
		rig.exchange.delay(R, 100);
		const pending = question(rig, [forward(R)], `nas.${HOME}`);
		await rig.clock.run(0);
		const running = questions(rig, R)[0];
		const other = rig.back.arrived(reasked(running.data), { address: STRANGER });
		const same = rig.back.arrived(queryFor(`nas.${HOME}`, { id: 9 }), { address: R });
		await settled(rig, pending);
		expect([other, same, pending.done.error?.code]).toEqual([false, false, undefined]);
	});
});

describe("a server that asks Digby", () => {
	for (const [side, lan] of [
		["inside", true],
		["outside", false]
	]) {
		it(`P20c: a router that knows one name and asks us for the rest is found before its first question (client ${side})`, async () => {
			const { rig, log, list, tv } = await router({ lan });
			expect([tv.error?.code, rig.back.has(R, 53)]).toEqual([undefined, true]);
			const first = rig.exchange.calls.findIndex((call) => qname(call.data) === `tv.${HOME}`);
			expect(rig.exchange.calls.indexOf(tests(rig, R)[0])).toBeLessThan(first);
			const out = await ask(rig, list, `nix.${HOME}`, { lan });
			expect([out.error?.code, out.took]).toEqual(["failed", 0]);
			expect(said(log)).toEqual([`*.${HOME} back`, `nix.${HOME} back`]);
			expect((await ask(rig, list, `tv.${HOME}`, { lan })).error).toBeUndefined();
		});

		it(`P20i: a router in use for ten minutes that then asks back is found with the first name it sends back (client ${side})`, async () => {
			const rig = createRig();
			const state = serve(rig, R);
			const list = [forward(R)];
			for (let i = 0; i < 10; i++) {
				await ask(rig, list, `n${i}.${HOME}`, { lan });
				await rig.clock.run(60_000);
			}
			routerAsks(rig, state, R);
			const first = await ask(rig, list, `one.${HOME}`, { lan });
			const second = await ask(rig, list, `two.${HOME}`, { lan });
			expect(first.took).toBeLessThanOrEqual(4000);
			expect([second.took, second.error?.code, tests(rig, R).length]).toEqual([0, "failed", 2]);
		});
	}

	it("P20g: a mark ends two hours after the server stops asking back", async () => {
		const { rig, state } = await router();
		state.back = null;
		await rig.clock.run(7_199_000);
		const before = rig.back.has(R, 53);
		await rig.clock.run(2_000);
		expect([before, rig.back.has(R, 53), rig.back.has(R)]).toEqual([true, false, false]);
	});

	it("P20g: a test name that a stranger or another server sends marks nobody and is answered at once", async () => {
		const rig = createRig();
		const state = serve(rig, R);
		state.back = (name) => (HEX.test(name) ? null : undefined);
		await ask(rig, [forward(R)], `nas.${HOME}`);
		const [test] = tests(rig, R);
		const before = rig.exchange.calls.length;
		const result = rig.back.arrived(reasked(test.data), { address: STRANGER });
		expect([result, rig.back.has(R, 53), rig.back.has(STRANGER), rig.exchange.calls.length - before]).toEqual(["back", false, false, 0]);
	});

	it("rule 13: a router that asks over IPv6 and IPv4 is marked when the copy from the other address comes first", async () => {
		const rig = createRig();
		serve(rig, R).back = (name) => (HEX.test(name) ? null : undefined);
		await ask(rig, [forward(R)], `nas.${HOME}`);
		const [test] = tests(rig, R);
		const results = [V6, R].map((address, i) => rig.back.arrived(reasked(test.data, i + 1), { address }));
		expect([results, rig.back.has(R, 53)]).toEqual([["back", "back"], true]);
	});

	it("rule 13: a test name lives 6.5 s, however often it arrives", async () => {
		const rig = createRig();
		const state = serve(rig, R);
		state.back = (name) => (HEX.test(name) ? null : undefined);
		await ask(rig, [forward(R)], `nas.${HOME}`);
		const [test] = tests(rig, R);
		const first = rig.back.arrived(reasked(test.data), { address: R });
		const second = rig.back.arrived(reasked(test.data, 1), { address: STRANGER });
		await rig.clock.run(3_600_000);
		await ask(rig, [forward(R)], `nas.${HOME}`);
		const later = tests(rig, R)[1];
		await rig.clock.run(6_501);
		expect([first, second, rig.back.arrived(reasked(later.data), { address: R })]).toEqual(["back", "back", false]);
	});

	it("rule 13: a server of a route is sent test names of its zone only, and of no zone when it has the root", async () => {
		const rig = createRig();
		serve(rig, R);
		serve(rig, "10.0.10.2");
		await ask(rig, [forward(R)], `nas.${HOME}`);
		await ask(rig, [route("10.0.10.2", { kind: "forward", zone: ".", id: "b" })], "nas.example.com.");
		const names = [R, "10.0.10.2"].map((address) => tests(rig, address).map((call) => qname(call.data).replace(HEX, "*.")));
		expect(names).toEqual([[`*.${HOME}`], ["*.invalid."]]);
	});

	it("rule 14: the walk leaves a marked server out for its own question only, after the rank of the route is taken", async () => {
		const rig = createRig();
		const state = serve(rig, P);
		routerAsks(rig, state, P);
		await ask(rig, [forward(P)], `nas.${HOME}`);
		expect(rig.back.has(P, 53)).toBe(true);
		const way = { kind: "forward", id: "a", zone: HOME, to: [P, R] };
		const start = (lan, asker) => {
			const address = () => null;
			try {
				return rig.where.start(`x.${HOME}`, { route: way, lan, isolated: false, address, asker }, undefined).start.list.map((s) => s.address);
			} catch (err) {
				return err.code;
			}
		};
		expect([start(true), start(true, P), start(true, R), start(false), start(false, P)]).toEqual([[P, R], [R], [P, R], [P], "loop"]);
	});

	it("rule 14: a marked server is not asked a question that came from its address, however it was found", async () => {
		const { rig } = await router();
		const server = { address: R, port: 53, origin: "route#a", route: "forward", from: { zone: HOME } };
		const may = (asker) => {
			const address = () => null;
			const call = rig.ask.begin({ lan: true });
			rig.asking.set(call, address);
			const way = { kind: "forward", id: "a", zone: HOME, to: ["10.0.10.2", R] };
			rig.where.start(`x.${HOME}`, { route: way, lan: true, isolated: false, address, asker }, undefined);
			return rig.where.may({ name: `x.${HOME}`, type: types.A }, server, call);
		};
		expect([may("10.0.10.9"), may(R)]).toEqual([true, "loop"]);
	});

	it("rule 14: a question of the marked router that runs nowhere ends as a loop through the whole resolver", async () => {
		const zones = [{ name: HOME, kind: "stub", to: [R] }];
		const site = createSite({ zones, watching: true });
		const state = serve(site, R);
		routerAsks(site, state, R, [`tv.${HOME}`]);
		const tv = await site.question(`tv.${HOME}`);
		const before = site.exchange.calls.length;
		const out = await site.question(`other.${HOME}`, { asker: R });
		expect([tv.error, out.error?.code, site.exchange.calls.length - before]).toEqual([undefined, "loop", 0]);
	});

	it("notes nothing for an isolated call or a walk apart: no test name goes out", async () => {
		const rig = createRig();
		serve(rig, R);
		await ask(rig, [forward(R)], `a.${HOME}`, { isolated: true });
		await ask(rig, [{ ...forward(R), origin: "none", learnt: "route#a" }], `b.${HOME}`);
		expect(tests(rig)).toHaveLength(0);
	});
});

describe("arrived reads no more than it has to", () => {
	it("with nothing running says false without touching the packet", () => {
		const rig = createRig();
		expect(rig.back.arrived(untouchable(), { address: STRANGER })).toBe(false);
	});

	it("says false to what has no one question it can read, and to other letters", async () => {
		const rig = createRig();
		serve(rig, R);
		rig.exchange.delay(R, 100);
		const pending = question(rig, [forward(R)], `NaS.${HOME}`);
		await rig.clock.run(0);
		const [running] = questions(rig, R);
		const two = new Uint8Array(running.data);
		two[5] = 2;
		const letters = new Uint8Array(running.data);
		// The first letter of the question's name, in the other case.
		letters[13] ^= 0x20;
		const long = new Uint8Array(running.data);
		long[12] = 0xc0;
		const from = { address: STRANGER };
		const out = [
			new Uint8Array(0),
			running.data.subarray(0, 11),
			running.data.subarray(0, running.data.length - 20),
			two,
			letters,
			long,
			new Uint8Array(64).fill(0xff),
			null
		].map((bytes) => rig.back.arrived(bytes, from));
		expect(out).toEqual(Array(8).fill(false));
		expect(rig.back.arrived(running.data, from)).toBe(true);
		await settled(rig, pending);
		expect(pending.done.error?.code).toBe("loop");
	});
});

describe("work and letting go", () => {
	it("work: 1,000 queries from a server's address in a second bring one test name", async () => {
		const rig = createRig();
		const state = serve(rig, R);
		await ask(rig, [forward(R)], `a.${HOME}`);
		await rig.clock.run(600_000);
		state.dead.add(`busy.${HOME}`);
		const pending = question(rig, [forward(R)], `busy.${HOME}`);
		await rig.clock.run(0);
		const before = tests(rig).length;
		const running = questions(rig, R).at(-1);
		const id = wire.decode(running.data).id;
		for (let i = 0; i < 1_000; i++) rig.back.arrived(reasked(running.data, (id + 1 + i) % 65536), { address: R });
		const more = tests(rig).length - before;
		await settled(rig, pending);
		expect([before, more]).toEqual([1, 1]);
	});

	it("work: of 300 test names wanted at once, 256 are held and the oldest go", async () => {
		const rig = createRig();
		const pending = [];
		for (let i = 0; i < 300; i++) {
			const address = `10.0.${30 + Math.floor(i / 200)}.${(i % 200) + 1}`;
			serve(rig, address).up = false;
			pending.push(question(rig, [forward(address, { id: `r${i}` })], `a.${HOME}`));
		}
		await rig.clock.run(0);
		const out = tests(rig).map((call) => rig.back.arrived(reasked(call.data), { address: STRANGER }));
		expect([out.length, out.filter((each) => each === "back").length, out.indexOf("back")]).toEqual([300, 256, 44]);
		rig.watch.stop();
		rig.back.stop();
		for (const each of pending) await settled(rig, each);
	});

	it("work: of 300 addresses found to be our own, the last 256 are held beside those that were set", () => {
		const rig = createRig();
		const address = (i) => `10.0.${40 + Math.floor(i / 200)}.${(i % 200) + 1}`;
		for (let i = 0; i < 300; i++) rig.where.own.add({ address: address(i), port: 53 });
		const has = [address(0), address(43), address(44), address(299), OURS].map((each) => rig.where.own.has({ address: each, port: 53 }));
		expect(has).toEqual([false, false, true, true, true]);
	});

	it("after stop says false, holds no mark and has nothing running", async () => {
		const { rig, list } = await router();
		rig.back.stop();
		rig.watch.stop();
		expect([rig.back.has(R), rig.back.arrived(untouchable(), { address: R })]).toEqual([false, false]);
		await ask(rig, list, `tv.${HOME}`);
		await rig.clock.run(60_000);
		expect([rig.exchange.running(), rig.clock.pending(), rig.back.has(R)]).toEqual([0, 0, false]);
	});
});

/** A packet that must not be read. */
function untouchable() {
	return new Proxy(new Uint8Array(40), {
		get() {
			throw new Error("the packet was read");
		}
	});
}
