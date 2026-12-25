/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/watch.test.vitest.mjs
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
 * @fileoverview Digby's own check of the servers of a route (design 4.5, H18 to H22): when a server is checked, when it is down, and
 * what a question does meanwhile. All times are of the test clock.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import {
	ZONE,
	checks,
	createRig,
	question,
	questions,
	route,
	sent,
	serve,
	settled,
	stateOf,
	tests,
	types,
	until
} from "./helpers/watching.mjs";

const S = "10.0.10.21";
const T = "10.0.10.22";
const name = (label) => `${label}.${ZONE}`;
const HOUR = 3_600_000;

/** A question to its end. */
const ask = (rig, list, label, options) => settled(rig, question(rig, list, name(label), options));

/** A rig with one server of the zone, known by one answered question ten seconds ago. */
async function known({ kind = "stub", lan = true, ...options } = {}) {
	const rig = createRig(options);
	const server = serve(rig, S);
	const list = [route(S, { kind })];
	const first = await ask(rig, list, "first", { lan });
	await rig.clock.run(10_000);
	return { rig, server, list, first, lan };
}

/** The exchanges of clients' questions to an address since `from`. */
const asked = (rig, from, address = S) => questions(rig, address).filter((call) => rig.exchange.calls.indexOf(call) >= from);

/** H18 for one client: the server dies, is down after 3.2 s, costs 200 ms a question, and is back within 5 s. Twice. */
async function stub(lan) {
	const { rig, server, list, first } = await known({ lan });
	expect(first.error).toBeUndefined();
	const rounds = [];
	for (let round = 0; round < 2; round++) {
		server.up = false;
		const start = rig.clock.now();
		const died = await ask(rig, list, `dead${round}`, { lan });
		await until(rig, start + 3199);
		const before = stateOf(rig, S).down;
		await until(rig, start + 3200);
		const after = stateOf(rig, S).down;
		const later = [];
		for (let i = 0; i < 3; i++) {
			const from = rig.exchange.calls.length;
			const out = await ask(rig, list, `later${round}-${i}`, { lan });
			later.push([out.error?.code, out.took, asked(rig, from).map((call) => call.timeout)]);
			await rig.clock.run(1_000);
		}
		server.up = true;
		await rig.clock.run(5_000);
		const back = stateOf(rig, S).down;
		const again = await ask(rig, list, `again${round}`, { lan });
		rounds.push({ took: died.took, code: died.error?.code, before, after, later, back, again: again.error?.code });
		await rig.clock.run(10_000);
	}
	const round = { took: 1400, code: "timeout", before: false, after: true, back: false, again: undefined };
	const later = (first) => [first, [200], [200]].map((waits) => ["timeout", 200, waits]);
	expect(rounds).toEqual([
		// The first one goes a second time as well, with the wait of a check. That happens once a minute.
		{ ...round, later: later([1500, 200]) },
		{ ...round, later: later([200]) }
	]);
	return rig;
}

describe("a dead server", () => {
	it("H18: is down 3.2 s after the first silent question of a stub zone, costs 200 ms a question and is back within 5 s", async () => {
		const rig = await stub(true);
		expect(wire.decode(checks(rig)[0].data).questions[0]).toMatchObject({ name: ZONE, type: types.SOA });
	});

	it("H18: the same for a client outside, and what is known counts for both sides", async () => {
		const rig = await stub(false);
		expect(stateOf(rig, S)).toMatchObject({ passed: true, down: false });
		// Inside, it hasn't been asked yet, and it is up: its silence is waited for.
		const server = serve(rig, S);
		server.up = false;
		const out = await ask(rig, [route(S)], "inside", { lan: true });
		expect([out.took > 1000, rig.watch.status().length]).toEqual([true, 1]);
	});

	it("H18: a forwarder is down 4.5 s after the first question", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.up = false;
		const start = rig.clock.now();
		const out = await ask(rig, list, "dead");
		await until(rig, start + 4499);
		const before = stateOf(rig, S).down;
		await until(rig, start + 4500);
		expect([out.took, out.error?.code, before, stateOf(rig, S).down]).toEqual([4000, "timeout", false, true]);
		const later = await ask(rig, list, "later");
		expect([later.took, later.error?.code]).toEqual([200, "timeout"]);
	});

	it("H18b: one check is lost and the second, sent at once, is answered: nothing is noted", async () => {
		const { rig, server, list } = await known();
		server.dead.add(name("x"));
		server.checks = false;
		const start = rig.clock.now();
		const pending = question(rig, list, name("x"));
		await until(rig, start + 250);
		server.checks = true;
		await until(rig, start + 1800);
		expect([checks(rig).length, stateOf(rig, S).down, stateOf(rig, S).passed]).toEqual([3, false, true]);
		await settled(rig, pending);
		await rig.clock.run(20_000);
		expect([checks(rig).length, stateOf(rig, S).down]).toEqual([3, false]);
	});

	it("H18b: a check is lost while a question beside it is answered: no second one, nothing noted, and a real death is still seen", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.dead.add(name("x"));
		server.checks = false;
		const start = rig.clock.now();
		const pending = question(rig, list, name("x"));
		await until(rig, start + 1600);
		await ask(rig, list, "beside");
		server.checks = true;
		await settled(rig, pending);
		await rig.clock.run(20_000);
		expect([checks(rig).length, stateOf(rig, S).down, stateOf(rig, S).passed]).toEqual([2, false, true]);
		await rig.clock.run(HOUR);
		server.up = false;
		const later = rig.clock.now();
		await ask(rig, list, "dead");
		await until(rig, later + 4500);
		expect(stateOf(rig, S).down).toBe(true);
	});

	it("H19: a living forwarder asked for four dead domains is never down", async () => {
		const rig = createRig();
		const server = serve(rig, S);
		const list = [route(S, { kind: "forward", zone: "." })];
		await settled(rig, question(rig, list, "living.example.com."));
		const dead = ["a.example.net.", "b.example.net.", "c.example.org.", "d.example.org."];
		for (const each of dead) server.dead.add(each);
		const seen = [];
		for (let round = 0; round < 5; round++) {
			for (const each of dead) {
				await rig.clock.run(2_500);
				await settled(rig, question(rig, list, each));
				seen.push(stateOf(rig, S).down);
			}
		}
		await rig.clock.run(20_000);
		expect([seen.length, seen.filter(Boolean).length, stateOf(rig, S).down, checks(rig).length > 10]).toEqual([20, 0, false, true]);
	});

	it("H20: a server that answers questions and never a check is never passed over and gets its full wait", async () => {
		const rig = createRig();
		const server = serve(rig, S);
		server.checks = false;
		const list = [route(S, { kind: "forward" })];
		const seen = [];
		for (let i = 0; i < 4; i++) {
			const out = await ask(rig, list, `a${i}`);
			await rig.clock.run(HOUR + 100_000);
			seen.push([out.took, out.error?.code, stateOf(rig, S).down, stateOf(rig, S).passed]);
		}
		expect(seen).toEqual(Array(4).fill([0, undefined, false, false]));
		server.dead.add(name("dead"));
		await ask(rig, list, "dead");
		await rig.clock.run(20_000);
		const from = rig.exchange.calls.length;
		await ask(rig, list, "living");
		expect([stateOf(rig, S).down, asked(rig, from).map((call) => call.timeout)]).toEqual([false, [1500]]);
	});

	it("H20: a server that answers no check is not passed over when the first question is for a dead name", async () => {
		const rig = createRig();
		const server = serve(rig, S);
		server.checks = false;
		server.dead.add(name("dead"));
		const list = [route(S, { kind: "forward" })];
		await ask(rig, list, "dead");
		await rig.clock.run(20_000);
		const down = stateOf(rig, S).down;
		const from = rig.exchange.calls.length;
		const out = await ask(rig, list, "living");
		expect([down, out.error?.code, asked(rig, from).map((call) => call.timeout)]).toEqual([false, undefined, [1500]]);
	});

	it("H20: the same when it is known only by another route and another side", async () => {
		const rig = createRig();
		const server = serve(rig, S);
		server.checks = false;
		server.dead.add(name("dead"));
		await ask(rig, [route(S, { kind: "forward" })], "living");
		await rig.clock.run(10_000);
		await ask(rig, [route(S, { kind: "forward", id: "b" })], "dead", { lan: false });
		await rig.clock.run(20_000);
		expect(rig.watch.status().map((each) => each.down)).toEqual([false, false]);
	});

	it("is down after two checks when it has never answered anything", async () => {
		const rig = createRig();
		serve(rig, S).up = false;
		await ask(rig, [route(S, { kind: "forward" })], "a");
		await rig.clock.run(1_000);
		expect([checks(rig).length, stateOf(rig, S).down, stateOf(rig, S).passed]).toEqual([2, true, false]);
	});

	it("is asked again a minute after a check that didn't pass, so that a server first heard by a question is still found dead", async () => {
		const rig = createRig();
		const server = serve(rig, S);
		server.up = false;
		const list = [route(S, { kind: "forward" })];
		await ask(rig, list, "a");
		await rig.clock.run(5_000);
		const down = stateOf(rig, S).down;
		// It returns, and a client's question is there before the next check.
		server.up = true;
		await ask(rig, list, "b");
		const heard = [stateOf(rig, S).down, stateOf(rig, S).passed];
		await rig.clock.run(60_000);
		await ask(rig, list, "c");
		await rig.clock.run(10);
		server.up = false;
		const start = rig.clock.now();
		await ask(rig, list, "dead");
		await until(rig, start + 8_000);
		expect([down, heard, stateOf(rig, S).down]).toEqual([true, [false, false], true]);
	});

	it("H22: the only server of a stub zone restarts for three minutes and is answered within 5 s of its return", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		for (let i = 0; i < 18; i++) {
			await ask(rig, list, `while${i}`);
			await rig.clock.run(10_000);
		}
		expect(stateOf(rig, S).down).toBe(true);
		server.up = true;
		await rig.clock.run(5_000);
		const out = await ask(rig, list, "after");
		expect([out.error?.code, out.took, stateOf(rig, S).down]).toEqual([undefined, 0, false]);
	});
});

describe("when a server is checked", () => {
	it("is checked with the first question, and once an hour while it is in use", async () => {
		const rig = createRig();
		serve(rig, S);
		const list = [route(S)];
		await ask(rig, list, "a");
		const first = checks(rig).length;
		for (let i = 0; i < 59; i++) {
			await rig.clock.run(60_000);
			await ask(rig, list, `b${i}`);
		}
		const hour = checks(rig).length;
		await rig.clock.run(70_000);
		await ask(rig, list, "c");
		await rig.clock.run(10);
		expect([first, hour, checks(rig).length]).toEqual([1, 1, 2]);
	});

	it("is not checked for a silence when something else came from it since that question left", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.dead.add(name("x"));
		const start = rig.clock.now();
		const pending = question(rig, list, name("x"));
		await rig.clock.run(100);
		await ask(rig, list, "beside");
		await until(rig, start + 1600);
		const first = checks(rig).length;
		await settled(rig, pending);
		// The second silence of the same question has nothing beside it.
		expect([first, checks(rig).length]).toEqual([1, 2]);
	});

	it("is checked for a silence that comes while another check runs, when that one shows nothing", async () => {
		const { rig, server, list } = await known();
		server.dead.add(name("x"));
		server.checks = false;
		const start = rig.clock.now();
		// Silent at 200, 600 and 1,400. The first silence has a check from 200 to 1,700.
		const pending = question(rig, list, name("x"));
		await until(rig, start + 300);
		await ask(rig, list, "beside");
		server.up = false;
		await settled(rig, pending);
		await until(rig, start + 8199);
		const before = stateOf(rig, S).down;
		await until(rig, start + 8200);
		expect([before, stateOf(rig, S).down, checks(rig).map((call) => call.at - start).slice(1)]).toEqual([false, true, [200, 5200, 6700]]);
	});

	it("is checked no more often than every 5 s", async () => {
		const { rig, server, list } = await known();
		server.dead.add(name("x"));
		server.dead.add(name("y"));
		await ask(rig, list, "x");
		await rig.clock.run(100);
		await ask(rig, list, "y");
		await rig.clock.run(100);
		const soon = checks(rig).length;
		await rig.clock.run(10_000);
		expect([soon, checks(rig).length]).toEqual([2, 3]);
	});

	it("is not down for a silence over a question whose wait was cut short", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.up = false;
		const before = checks(rig).length;
		const out = await ask(rig, list, "short", { deadline: 300 });
		await rig.clock.run(20_000);
		expect([out.error?.code, checks(rig).length - before, stateOf(rig, S).down]).toEqual(["timeout", 0, false]);
	});

	it("takes a server that can't be reached as silent", async () => {
		const rig = createRig();
		serve(rig, S);
		rig.exchange.refuse(S);
		await ask(rig, [route(S)], "a");
		await rig.clock.run(0);
		expect([checks(rig).length, stateOf(rig, S).down]).toEqual([2, true]);
	});

	it("takes a refusal of the check as passed", async () => {
		const rig = createRig();
		serve(rig, S).refuse = true;
		await ask(rig, [route(S)], "a");
		expect(stateOf(rig, S)).toMatchObject({ passed: true, down: false });
	});

	it("notes nothing when the check may not be sent", async () => {
		const rig = createRig({ may: (asked, server, call, real) => (asked.type === types.SOA ? "may" : real(asked, server, call)) });
		const server = serve(rig, S);
		server.up = false;
		await ask(rig, [route(S)], "a");
		await rig.clock.run(20_000);
		expect([checks(rig).length, stateOf(rig, S).down, stateOf(rig, S).passed]).toEqual([0, false, false]);
	});

	it("still has passed 20 hours after its last check, with another server asked meanwhile", async () => {
		const { rig } = await known();
		await rig.clock.run(20 * HOUR);
		serve(rig, T);
		await ask(rig, [route(T)], "other");
		expect([stateOf(rig, S)?.passed, stateOf(rig, S)?.down]).toEqual([true, false]);
	});

	it("forgets that a server passed only after a day of silent checks while it answers", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.checks = false;
		const seen = [];
		for (let i = 0; i < 26; i++) {
			await rig.clock.run(HOUR + 100_000);
			await ask(rig, list, `h${i}`);
			await rig.clock.run(20_000);
			seen.push(stateOf(rig, S)?.passed);
		}
		expect([seen[0], seen[20], seen[25], stateOf(rig, S).down]).toEqual([true, true, false, false]);
	});

	it("forgets it after a day as well when the silent checks have taken the server for down each time", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.checks = false;
		server.dead.add(name("gone"));
		const seen = [];
		for (let i = 0; i < 26; i++) {
			await rig.clock.run(HOUR);
			await ask(rig, list, "gone");
			await rig.clock.run(16_000);
			seen.push(stateOf(rig, S).down);
			await ask(rig, list, `living${i}`);
		}
		expect([seen.slice(0, 24).every(Boolean), seen.slice(24), stateOf(rig, S).passed]).toEqual([true, [false, false], false]);
	});

	it("does not forget that a server passed for two lost checks with no check for a day between them", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.checks = false;
		for (const wait of [HOUR + 100_000, 25 * HOUR]) {
			await rig.clock.run(wait);
			await ask(rig, list, `after${wait}`);
			await rig.clock.run(20_000);
		}
		expect([checks(rig).length, stateOf(rig, S).passed]).toEqual([3, true]);
	});

	it("checks again a minute later when the first check could not be sent and the question beside it was answered", async () => {
		let refuse = true;
		const rig = createRig({ may: (asked, server, call, real) => (refuse && asked.type === types.SOA ? "may" : real(asked, server, call)) });
		serve(rig, S);
		const seen = [];
		for (const [label, wait] of [
			["a", 0],
			["b", 59_000],
			["c", 1_000]
		]) {
			await rig.clock.run(wait);
			await ask(rig, [route(S)], label);
			refuse = false;
			seen.push([checks(rig).length, stateOf(rig, S).passed]);
		}
		expect(seen).toEqual([
			[0, false],
			[0, false],
			[1, true]
		]);
	});

	it("checks twice again after 5 s when the second check could not be sent", async () => {
		let refuse = false;
		const { rig, server, list } = await known({
			kind: "forward",
			may: (asked, to, call, real) => (refuse && asked.type === types.SOA ? "may" : real(asked, to, call))
		});
		server.up = false;
		const start = rig.clock.now();
		// One full wait and no second one, so that no other silence asks for a check.
		await ask(rig, list, "dead", { deadline: 1_700 });
		refuse = true;
		await until(rig, start + 4_000);
		refuse = false;
		await until(rig, start + 10_999);
		const before = stateOf(rig, S).down;
		await until(rig, start + 11_000);
		const at = checks(rig).map((call) => call.at - start);
		expect([before, stateOf(rig, S).down, at.slice(1)]).toEqual([false, true, [1_500, 8_000, 9_500]]);
	});

	it("asks for the zone the route has now", async () => {
		const { rig } = await known();
		await rig.clock.run(HOUR + 100_000);
		await ask(rig, [route(S, { zone: `sub.${ZONE}` })], "a.sub");
		expect(checks(rig).map((call) => wire.decode(call.data).questions[0].name.toLowerCase())).toEqual([ZONE, `sub.${ZONE}`]);
	});

	it("is not checked for an isolated call, nor for a walk apart, and neither changes anything", async () => {
		const rig = createRig();
		serve(rig, S).up = false;
		await ask(rig, [route(S)], "a", { isolated: true });
		await ask(rig, [{ ...route(S), origin: "none", learnt: "route#a" }], "b");
		await rig.clock.run(20_000);
		expect([checks(rig).length, tests(rig).length, rig.watch.status()]).toEqual([0, 0, []]);
	});
});

describe("passing over a server", () => {
	/** A forward zone with two servers, the first of them down. */
	async function two() {
		const rig = createRig();
		const first = serve(rig, S);
		const second = serve(rig, T, { answer: "203.0.113.81" });
		const list = [route(S, { kind: "forward" }), route(T, { kind: "forward" })];
		await ask(rig, list, "first");
		await rig.clock.run(10_000);
		first.up = false;
		const died = await ask(rig, list, "dead");
		await rig.clock.run(5_000);
		return { rig, first, second, list, died };
	}

	it("asks the other one without waiting, and copies the question to the one that is down once a minute", async () => {
		const { rig, list, died } = await two();
		expect([died.took, stateOf(rig, S).down]).toEqual([1500, true]);
		const seen = [];
		for (const [label, wait] of [
			["a", 0],
			["b", 1_000],
			["c", 61_000]
		]) {
			await rig.clock.run(wait);
			const from = rig.exchange.calls.length;
			const pending = question(rig, list, name(label));
			const out = await settled(rig, pending);
			seen.push([out.took, out.value?.server.address, asked(rig, from).map((call) => call.timeout), pending.call.exchanges]);
		}
		expect(seen).toEqual([
			[0, T, [1500], 2],
			[0, T, [], 1],
			[0, T, [1500], 2]
		]);
	});

	it("brings a server up with the reply to a copy, which nobody uses", async () => {
		const { rig, first, list } = await two();
		first.up = true;
		const out = await ask(rig, list, "a");
		await rig.clock.run(0);
		expect([out.value?.server.address, stateOf(rig, S).down]).toEqual([T, false]);
	});

	it("asks each of them once with 200 ms when all are down, and notes nothing for that silence", async () => {
		const rig = createRig();
		serve(rig, S).up = false;
		serve(rig, T).up = false;
		const list = [route(S, { kind: "forward" }), route(T, { kind: "forward" })];
		await ask(rig, list, "a");
		await rig.clock.run(6_000);
		expect(rig.watch.status().map((each) => each.down)).toEqual([true, true]);
		const from = rig.exchange.calls.length;
		const out = await ask(rig, list, "b");
		const each = [S, T].map((address) => asked(rig, from, address).map((call) => call.timeout));
		// Beside that each gets the question once a minute with the wait of a check.
		const twice = [1500, 200];
		expect([out.took, out.error?.code, each]).toEqual([400, "timeout", [twice, twice]]);
	});

	it("sends the question at once when all are down", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		await ask(rig, list, "a");
		await rig.clock.run(5_000);
		const from = rig.exchange.calls.length;
		const pending = question(rig, list, name("b"));
		const sentAtOnce = asked(rig, from).map((call) => call.timeout);
		await settled(rig, pending);
		expect(sentAtOnce).toEqual([1500, 200]);
	});

	it("finds a server that is down, answers no check and takes 300 ms, when it is the only one", async () => {
		const { rig, server, list } = await known({ kind: "forward" });
		server.up = false;
		await ask(rig, list, "a");
		await rig.clock.run(5_000);
		const before = stateOf(rig, S).down;
		server.up = true;
		server.checks = false;
		rig.exchange.delay(S, 300);
		const first = await ask(rig, list, "b");
		await rig.clock.run(200);
		const after = stateOf(rig, S).down;
		const second = await ask(rig, list, "c");
		expect([before, first.took, first.error?.code, after, second.took, second.error?.code]).toEqual([
			true,
			200,
			"timeout",
			false,
			300,
			undefined
		]);
	});

	it("is down for both sides: what a check showed about a machine doesn't depend on who asked", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		await ask(rig, list, "a");
		await rig.clock.run(5_000);
		expect(stateOf(rig, S).down).toBe(true);
		const out = await ask(rig, list, "b", { lan: false });
		expect(out.took).toBe(200);
	});

	it("brings a server up with any packet that counts, to whomever", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		await ask(rig, list, "a");
		await rig.clock.run(5_000);
		server.up = true;
		const out = await ask(rig, list, "b");
		expect([out.error?.code, stateOf(rig, S).down]).toEqual([undefined, false]);
	});
});

describe("limits and letting go", () => {
	it("stops checking after an hour without a question, with no timer and nothing down, and begins again with the next one", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		await ask(rig, list, "a");
		await rig.clock.run(HOUR + 100_000);
		const stopped = checks(rig).length;
		await rig.clock.run(HOUR);
		expect([checks(rig).length - stopped, rig.clock.pending(), stateOf(rig, S).down]).toEqual([0, 0, false]);
		await ask(rig, list, "b");
		await rig.clock.run(20_000);
		expect(checks(rig).length).toBeGreaterThan(stopped);
	});

	it("runs no more than 16 checks at once, and holds no question up", async () => {
		const rig = createRig();
		const dead = Array.from({ length: 40 }, (_, i) => route(`10.0.20.${i + 1}`, { zone: `z${i}.example.net.`, id: `z${i}` }));
		for (const each of dead) serve(rig, each.address).up = false;
		serve(rig, T);
		const pending = dead.map((each) => question(rig, [each], `a.${each.from.zone}`));
		await rig.clock.run(0);
		const living = await ask(rig, [route(T)], "living");
		let most = 0;
		for (let i = 0; i < 200; i++) {
			most = Math.max(most, checks(rig).filter((call) => call.ended === null).length);
			await rig.clock.run(100);
		}
		for (const each of pending) await settled(rig, each);
		const down = rig.watch.status().filter((each) => each.down).length;
		expect([living.took, most, down]).toEqual([0, 16, 40]);
	});

	it("has no timer and nothing running after stop, and takes up nothing more", async () => {
		const { rig, server, list } = await known();
		server.up = false;
		const pending = question(rig, list, name("a"));
		await rig.clock.run(500);
		expect(checks(rig).filter((call) => call.ended === null)).toHaveLength(1);
		rig.watch.stop();
		rig.back.stop();
		await settled(rig, pending);
		const before = rig.exchange.calls.length;
		await rig.clock.run(HOUR);
		expect([rig.exchange.running(), rig.clock.pending(), rig.exchange.calls.length - before, rig.watch.status()]).toEqual([0, 0, 0, []]);
		await ask(rig, list, "b");
		await rig.clock.run(20_000);
		expect([rig.watch.status(), rig.clock.pending()]).toEqual([[], 0]);
		expect(sent(rig, before).filter((line) => line.endsWith(" SOA"))).toEqual([]);
	});
});
