/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-silent.test.vitest.mjs
 *	@Date: 2026-12-25T19:00:00-08:00 (1798254000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:00:00-08:00 (1798254000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A forwarder that has never answered a check, since it drops names it doesn't know, and dies (digby#153). All times
 * are of the test clock.
 */

import { describe, expect, it } from "vitest";
import { createForwardStatus } from "../src/lib/forward.mjs";
import { wire } from "./helpers/codec.mjs";
import { clientsOf, forwarder } from "./helpers/forwarding.mjs";
import { qname } from "./helpers/walking.mjs";
import { createRig, question, sent, settled } from "./helpers/watching.mjs";

const A = "10.0.10.31";
const B = "10.0.10.32";
const UP = { down: false };
const DOWN = { down: true };
const types = wire.constants.type();
const name = (label) => `${label}.example.net.`;

const listOf = (rig) => rig.where.world({ name: "x.", address: () => null, lan: true, isolated: false }).list;
const start = (rig, label, type) => question(rig, listOf(rig), name(label), type === undefined ? {} : { type });
const ask = (rig, label, type) => settled(rig, start(rig, label, type));
const is = (rig, at = 0) => ({ down: rig.servers.down(listOf(rig)[at]) });
/**
 * One question: what came of it, how long it took, who answered and the waits of its exchanges. A server that is down is also sent a
 * copy of a client's question, once a minute, with the full wait: that is the 1500 before a 200.
 */
async function went(rig, label) {
	const from = rig.exchange.calls.length;
	const out = await ask(rig, label);
	const waits = clientsOf(rig, from)
		.filter((call) => qname(call.data) === name(label))
		.map((call) => call.timeout);
	// Who was sent it, and with which wait.
	const asked = clientsOf(rig, from)
		.filter((call) => qname(call.data) === name(label))
		.map((call) => `${call.to.address} ${call.timeout}`);
	return { asked, code: out.error?.code, took: out.took, by: out.value?.server.address, waits };
}
/** The names one after the other, three seconds apart, and what is said of the first forwarder after each. */
async function each(rig, labels) {
	const seen = [];
	for (const label of labels) {
		await ask(rig, label);
		seen.push(is(rig).down);
		await rig.clock.run(3_000);
	}
	return seen;
}

/** A rig whose forwarders drop every made-up name, each known by one answered question ten seconds ago. */
async function known(...addresses) {
	const list = addresses.length === 0 ? [A] : addresses;
	const rig = createRig({ forwarders: list.map((address) => ({ address })) });
	const states = list.map((address) => Object.assign(forwarder(rig, address), { checks: "ignore" }));
	await ask(rig, "first");
	await rig.clock.run(10_000);
	return { rig, state: states[0], states };
}

const FIVE = ["a", "b", "c", "d", "e"];

describe("a forwarder that drops made-up names and dies", () => {
	it("is down with the fifth name it leaves unanswered, and the sixth doesn't wait for it", async () => {
		const { rig, state } = await known();
		state.up = false;
		expect(await each(rig, FIVE)).toEqual([false, false, false, false, true]);
		const out = await went(rig, "f");
		expect([out.code, out.took, out.waits]).toEqual(["timeout", 200, [1500, 200]]);
	});

	it("is not down from names within one second, however many, and is with one ten seconds later", async () => {
		const { rig, state } = await known();
		state.up = false;
		const burst = [..."abcdefgh"].map((label) => start(rig, label));
		await rig.clock.run(2_000);
		for (const asked of burst) await settled(rig, asked);
		const after = is(rig);
		await rig.clock.run(9_000);
		await ask(rig, "i");
		expect([after, is(rig)]).toEqual([UP, DOWN]);
	});

	it("counts names, not questions: one name's kinds and repeats are one", async () => {
		const { rig, state } = await known();
		state.up = false;
		for (const type of [types.A, types.AAAA, types.HTTPS, types.A]) {
			await ask(rig, "a", type);
			await rig.clock.run(3_000);
		}
		expect([await each(rig, ["b", "c", "d"]), await each(rig, ["e"])]).toEqual([[false, false, false], [true]]);
	});

	it.each([
		["an answer", () => {}],
		["a SERVFAIL", (state) => state.broken.add(name("back"))]
	])("starts anew with %s", async (_, how) => {
		const { rig, state } = await known();
		state.up = false;
		const before = await each(rig, FIVE.slice(0, 4));
		state.up = true;
		how(state);
		await ask(rig, "back");
		state.up = false;
		const after = await each(rig, ["f", "g", "h", "i"]);
		expect([before, after]).toEqual([Array(4).fill(false), Array(4).fill(false)]);
	});

	it("comes back without a client: its check asks the root's SOA, which it has to know", async () => {
		const { rig, state } = await known();
		state.up = false;
		await each(rig, FIVE);
		const from = rig.exchange.calls.length;
		await rig.clock.run(20_000);
		const asked = sent(rig, from);
		state.up = true;
		await rig.clock.run(5_500);
		expect([asked.length > 2, asked.every((line) => line === `${A} . SOA`), is(rig)]).toEqual([true, true, UP]);
		// What a SOA got says nothing about made-up names: it is still judged by its clients' names.
		state.up = false;
		await rig.clock.run(3_000);
		expect(await each(rig, ["f", "g", "h", "i", "j"])).toEqual([false, false, false, false, true]);
	});

	it("comes back the same way when it was off from the start", async () => {
		const rig = createRig({ forwarders: [{ address: A }] });
		const state = Object.assign(forwarder(rig, A), { checks: "ignore", up: false });
		await ask(rig, "first");
		await rig.clock.run(10_000);
		const before = is(rig);
		state.up = true;
		await rig.clock.run(5_500);
		expect([before, is(rig)]).toEqual([DOWN, UP]);
	});

	it("holds no name after a reply, nor one that was asked before it", async () => {
		const { rig, state } = await known();
		const held = () => rig.servers.watched.find(listOf(rig)[0]).quiet?.names.size ?? null;
		state.up = false;
		await each(rig, FIVE.slice(0, 4));
		const four = held();
		state.up = true;
		state.dead.add(name("slow"));
		const slow = start(rig, "slow");
		await rig.clock.run(100);
		await ask(rig, "back");
		const none = held();
		// The first wait for the slow one is over, a second one isn't.
		await rig.clock.run(1_450);
		expect([four, none, held()]).toEqual([4, null, null]);
		await settled(rig, slow);
	});

	it("is up with the first reply to a client, not the fifth", async () => {
		const { rig, state } = await known();
		state.up = false;
		await each(rig, FIVE);
		state.up = true;
		const out = await went(rig, "f");
		expect([out.code, out.waits, is(rig)]).toEqual([undefined, [1500, 200], UP]);
	});

	it("says since when, and that it is silent", async () => {
		const { rig, state } = await known();
		const from = rig.clock.now();
		state.up = false;
		await each(rig, FIVE);
		const status = createForwardStatus({
			forward: rig.forward,
			servers: rig.servers,
			watch: rig.watch,
			back: rig.back,
			anchors: { status: () => ({ state: "none", reason: null }) }
		});
		const [server] = status().servers;
		expect([server.down, server.reason, server.since > from, server.since <= rig.clock.now()]).toEqual([true, "silent", true, true]);
	});

	it("is forgotten after an hour in which nobody asked it", async () => {
		const { rig, state } = await known();
		state.up = false;
		await each(rig, FIVE);
		await rig.clock.run(3_700_000);
		expect(is(rig)).toEqual(UP);
	});

	it("holds five names of it and no more", async () => {
		const { rig, state } = await known();
		state.up = false;
		const burst = [..."abcdefghijkl"].map((label) => start(rig, label));
		for (const asked of burst) await settled(rig, asked);
		expect(rig.servers.watched.find(listOf(rig)[0]).quiet.names.size).toBe(5);
	});
});

describe("forwarders that are not judged by their names", () => {
	it("one that only drops names it doesn't know is never down, with twenty it knows in between", async () => {
		const { rig, state } = await known();
		const seen = [];
		for (let i = 0; i < 20; i++) {
			state.dead.add(name(`no${i}`));
			await ask(rig, `no${i}`);
			await ask(rig, `yes${i}`);
			seen.push(is(rig).down);
			await rig.clock.run(3_000);
		}
		expect(seen).toEqual(Array(20).fill(false));
	});

	it("one that answers checks is not down from names it leaves unanswered", async () => {
		const rig = createRig({ forwarders: [{ address: A }] });
		const state = forwarder(rig, A);
		await ask(rig, "first");
		await rig.clock.run(10_000);
		const labels = [..."abcdefgh"];
		for (const label of labels) state.dead.add(name(label));
		const seen = [];
		for (const label of labels) {
			await ask(rig, label);
			// Nothing is held of its names at all, also before the next check is answered.
			seen.push([is(rig).down, rig.servers.watched.find(listOf(rig)[0]).quiet ?? null]);
			await rig.clock.run(3_000);
		}
		expect(seen).toEqual(Array(8).fill([false, null]));
	});
});

describe("two that drop made-up names", () => {
	it("the first dies: after five names the next one is answered at once by the second", async () => {
		const { rig, state } = await known(A, B);
		state.up = false;
		await each(rig, FIVE);
		const out = await went(rig, "f");
		// The first of the two is the copy.
		expect([out.code, out.took, out.by, out.asked]).toEqual([undefined, 0, B, [`${A} 1500`, `${B} 1500`]]);
	});

	it("the line is gone: both are down, each asked once and briefly, and one reply brings one back", async () => {
		const { rig, states } = await known(A, B);
		// The second has been heard too, so that it is judged the same way.
		states[0].dead.add(name("zero"));
		await ask(rig, "zero");
		await rig.clock.run(10_000);
		for (const state of states) state.up = false;
		await each(rig, FIVE);
		const gone = await went(rig, "f");
		expect([is(rig, 0), is(rig, 1), gone.code, gone.waits]).toEqual([DOWN, DOWN, "timeout", [1500, 200, 200]]);
		states[1].up = true;
		const back = await went(rig, "g");
		expect([back.by, is(rig, 0), is(rig, 1)]).toEqual([B, DOWN, UP]);
	});
});
