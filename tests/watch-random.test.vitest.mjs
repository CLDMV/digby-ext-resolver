/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/watch-random.test.vitest.mjs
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
 * @fileoverview Random lives of one to three servers of a zone over half an hour of the test clock each, against a plain model that
 * knows who is really dead. Every seed is printed with what fails. A server dies and returns, keeps silent about some names, answers
 * no check, or asks us for what we ask it; a stranger sends queries for the names that run.
 */

import { describe, expect, it } from "vitest";
import { createRandom } from "./helpers/random.mjs";
import { wire } from "./helpers/codec.mjs";
import { respond } from "./helpers/walking.mjs";
import {
	HEX,
	ZONE,
	createRig,
	question,
	queryFor,
	reasked,
	route,
	serve,
	stateOf,
	types
} from "./helpers/watching.mjs";

const LIFE = 30 * 60_000;
const STRANGER = "198.51.100.66";
/** A down server is checked every 5 s, so it is up again this long after its return, at the latest. */
const UP = 5_000;
/** From the first question it leaves unanswered: a check 5 s after the last one at the latest, and two of 1.5 s. */
const DOWN = 8_000;

/** One life. `options` as createRig takes them. Returns what broke a rule, and how often each thing happened. */
async function life(seed, options) {
	const chance = createRandom({ seed });
	const rig = createRig({ seed, ...options });
	const kind = chance.int(2) === 0 ? "forward" : "stub";
	const count = 1 + chance.int(3);
	const broken = [];
	const seen = { questions: 0, down: 0, up: 0, back: 0, copies: 0 };
	const running = new Set();
	/** What each exchange is, read once: "check", "test" or "plain". */
	const kinds = [];
	const open = new Set();
	const read = () => {
		while (kinds.length < rig.exchange.calls.length) {
			const call = rig.exchange.calls[kinds.length];
			const asked = wire.decode(call.data).questions[0];
			const is = asked.type === types.SOA ? "check" : HEX.test(asked.name.toLowerCase()) ? "test" : "plain";
			if (is === "check") open.add(call);
			kinds.push(is);
		}
		for (const call of open) if (call.ended !== null) open.delete(call);
	};

	const servers = Array.from({ length: count }, (_, i) => {
		const address = `10.0.10.${31 + i}`;
		const state = serve(rig, address);
		const server = { address, state, list: route(address, { kind }), asksBack: chance.int(5) === 0, since: rig.clock.now(), down: false };
		state.checks = chance.int(5) !== 0;
		// Once a check has passed, this server is one that can be taken for down.
		if (chance.int(3) === 0) for (let k = 0; k < 4; k++) state.dead.add(`dead${k}.${ZONE}`);
		if (server.asksBack) {
			state.back = (name, query) => {
				const result = rig.back.arrived(reasked(query), { address });
				if (result === "back") seen.back++;
				return result === "back" ? respond(query, { rcode: 2 }) : null;
			};
		}
		return server;
	});
	const list = servers.map((server) => server.list);
	const gap = Math.floor(60_000 / (1 + chance.int(60)));
	const end = rig.clock.now() + LIFE;
	const fail = (what) => broken.push(`seed ${seed} at ${rig.clock.now()}: ${what}`);

	while (rig.clock.now() < end) {
		for (const server of servers) {
			if (chance.int(Math.ceil(120_000 / gap)) !== 0) continue;
			server.state.up = !server.state.up;
			server.since = rig.clock.now();
			server.passed = stateOf(rig, server.address)?.passed === true;
			server.sent = [];
		}

		const label = chance.int(6) === 0 ? `dead${chance.int(4)}` : `n${seen.questions}`;
		const name = `${label}.${ZONE}`;
		const start = rig.clock.now();
		const first = rig.exchange.calls.length;
		seen.questions++;
		const asked = question(rig, list, name);
		running.add(asked);
		asked.promise.finally(() => running.delete(asked));

		// No question waits for a check: what it sends goes out as it comes.
		read();
		const own = rig.exchange.calls.slice(first).filter((call, i) => kinds[first + i] === "plain");
		/** A question whose exchange was running already joins it and sends nothing of its own. */
		const joined =
			own.length === 0 &&
			rig.exchange.calls.some((call) => call.ended === null && wire.decode(call.data).questions[0].name.toLowerCase() === name);
		if (!joined && (own.length === 0 || own.some((call) => call.at !== start))) fail(`the question for ${name} waited`);
		seen.copies += own.length > 1 ? own.length - 1 : 0;
		for (const call of own) {
			for (const server of servers) if (call.to.address === server.address) server.sent?.push(call);
		}

		// Nobody but a marked server gets "back": not a stranger, and not a server that never asks us.
		const quiet = servers.filter((server) => !server.asksBack).map((server) => server.address);
		const from = quiet.length > 0 && chance.int(2) === 0 ? quiet[chance.int(quiet.length)] : STRANGER;
		if (chance.int(4) === 0 && rig.back.arrived(queryFor(name, { id: chance.int(65536) }), { address: from }) === "back") {
			fail(`${from} got "back"`);
		}

		await rig.clock.run(1 + chance.int(2 * gap));
		const now = rig.clock.now();
		for (const server of servers) {
			const down = stateOf(rig, server.address)?.down === true;
			if (down && !server.down) seen.down++;
			if (!down && server.down) seen.up++;
			server.down = down;
			const alive = server.state.up;
			if (alive && server.state.checks && down && now - server.since > UP) fail(`${server.address} alive ${now - server.since} ms is down`);
			if (!alive && server.passed && !down) {
				// The first question it was sent since it died, with the full wait behind it.
				const unanswered = server.sent.find((call) => call.ended === "timeout" && (kind === "stub" || call.timeout === 1_500));
				if (unanswered !== undefined && now - unanswered.at > DOWN) fail(`${server.address} dead since ${unanswered.at} is not down`);
			}
			read();
			const checking = [...open].filter((call) => call.to.address === server.address).length;
			if (checking > 1) fail(`${server.address} has ${checking} checks at once`);
			if (rig.back.has(server.address, 53) && !server.asksBack) fail(`${server.address} is marked`);
		}
	}
	rig.watch.stop();
	rig.back.stop();
	while (running.size > 0) await rig.clock.run(1_000);
	if (rig.clock.pending() !== 0) fail("a timer is left");
	return { broken, seen };
}

/** Every timer of the checks ten times as long: the built-in fault. */
const slow = {
	clockOfWatch: (clock) => ({ now: clock.now, timers: { set: (fn, ms) => clock.timers.set(fn, ms * 10), clear: clock.timers.clear } })
};

describe("random lives of the servers of a zone", () => {
	it("300 seeds: no living server stays down, every dead one that passed is down in time, and nobody unmarked gets back", async () => {
		const total = { questions: 0, down: 0, up: 0, back: 0, copies: 0 };
		const broken = [];
		for (let seed = 1; seed <= 300; seed++) {
			const out = await life(seed);
			broken.push(...out.broken);
			for (const key of Object.keys(total)) total[key] += out.seen[key];
			if (broken.length > 0) break;
		}
		console.log(`random lives, seeds 1 to 300: ${JSON.stringify(total)}`);
		expect(broken.slice(0, 5)).toEqual([]);
		expect(Object.values(total).every((value) => value > 100)).toBe(true);
	}, 600_000);

	it("finds a built-in fault: with the checks ten times too slow, a living server stays down", async () => {
		const broken = [];
		for (let seed = 1; seed <= 20 && broken.length === 0; seed++) broken.push(...(await life(seed, slow)).broken);
		console.log(`random lives with the fault: ${broken[0]}`);
		expect(broken.some((each) => each.includes("is down"))).toBe(true);
	}, 120_000);
});
