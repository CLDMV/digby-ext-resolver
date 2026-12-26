/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/resolver-random.test.vitest.mjs
 *	@Date: 2026-12-25T17:52:02-08:00 (1798249922)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T17:52:02-08:00 (1798249922)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The resolver as one thing, at random: questions from both sides, changes of the policy, the addresses and the
 * listeners, flush, stop and start, servers that die, each at any moment. A seed makes the same run again.
 */

import { describe, expect, it } from "vitest";
import {
	behind,
	createWorld,
	forwardTo,
	FWD,
	INTERFACES,
	LISTENERS,
	OURS,
	PLAIN,
	policy,
	ROOT,
	SECOND,
	tree,
	watched
} from "./helpers/resolving.mjs";
import { createRandom } from "./helpers/random.mjs";

const RUNS = 600;
const STEPS = 24;
/** A server of the tree that the listeners take for one of ours now and then. */
const MORE = PLAIN;

const POLICIES = {
	recursive: () => policy(),
	forward: () => forwardTo(FWD, SECOND),
	unchecked: () => policy({ validation: "off" }),
	unusable: () => forwardTo(),
	none: () => null
};
/** Longer than an old set is kept. */
const DRAINED = 11_000;

async function run(seed, met) {
	const draw = createRandom({ seed });
	const pick = (list) => list[draw.int(list.length)];
	const dead = new Set();
	const change = (message, about) => (dead.has(about.address) ? null : message);
	const world = createWorld({ texts: behind(tree(), FWD, SECOND), tree: { change }, seed });
	const calls = [];
	const log = [];
	/** What the run believes holds. */
	let wanted = "none";
	let listening = false;
	let applied = false;
	let stopped = false;
	/** Since when there is no set, null while there is one. */
	let without = world.clock.now();
	const oursSince = new Map([[OURS, 0]]);
	const forwarded = new Set();
	let checked = 0;
	let alone = -Infinity;

	const state = () => {
		const none = stopped || !listening || !applied || wanted === "none";
		if (!none) without = null;
		else without ??= world.clock.now();
	};
	/** Every packet since the last look. */
	const look = () => {
		if (dead.has(FWD) && dead.has(SECOND)) alone = world.clock.now();
		const now = world.clock.now();
		for (; checked < world.exchange.calls.length; checked++) {
			const call = world.exchange.calls[checked];
			const line = world.sent(checked)[0];
			const [to, name] = line.split(" ");
			if (oursSince.has(to)) expect([seed, "to ourselves", line]).toEqual([seed, "", ""]);
			// Both dead, or so shortly after that their check or a running call hasn't ended: Digby looks names up itself.
			if (forwarded.has(name) && to !== FWD && to !== SECOND && now > alone + 15_000) expect([seed, "past the forwarder", line, log]).toEqual([seed, "", "", []]);
			if (without !== null && call.at > without + DRAINED) expect([seed, "sent without a set", line, log]).toEqual([seed, "", "", []]);
		}
		return now;
	};
	const counted = (what) => {
		if (calls.some((each) => each.out.done === null)) met[what] = (met[what] ?? 0) + 1;
	};

	const events = {
		question: () => {
			const name = `q${calls.length}.${pick(["example.com.", "plain.com."])}`;
			if (wanted === "forward" && listening && applied && !stopped) forwarded.add(name);
			const client = pick(["inside", "outside"]);
			calls.push({ name, out: watched(world.resolve(name, { client })) });
		},
		policy: () => {
			counted("policy");
			wanted = pick(Object.keys(POLICIES));
			applied = true;
			stopped = false;
			world.apply(POLICIES[wanted]());
		},
		network: () => {
			counted("network");
			if (!applied || stopped) return;
			world.apply(POLICIES[wanted](), { interfaces: pick([INTERFACES, [...INTERFACES, { address: "203.0.113.130", prefix: 28 }]]) });
		},
		listeners: () => {
			counted("listeners");
			const more = draw.int(2) === 0;
			if (more) oursSince.set(MORE, 0);
			else oursSince.delete(MORE);
			listening = true;
			world.listen(more ? [...LISTENERS, { address: MORE, port: 53 }] : LISTENERS);
		},
		flush: () => {
			counted("flush");
			world.resolver.flush();
		},
		stop: () => {
			counted("stop");
			stopped = true;
			listening = false;
			applied = false;
			wanted = "none";
			world.resolver.stop();
		},
		die: () => {
			counted("die");
			const server = pick([FWD, SECOND, ROOT, PLAIN, "203.0.113.5"]);
			if (dead.has(server)) dead.delete(server);
			else dead.add(server);
		}
	};
	const weighted = ["question", "question", "question", "question", "question", "policy", "policy", "listeners", "listeners", "network", "flush", "stop", "die"];

	events.listeners();
	events.policy();
	state();
	for (let step = 0; step < STEPS; step++) {
		const what = pick(weighted);
		log.push(what);
		look();
		events[what]();
		if (what === "policy" || what === "stop" || what === "listeners") state();
		await world.clock.run(pick([0, 1, 50, 800, 4_000, 12_000]));
		look();
		// After a stop nothing at all is sent.
		if (what === "stop") {
			const mark = world.mark();
			await world.clock.run(pick([1, 60_000]));
			expect([seed, "after stop", world.sent(mark)]).toEqual([seed, "after stop", []]);
			look();
		}
	}
	dead.clear();
	await world.clock.run(120_000);
	look();
	expect([seed, calls.filter((each) => each.out.done === null).length]).toEqual([seed, 0]);
	expect([seed, world.resolver.status().servers?.running.total ?? 0]).toEqual([seed, 0]);
	world.resolver.stop();
	await world.clock.run(10_000);
	expect([seed, "timers", world.clock.pending()]).toEqual([seed, "timers", 0]);
	return { log: log.join(), calls: calls.length };
}

describe("the resolver at random", () => {
	it(`holds over ${RUNS} runs`, { timeout: 420_000 }, async () => {
		const met = {};
		const different = new Set();
		let questions = 0;
		for (let seed = 1; seed <= RUNS; seed++) {
			const out = await run(seed, met);
			different.add(out.log);
			questions += out.calls;
		}
		process.stdout.write(`resolver at random: ${different.size} different runs, ${questions} questions, met a running call: ${JSON.stringify(met)}\n`);
		expect(different.size).toBeGreaterThan(RUNS * 0.95);
		for (const what of ["policy", "listeners", "network", "flush", "stop", "die"]) expect([what, met[what] > 10]).toEqual([what, true]);
	});
});
