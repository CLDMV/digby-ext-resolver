/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-watch.test.vitest.mjs
 *	@Date: 2026-12-25T16:00:00-08:00 (1798243200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T16:00:00-08:00 (1798243200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is a global forwarder there (design 4.5): its checks, when it is down and when it is away, what a question does
 * meanwhile, and one that asks Digby back. All times are of the test clock.
 */

import { describe, expect, it } from "vitest";
import { checksOf, clientsOf, forwarder } from "./helpers/forwarding.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createRig, question, settled, until } from "./helpers/watching.mjs";
import { qname } from "./helpers/walking.mjs";

const A = "10.0.10.31";
const B = "10.0.10.32";
const name = (label) => `${label}.example.net.`;
const NAS = name("nas");

const listOf = (rig) => rig.where.world({ name: "x.", address: () => null, lan: true, isolated: false }).list;
const start = (rig, label) => question(rig, listOf(rig), name(label));
const ask = (rig, label) => settled(rig, start(rig, label));
const is = (rig, at = 0) => {
	const server = listOf(rig)[at];
	return { down: rig.servers.down(server), away: rig.servers.away(server) };
};
/** The waits of the exchanges of clients' names since `from`. */
const waits = (rig, from) => clientsOf(rig, from).map((call) => call.timeout);
/** One question: what came of it, how long it took, and the waits. */
async function went(rig, label) {
	const from = rig.exchange.calls.length;
	const out = await ask(rig, label);
	return { code: out.error?.code, took: out.took, waits: waits(rig, from) };
}

/** A rig with one global forwarder, known by one answered question ten seconds ago. */
async function known() {
	const rig = createRig({ forwarders: [{ address: A }] });
	const state = forwarder(rig, A);
	await ask(rig, "first");
	await rig.clock.run(10_000);
	return { rig, state };
}

const UP = { down: false, away: false };
const DOWN = { down: true, away: false };
const AWAY = { down: false, away: true };

describe("a dead forwarder", () => {
	it("H18: is down 4.5 s after the first silent question, costs 200 ms and is back within 5 s, the second time the same", async () => {
		const { rig, state } = await known();
		const rounds = [];
		for (let round = 0; round < 2; round++) {
			state.up = false;
			const at = rig.clock.now();
			const died = start(rig, `dead${round}`);
			await until(rig, at + 4499);
			const before = is(rig);
			await until(rig, at + 4500);
			const after = is(rig);
			await settled(rig, died);
			const later = new Set();
			for (let i = 0; i < 60; i++) {
				const out = await went(rig, `later${round}-${i}`);
				// Once a minute a copy goes with the wait of a check, too.
				later.add(`${out.code} ${out.took} ${out.waits.filter((wait) => wait !== 1500)}`);
				await rig.clock.run(800);
			}
			state.up = true;
			await rig.clock.run(5_000);
			const back = is(rig);
			const again = await went(rig, `again${round}`);
			rounds.push({ before, after, later: [...later], back, again: again.code });
			await rig.clock.run(600_000);
		}
		const round = { before: UP, after: DOWN, later: ["timeout 200 200"], back: UP, again: undefined };
		expect(rounds).toEqual([round, round]);
		expect(checksOf(rig, A).every((call) => call.timeout === 1500)).toBe(true);
	});

	it("H18b: one check that is lost beside an answered question proves nothing", async () => {
		const { rig, state } = await known();
		const at = rig.clock.now();
		const checked = checksOf(rig, A).length;
		state.checks = "ignore";
		state.dead.add(name("lost"));
		const lost = start(rig, "lost");
		await until(rig, at + 1600);
		state.checks = "as";
		rig.exchange.delay(A, 100);
		await ask(rig, "beside");
		await until(rig, at + 3050);
		const between = is(rig);
		await until(rig, at + 3200);
		expect([between, is(rig), checksOf(rig, A).length - checked]).toEqual([UP, UP, 2]);
		await settled(rig, lost);
		rig.exchange.delay(A, 0);
		await rig.clock.run(1_800_000);
		state.up = false;
		const later = rig.clock.now();
		const died = start(rig, "dead");
		await until(rig, later + 4499);
		const before = is(rig);
		await until(rig, later + 4500);
		expect([before, is(rig)]).toEqual([UP, DOWN]);
		await settled(rig, died);
	});

	it("H18c: one that lost its internet is away: its own names at once, others 200 ms and once, until a good check", async () => {
		const { rig, state } = await known();
		state.home.add(NAS);
		state.internet = "silent";
		const at = rig.clock.now();
		const first = start(rig, "x");
		const home = [];
		let late;
		let sent;
		for (let i = 1; i <= 4; i++) {
			await until(rig, at + i * 1000);
			home.push((await went(rig, "nas")).took);
			if (i === 3) {
				// Out when the server turns away: it isn't asked a second time.
				await until(rig, at + 3500);
				sent = rig.exchange.calls.length;
				late = start(rig, "w");
			}
		}
		await until(rig, at + 4499);
		const before = is(rig);
		await until(rig, at + 4500);
		const after = is(rig);
		await settled(rig, first);
		await settled(rig, late);
		const its = clientsOf(rig, sent).filter((call) => qname(call.data) === name("w"));
		expect(its.map((call) => call.timeout)).toEqual([1500]);
		const other = await went(rig, "y");
		const nas = await went(rig, "nas");
		expect([home, before, after, other, [nas.code, nas.took]]).toEqual([
			[0, 0, 0, 0],
			UP,
			AWAY,
			{ code: "timeout", took: 200, waits: [200] },
			[undefined, 0]
		]);
		state.internet = "on";
		await rig.clock.run(6_000);
		const back = await went(rig, "z");
		expect([is(rig), back]).toEqual([UP, { code: undefined, took: 0, waits: [1500] }]);
	});

	it("H18d: one that says SERVFAIL at once is checked after three names, is away and keeps its wait", async () => {
		const { rig, state } = await known();
		state.internet = "servfail";
		const checked = checksOf(rig, A).length;
		const count = () => checksOf(rig, A).length - checked;
		await ask(rig, "d1");
		await ask(rig, "d2");
		const two = count();
		await ask(rig, "d3");
		const three = [count(), is(rig)];
		await rig.clock.run(5_000);
		const second = [count(), is(rig)];
		const fourth = await went(rig, "d4");
		expect([two, three, second, fourth]).toEqual([0, [1, UP], [2, AWAY], { code: "failed", took: 0, waits: [1500] }]);
		state.internet = "on";
		await rig.clock.run(5_000);
		expect([count(), is(rig)]).toEqual([3, UP]);
	});

	it("H18d: a good reply in between starts the count anew", async () => {
		const { rig, state } = await known();
		for (const i of [1, 2, 3, 4, 5]) state.broken.add(name(`bad${i}`));
		const checked = checksOf(rig, A).length;
		for (const label of ["bad1", "bad2", "good", "bad3", "bad4"]) await ask(rig, label);
		const none = checksOf(rig, A).length - checked;
		await ask(rig, "bad5");
		expect([none, checksOf(rig, A).length - checked]).toEqual([0, 1]);
	});

	it("H18e: down and then heard: away at once, checked in the same moment, then neither", async () => {
		const { rig, state } = await known();
		state.up = false;
		const at = rig.clock.now();
		await ask(rig, "dead");
		await until(rig, at + 4600);
		const before = is(rig);
		state.up = true;
		state.checks = "ignore";
		const checked = checksOf(rig, A).length;
		const now = rig.clock.now();
		const out = await went(rig, "back");
		const sent = checksOf(rig, A).slice(checked);
		expect([before, out.code, is(rig), sent.map((call) => call.at - now)]).toEqual([DOWN, undefined, AWAY, [0]]);
		state.checks = "as";
		await rig.clock.run(8_000);
		expect(is(rig)).toEqual(UP);
	});

	it("an hour without a question ends what is known of one that is away", async () => {
		const { rig, state } = await known();
		state.internet = "servfail";
		for (const label of ["d1", "d2", "d3"]) await ask(rig, label);
		await rig.clock.run(5_000);
		const before = is(rig);
		await rig.clock.run(3_700_000);
		expect([before, is(rig)]).toEqual([AWAY, UP]);
	});
});

describe("a forwarder that is taken off the list", () => {
	it("one that is taken off the list is asked nothing more, and is as new when it comes back", async () => {
		const { rig, state } = await known();
		forwarder(rig, B);
		state.up = false;
		// It is down 4.5 s after the first silent question (H18), which ends before that.
		const at = rig.clock.now();
		await ask(rig, "dead");
		await until(rig, at + 4600);
		const before = is(rig);
		rig.forward.set({ mode: "forward", to: [{ address: B }] });
		const from = rig.exchange.calls.length;
		await rig.clock.run(60_000);
		const sent = rig.exchange.calls.length - from;
		state.up = true;
		rig.forward.set({ mode: "forward", to: [{ address: A }] });
		expect([before, sent, is(rig)]).toEqual([DOWN, 0, UP]);
	});
});

describe("a forwarder whose state changes at random", () => {
	/** What has to be known of it 20 seconds after a change at the latest, and how one more unknown name goes. */
	const MUST = {
		living: [UP, { code: undefined, took: 0, waits: [1500] }],
		dead: [DOWN, { code: "timeout", took: 200, waits: [200] }],
		away: [AWAY, { code: "timeout", took: 200, waits: [200] }],
		servfail: [AWAY, { code: "failed", took: 0, waits: [1500] }]
	};

	it("is told right by its checks after every change, and asked accordingly", async () => {
		const kinds = Object.keys(MUST);
		const wrong = [];
		for (let seed = 1; seed <= 40; seed++) {
			const random = createRandom({ seed });
			const { rig, state } = await known();
			state.home.add(NAS);
			const past = [];
			for (let phase = 0; phase < 5; phase++) {
				const kind = kinds[random.int(kinds.length)];
				past.push(kind);
				state.up = kind !== "dead";
				state.internet = kind === "away" ? "silent" : kind === "servfail" ? "servfail" : "on";
				const end = rig.clock.now() + 20_000 + random.int(20_000);
				for (let i = 0; rig.clock.now() < end; i++) {
					// A name it knows starts the count of refused ones anew: without one it is checked for them.
					if (kind !== "servfail") await ask(rig, "nas");
					await ask(rig, `n${phase}-${i}`);
					await rig.clock.run(800);
				}
				const seen = is(rig);
				const out = await went(rig, `last${phase}`);
				// Once a minute a copy goes to one that is down, with the wait of a check.
				if (kind === "dead") out.waits = out.waits.filter((wait) => wait !== 1500);
				const [its, how] = MUST[kind];
				if (JSON.stringify([seen, out]) !== JSON.stringify([its, how])) wrong.push(`${seed} ${past}: ${JSON.stringify([seen, out])}`);
			}
		}
		expect(wrong.slice(0, 10)).toEqual([]);
	}, 120_000);
});

describe("a forwarder that answers no check", () => {
	for (const checks of ["ignore", "refused"]) {
		it(`H20: checks ${checks}: never passed over and waited for in full, though its first question was for a dead domain`, async () => {
			const rig = createRig({ forwarders: [{ address: A }] });
			const state = forwarder(rig, A);
			state.checks = checks;
			state.dead.add(name("dead"));
			await ask(rig, "dead");
			await rig.clock.run(6_000);
			const seen = [is(rig)];
			const outs = new Set();
			for (let i = 0; i < 18; i++) {
				const out = await went(rig, `n${i}`);
				outs.add(`${out.code} ${out.took} ${out.waits}`);
				await rig.clock.run(10_000);
				seen.push(is(rig));
			}
			expect([[...outs], seen]).toEqual([["undefined 0 1500"], Array(19).fill(UP)]);
		});
	}

	it("H20: checks that fail for a day while it answers are forgotten: it isn't away any more", async () => {
		const { rig, state } = await known();
		state.home.add(NAS);
		state.internet = "silent";
		await ask(rig, "x");
		const seen = [];
		for (let half = 1; half <= 50; half++) {
			await ask(rig, "nas");
			await rig.clock.run(1_600);
			seen.push(is(rig));
			await rig.clock.run(1_798_400);
		}
		expect([seen[45], seen[49]]).toEqual([AWAY, UP]);
	}, 120_000);

	it("H20: the first of two keeps its place", async () => {
		const rig = createRig({ forwarders: [{ address: A }, { address: B }] });
		const [first] = [forwarder(rig, A), forwarder(rig, B)];
		first.checks = "ignore";
		first.dead.add(name("dead"));
		await ask(rig, "dead");
		await rig.clock.run(6_000);
		const seen = [];
		for (let i = 0; i < 5; i++) {
			seen.push((await ask(rig, `n${i}`)).value.server.address);
			await rig.clock.run(10_000);
		}
		expect([seen, is(rig)]).toEqual([Array(5).fill(A), UP]);
	});
});

describe("a forwarder that asks Digby back", () => {
	it("P20f: is down for everybody, the second answers at once, and after two hours without it is up", async () => {
		const rig = createRig({ forwarders: [{ address: A }, { address: B }] });
		const [first] = [forwarder(rig, A), forwarder(rig, B)];
		first.asks = true;
		const one = await ask(rig, "one");
		const two = await ask(rig, "two");
		expect([one.value?.server.address, two.value?.server.address, two.took, is(rig).down, is(rig, 1).down]).toEqual([B, B, 0, true, false]);
		first.asks = false;
		await rig.clock.run(7_300_000);
		const later = await ask(rig, "later");
		expect([is(rig), later.value.server.address]).toEqual([UP, A]);
	});

	it("P20f: alone, a question ends within 200 ms", async () => {
		const rig = createRig({ forwarders: [{ address: A }] });
		forwarder(rig, A).asks = true;
		await ask(rig, "one");
		const out = await went(rig, "two");
		expect([is(rig).down, out.took <= 200, out.waits.includes(200)]).toEqual([true, true, true]);
	});

	it("P20f: two ports of one address are two forwarders", async () => {
		const rig = createRig({ forwarders: [{ address: A }, { address: A, port: 5353 }] });
		forwarder(rig, A).asks = true;
		forwarder(rig, A, { port: 5353 });
		await ask(rig, "one");
		const two = await ask(rig, "two");
		expect([is(rig).down, is(rig, 1).down, two.value?.server.port]).toEqual([true, false, 5353]);
	});

	it("P20g: it is not sent what came from its own address", async () => {
		const world = (rig) => {
			const address = () => null;
			const options = { route: null, lan: true, isolated: false, asker: A, address };
			rig.where.start("x.example.net.", options);
			return () => rig.where.world({ name: "x.example.net.", address, lan: true, isolated: false }).list.map((server) => server.address);
		};
		const lists = [];
		for (const forwarders of [[A, B], [A]]) {
			const rig = createRig({ forwarders: forwarders.map((address) => ({ address })) });
			forwarder(rig, A).asks = true;
			forwarder(rig, B);
			await ask(rig, "one");
			const list = world(rig);
			try {
				lists.push(list());
			} catch (err) {
				lists.push(err.code);
			}
		}
		expect(lists).toEqual([[B], "loop"]);
	});
});
