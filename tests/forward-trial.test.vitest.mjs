/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-trial.test.vitest.mjs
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
 * @fileoverview The test of a forwarder before it is saved (design 11.1) and what status says of the forwarders. All times are of
 * the test clock.
 */

import { describe, expect, it } from "vitest";
import { createAnchors } from "../src/lib/anchors.mjs";
import { createForwardStatus, createTrial } from "../src/lib/forward.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { isGlobal } from "../src/lib/servers.mjs";
import { createTime } from "../src/lib/time.mjs";
import { createVerify } from "../src/lib/verify.mjs";
import { direct } from "./helpers/anchors.mjs";
import { unsigned } from "./helpers/answering-signed.mjs";
import { settle } from "./helpers/asking.mjs";
import { forwarder } from "./helpers/forwarding.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createSigner } from "./helpers/sign.mjs";
import { delegate, SIGN, type } from "./helpers/trusting.mjs";
import { qname } from "./helpers/walking.mjs";
import { createRig, question, settled } from "./helpers/watching.mjs";
import { createSite, OURS } from "./helpers/zones.mjs";

const GOOD = "10.0.10.31";
const BARE = "10.0.10.32";
const ROUTER = "10.0.10.33";
const LOCAL = "10.0.10.34";
const RELAY = "10.0.10.35";
const PLAIN = "10.0.10.36";
const KEYS = "10.0.10.37";
const NOBODY = "10.0.10.39";
const ROOT = "198.51.100.1";
const COM = "198.51.100.2";

/**
 * A signed root and `com.`, served at the forwarders' addresses as well. BARE leaves the signatures out, KEYS refuses all
 * but the root's own records.
 */
function trialFor({ tcp = true, begun = () => {} } = {}) {
	const tree = {
		".": { at: [ROOT, GOOD, BARE, KEYS], zone: delegate("com.", "a.nic.com.", COM), sign: { algorithm: 8 } },
		"com.": { at: [COM, GOOD, BARE], zone: "", sign: SIGN }
	};
	const change = (message, about) => {
		if (!tcp && about.address === GOOD && about.transport === "tcp") return null;
		if (about.address === KEYS && about.name !== ".") return { ...message, rcode: 5, answers: [], authorities: [] };
		if (about.address !== BARE) return message;
		return { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) };
	};
	const site = createSite({ tree, watching: true, forwarders: { mode: "recursive" }, servers: { change } });
	const keys = createKeys({ run: direct });
	const time = createTime({ clock: site.clock });
	const anchors = createAnchors({
		ask: { ...site.ask, begin: (options) => (begun(options), site.ask.begin(options)) },
		root: { ready: async () => null },
		keys,
		verify: createVerify({ clock: time, keys, run: direct }),
		time,
		store: site.store,
		random: createRandom({ seed: 2 }),
		later: () => () => {},
		ds: [createSigner({ zone: ".", algorithm: 8, clock: site.clock, id: "." }).ds(2)],
		ipv6: "off"
	});
	const trial = createTrial({ clock: site.clock, back: site.back, own: site.where.own, anchors });
	const test = async (...addresses) => (await settle(site, trial.test({ to: addresses.map((address) => ({ address })) }))).value;
	const passes = (address, validation = "on") => trial.passes({ to: [{ address }], validation })?.reason ?? null;
	return { site, trial, test, passes };
}

/** The exchanges to an address. */
const to = (site, address) => site.exchange.calls.filter((call) => call.to.address === address);

describe("the test of a forwarder", () => {
	it("P20d: refuses a router that asks back, one that answers invalid. itself, and Digby's own address, without a packet", async () => {
		const { site, test, passes } = trialFor();
		forwarder(site, ROUTER).asks = true;
		Object.assign(forwarder(site, LOCAL), { asks: true, local: true });
		const out = await test(ROUTER, LOCAL, OURS);
		expect(out.map((each) => each.loop)).toEqual([true, true, true]);
		expect([to(site, OURS), passes(ROUTER), passes(OURS)]).toEqual([[], "loop", "loop"]);
		// Nothing is noted: no mark and no address of ourselves.
		expect([site.back.has(ROUTER), site.where.own.has({ address: ROUTER, port: 53 })]).toEqual([false, false]);
	});

	it("knows its own packet when it comes back from another address", async () => {
		const { site, test } = trialFor();
		forwarder(site, RELAY).relays = "10.0.10.77";
		expect((await test(RELAY))[0].loop).toBe(true);
	});

	it("gives what a server answers with, every call waited for as long as a check is", async () => {
		const waits = [];
		const { test } = trialFor({ begun: (options) => waits.push(options.wait) });
		const [good, bare, silent] = await test(GOOD, BARE, NOBODY);
		expect([good, bare, silent]).toEqual([
			{ address: GOOD, port: 53, reached: true, loop: false, dnssec: true, tcp: true, elapsed: expect.any(Number) },
			{ address: BARE, port: 53, reached: true, loop: false, dnssec: false, tcp: true, elapsed: expect.any(Number) },
			{ address: NOBODY, port: 53, reached: false, loop: false, dnssec: false, tcp: false, elapsed: null }
		]);
		// Also one still marked as asking us, which would otherwise get the shortest wait.
		expect(waits).toEqual([1500, 1500, 1500]);
	});

	it("takes a server as reached when it answers a name below com., whatever it does with the question for the root's keys", async () => {
		const { site, test, passes } = trialFor();
		forwarder(site, PLAIN).broken.add(".");
		const [plain, keys] = await test(PLAIN, KEYS);
		expect([plain.reached, plain.dnssec, passes(PLAIN), passes(PLAIN, "off")]).toEqual([true, false, "unsigned", null]);
		expect([keys.reached, keys.dnssec, passes(KEYS), passes(KEYS, "off")]).toEqual([false, true, "silent", "silent"]);
	});

	it("says when a server answers over UDP only", async () => {
		const { test } = trialFor({ tcp: false });
		const [out] = await test(GOOD);
		expect([out.reached, out.dnssec, out.tcp]).toEqual([true, true, false]);
	});

	it("F9: passes a list only when every server of it was tested in the last ten minutes, was reached and signs", async () => {
		const { site, test, passes, trial } = trialFor();
		const before = passes(GOOD);
		await test(GOOD, BARE, NOBODY);
		const tested = [passes(GOOD), passes(BARE), passes(BARE, "off"), passes(NOBODY)];
		const first = trial.passes({ to: [{ address: GOOD }, { address: BARE }], validation: "on" });
		await site.clock.run(590_000);
		const later = passes(GOOD);
		await site.clock.run(70_000);
		expect([before, tested, later, passes(GOOD)]).toEqual(["untested", [null, "unsigned", null, "silent"], null, "old"]);
		expect(first).toEqual({ address: BARE, port: 53, reason: "unsigned" });
	});
});

/** A rig with global forwarders at GOOD and BARE, and what status says of them. */
function statusFor(anchors = { state: "known", reason: null }) {
	const rig = createRig({ forwarders: [{ address: GOOD }, { address: BARE }] });
	const states = [GOOD, BARE].map((address) => forwarder(rig, address));
	const status = createForwardStatus({
		forward: rig.forward,
		servers: rig.servers,
		watch: rig.watch,
		back: rig.back,
		anchors: { status: () => anchors }
	});
	const list = () => rig.where.world({ name: "x.", address: () => null, lan: true, isolated: false }).list;
	const ask = (label) => settled(rig, question(rig, list(), `${label}.example.net.`));
	return { rig, state: states[0], status, ask };
}
const fine = (address) => ({ address, port: 53, down: false, away: false, reason: null, since: null, back: false });

describe("the rounds for the root's keys", () => {
	it("are no client's use of a forwarder: a silent one is asked by them and never checked", async () => {
		const rig = createRig({ forwarders: [{ address: GOOD }] });
		forwarder(rig, GOOD).up = false;
		const keys = createKeys({ run: direct });
		const time = createTime({ clock: rig.clock });
		const anchors = createAnchors({
			ask: rig.ask,
			root: { ready: async () => null },
			keys,
			verify: createVerify({ clock: time, keys, run: direct }),
			time,
			store: rig.store,
			random: createRandom({ seed: 3 }),
			later: (ms, fn) => {
				const id = rig.clock.timers.set(fn, ms);
				return () => rig.clock.timers.clear(id);
			},
			ipv6: "off",
			world: () => rig.where.world({ lan: true })
		});
		anchors.start();
		await rig.clock.run(600_000);
		anchors.stop();
		const sent = to(rig, GOOD).map((call) => qname(call.data));
		// The checks ask names below com.; a test name of back.mjs is below invalid.
		expect([sent.includes("."), sent.filter((name) => name.endsWith(".com."))]).toEqual([true, []]);
	});
});

describe("what status says of the forwarders", () => {
	it("takes what is known of the global forwarder, not of a route's server at the same address", () => {
		const entry = { address: GOOD, port: 53, mute: false, passed: true };
		const watched = [
			{ ...entry, global: true, down: false, away: true, since: 7 },
			{ ...entry, global: false, down: false, away: false, since: null }
		];
		const status = createForwardStatus({
			forward: { current: () => ({ mode: "forward", servers: [{ address: GOOD, port: 53 }] }) },
			servers: { down: () => false, away: (server) => isGlobal(server) && server.origin === "public", brief: () => false },
			watch: { status: () => watched },
			back: { has: () => false, since: () => null },
			anchors: { status: () => ({ state: "known", reason: null }) }
		});
		expect(status().servers).toEqual([{ ...fine(GOOD), away: true, reason: "rcode", since: 7 }]);
	});

	it("calls one down that asks back, though its checks are answered: what is asked next is decided by the same", () => {
		const watched = [{ address: GOOD, port: 53, global: true, mute: false, passed: true, down: false, away: false, since: null }];
		const status = createForwardStatus({
			forward: { current: () => ({ mode: "forward", servers: [{ address: GOOD, port: 53 }] }) },
			servers: { down: () => true, away: () => false, brief: () => true },
			watch: { status: () => watched },
			back: { has: () => true, since: () => 5 },
			anchors: { status: () => ({ state: "known", reason: null }) }
		});
		expect(status().servers).toEqual([{ ...fine(GOOD), down: true, reason: "loop", since: 5, back: true }]);
	});

	it("says nothing against ones that answer, and nothing at all when there are none", async () => {
		const { rig, status, ask } = statusFor();
		await ask("first");
		const held = status().servers;
		rig.forward.set({ mode: "recursive" });
		expect([held, status().servers]).toEqual([[fine(GOOD), fine(BARE)], []]);
	});

	it.each([
		["down", (state) => (state.up = false), { down: true, away: false, reason: "silent", back: false }],
		["away, silent", (state) => (state.internet = "silent"), { down: false, away: true, reason: "silent", back: false }],
		["away, answering", (state) => (state.internet = "servfail"), { down: false, away: true, reason: "rcode", back: false }],
		["asking back", (state) => (state.asks = true), { down: true, away: false, reason: "loop", back: true }]
	])("says since when one is %s", async (_, fail, expected) => {
		const { rig, state, status, ask } = statusFor();
		await ask("first");
		// Past the minute in which no second test name goes to a server.
		await rig.clock.run(70_000);
		const at = rig.clock.now();
		state.home.add("nas.example.net.");
		fail(state);
		for (const label of ["one", "two", "three"]) await ask(label);
		// A name it knows is asked all along, so that one without internet is heard and not down.
		for (let i = 0; i < 20; i++) {
			await ask("nas");
			await rig.clock.run(1_000);
		}
		const [server] = status().servers;
		expect(server).toMatchObject(expected);
		expect(server.since >= at && server.since <= rig.clock.now()).toBe(true);
	});

	it("does not call a router away that says SERVFAIL while names it knows are answered in between", async () => {
		const { rig, state, status, ask } = statusFor();
		await ask("first");
		await rig.clock.run(10_000);
		state.internet = "servfail";
		state.home.add("nas.example.net.");
		for (const label of ["one", "nas", "two", "nas", "three", "nas", "four"]) await ask(label);
		await rig.clock.run(20_000);
		expect(status().servers[0]).toEqual(fine(GOOD));
	});

	it.each([
		["with a key set in hand", { state: "known", reason: null }, true],
		["whose keys came without signatures", { state: "none", reason: "unsigned" }, false],
		["with no answer yet", { state: "none", reason: "unanswered" }, null]
	])("says of the root's keys: %s", (_, anchors, dnssec) => {
		expect(statusFor(anchors).status().dnssec).toBe(dnssec);
	});
});
