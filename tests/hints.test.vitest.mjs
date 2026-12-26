/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/hints.test.vitest.mjs
 *	@Date: 2026-12-25T08:50:31-08:00 (1798217431)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T08:50:31-08:00 (1798217431)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/hints.mjs: the built-in list, priming, the clock, waiting, probing, stopping. The design's rows carry their
 * numbers, the rules of the slice theirs.
 */

import { getEventListeners } from "node:events";
import { isIP } from "node:net";
import { describe, expect, it } from "vitest";
import { decode, types } from "./helpers/asking.mjs";
import {
	HINTED,
	HINTED4,
	HINTED6,
	HINTS,
	HOSTS,
	addressesOf,
	askedAddresses,
	createRootWorld,
	cutOf,
	gaps,
	packet,
	primingReply,
	questions,
	refuseAll,
	restoreAll,
	rootServer,
	serveAll,
	silenceAll,
	times,
	watch
} from "./helpers/root.mjs";
import { HINTS as BUILT_IN } from "../src/lib/hints.mjs";
import { limits } from "../src/lib/limits.mjs";

const NS = `. ${types.NS}`;
/** A world in which every hint and every address of the set answers with `fn`. */
function primable(options, fn = primingReply, addresses = addressesOf(HOSTS)) {
	const world = createRootWorld(options);
	serveAll(world, [...HINTED, ...addresses], fn);
	return world;
}
/** Start and let the first round finish. */
async function primed(options, fn, addresses) {
	const world = primable(options, fn, addresses);
	world.root.start();
	await world.clock.run(0);
	return world;
}

describe("the built-in list", () => {
	it("has 13 names with 26 different addresses, one of each family for each name", () => {
		expect(BUILT_IN.map((hint) => hint.host)).toEqual([..."abcdefghijklm"].map((letter) => `${letter}.root-servers.net.`));
		const addresses = BUILT_IN.flatMap((hint) => hint.addresses);
		expect(addresses.length).toBe(26);
		expect(new Set(addresses).size).toBe(26);
		expect(BUILT_IN.map((hint) => hint.addresses.map((address) => isIP(address)))).toEqual(Array(13).fill([4, 6]));
		expect(Object.isFrozen(BUILT_IN) && BUILT_IN.every((hint) => Object.isFrozen(hint.addresses))).toBe(true);
	});
});

describe("priming", () => {
	it("W15: asks another address when the first is silent, and takes the reply's set with no hint in it", async () => {
		const world = createRootWorld();
		let seen = 0;
		serveAll(world, HINTED, (query) => (seen++ === 0 ? null : primingReply(query)));
		world.root.start();
		await world.clock.run(1_000);
		const asked = askedAddresses(world);
		expect(asked.length, "W15: asks one more").toBe(2);
		expect(new Set(asked).size, "W15: asks another address").toBe(2);
		expect(world.root.cut(), "W15: the set holds no hint").toEqual(cutOf(HOSTS));
	});

	it("rule 2: asks `. NS` with DO and without RD, as a call inside", async () => {
		const world = await primed();
		expect(questions(world)).toEqual([NS]);
		const { dnssecOk } = decode(world.exchange.calls[0].data).edns;
		expect(dnssecOk, "rule 2: with DO").toBe(true);
		expect(world.store.entries().map((entry) => entry.side), "rule 2: as a call inside").toEqual(["inside"]);
	});

	it("rule 2: asks the hints in random order, the IPv4 ones first while neither family is known", async () => {
		const first = new Set();
		for (let seed = 1; seed <= 40; seed++) {
			const world = await primed({ seed });
			first.add(askedAddresses(world)[0]);
		}
		expect([...first].every((address) => HINTED4.includes(address)), "rule 2: IPv4 first while neither is known").toBe(true);
		expect(first.size, "rule 2: random order").toBeGreaterThan(2);
	});

	it("rule 2: asks the family with the better rank first", async () => {
		const first = [];
		for (let seed = 1; seed <= 20; seed++) {
			const world = primable({ seed });
			world.servers.families.answered(world.call(), rootServer(HINTED6[0]));
			world.root.start();
			await world.clock.run(0);
			first.push(askedAddresses(world)[0]);
		}
		expect(
			first.filter((address) => !HINTED6.includes(address)),
			"rule 2: the better family first"
		).toEqual([]);
	});

	it("rule 2: asks no IPv6 address with ipv6 off", async () => {
		const world = primable({ ipv6: "off" });
		refuseAll(world, HINTED4);
		world.root.start();
		await world.clock.run(0);
		expect(askedAddresses(world).sort(), "rule 2: no IPv6 with ipv6 off").toEqual([...HINTED4].sort());
	});

	it("rule 2: ends every call it begins, after a good round, a failed one and a probe", async () => {
		const world = await primed();
		expect([world.count.begin, world.count.end], "rule 2: a good round ends its call").toEqual([1, 1]);
		await world.root.probe(4);
		expect([world.count.begin, world.count.end], "rule 2: a probe ends its call").toEqual([2, 2]);
		const silent = createRootWorld();
		silenceAll(silent, HINTED);
		silent.root.start();
		await silent.clock.run(4_000);
		expect([silent.count.begin, silent.count.end], "rule 2: a failed round ends its call").toEqual([1, 1]);
	});

	it("rule 3: takes fewer than 13 names, and only the addresses of hosts among them", async () => {
		const two = HOSTS.slice(0, 2);
		const stray = { host: "stray.example.org.", addresses: ["203.0.113.200"] };
		const world = await primed({}, (query) => primingReply(query, { hosts: two, strays: [stray] }), addressesOf(two));
		expect(world.root.cut(), "rule 3: only addresses of the NS hosts").toEqual(cutOf(two));
	});

	/** The first address asked answers with `bad`, every other one well: the set must come from the second. */
	async function second(bad) {
		const world = createRootWorld();
		let seen = 0;
		serveAll(world, HINTED, (query) => (seen++ === 0 ? bad(query) : primingReply(query)));
		world.root.start();
		await world.clock.run(1_000);
		return world;
	}

	it("rule 3: goes on after NXDOMAIN", async () => {
		const world = await second((query) => primingReply(query, { rcode: 3, hosts: HOSTS.slice(0, 1) }));
		expect(world.root.cut(), "rule 3: NXDOMAIN isn't good").toEqual(cutOf(HOSTS));
	});

	it("rule 3: goes on after a reply without an NS record at the root", async () => {
		const world = await second((query) => primingReply(query, { owner: "example.com.", hosts: HOSTS.slice(0, 1) }));
		expect(world.root.cut(), "rule 3: the NS records are the root's").toEqual(cutOf(HOSTS));
	});

	it("rule 3: goes on after a reply without an address for any of the names", async () => {
		const bare = HOSTS.slice(0, 2).map(({ host }) => ({ host, addresses: [] }));
		const world = await second((query) => primingReply(query, { hosts: bare }));
		expect(world.root.cut(), "rule 3: a set needs an address").toEqual(cutOf(HOSTS));
	});

	it("rule 3: goes on after a reply without AA", async () => {
		// `ask.mjs` drops such a reply itself (lame), so this row is about the round going on; `genuine` has its own rows.
		const world = await second((query) => primingReply(query, { aa: false, hosts: HOSTS.slice(0, 1) }));
		expect(world.root.cut(), "rule 3: a reply without AA isn't taken").toEqual(cutOf(HOSTS));
	});

	it("rule 4: asks the addresses of the set it has, and replaces the set whole", async () => {
		const one = HOSTS.slice(0, 1);
		const next = [{ host: "ns9.example.net.", addresses: ["203.0.113.9"] }];
		const world = createRootWorld();
		serveAll(world, HINTED, (query) => primingReply(query, { hosts: one, ttl: 3_600 }));
		serveAll(world, addressesOf(one), (query) => primingReply(query, { hosts: next }));
		world.root.start();
		await world.clock.run(2_700_000);
		expect(askedAddresses(world).at(-1), "rule 4: asks the set's address").toBe("203.0.113.1");
		expect(world.root.cut(), "rule 4: the set is replaced").toEqual(cutOf(next));
	});

	it("keeps the set beside what else the store holds of the root", async () => {
		const world = primable();
		world.store.root.set({ keys: "kept" });
		world.root.start();
		await world.clock.run(0);
		expect(world.store.root.get(), "root: the keys survive").toEqual({ keys: "kept", cut: cutOf(HOSTS) });
	});
});

describe("by the clock", () => {
	it("rule 5: renews after 75 percent of the NS TTL, taken as at least an hour and at most a week", async () => {
		for (const [ttl, seconds] of [
			[60, 2_700],
			[0, 2_700],
			[3_600, 2_700],
			[7_200, 5_400],
			[31_536_000, 453_600]
		]) {
			const world = await primed({}, (query) => primingReply(query, { ttl }));
			await world.clock.run(seconds * 1000 - 1);
			expect(world.exchange.calls.length, `rule 5: not before ${seconds} s for a TTL of ${ttl}`).toBe(1);
			await world.clock.run(1);
			expect(world.exchange.calls.length, `rule 5: at ${seconds} s for a TTL of ${ttl}`).toBe(2);
		}
	});

	it("rule 5: after a failed round with a set tries again after 1 minute, doubling to 1 hour, and keeps the set", async () => {
		const world = await primed({}, (query) => primingReply(query, { ttl: 3_600 }));
		const everyone = [...HINTED, ...addressesOf(HOSTS)];
		refuseAll(world, everyone);
		await world.clock.run(2_700_000);
		await world.clock.run(4 * 3_600_000);
		const rounds = times(world, 1).slice(0, 9);
		expect(gaps(rounds), "rule 5: 1, 2, 4 ... 60 minutes").toEqual([60, 120, 240, 480, 960, 1920, 3600, 3600].map((s) => s * 1000));
		expect(world.root.cut(), "rule 5: the old set stays").toEqual(cutOf(HOSTS));
		const ready = watch(world.root.ready());
		await world.clock.run(0);
		expect(ready.value).toEqual(cutOf(HOSTS));
	});

	it("rule 5: asks the hints as well after a failed round, so that a set whose servers are gone is replaced", async () => {
		const gone = HOSTS.slice(0, 1);
		let hosts = gone;
		const world = createRootWorld();
		serveAll(world, HINTED, (query) => primingReply(query, { hosts, ttl: 3_600 }));
		refuseAll(world, addressesOf(gone));
		world.root.start();
		await world.clock.run(0);
		hosts = HOSTS.slice(1);
		await world.clock.run(2_700_000);
		expect([world.exchange.calls.length, askedAddresses(world).at(-1)], "rule 4: the renewal asks the set alone").toEqual([2, "203.0.113.1"]);
		expect(world.root.cut()).toEqual(cutOf(gone));
		await world.clock.run(60_000);
		expect(world.root.cut(), "rule 5: a set whose servers are gone is replaced").toEqual(cutOf(HOSTS.slice(1)));
	});

	it("rule 5: starts the pause again after a good round", async () => {
		const world = await primed({}, (query) => primingReply(query, { ttl: 3_600 }));
		const everyone = [...HINTED, ...addressesOf(HOSTS)];
		refuseAll(world, everyone);
		await world.clock.run(2_700_000 + 60_000);
		restoreAll(world, everyone);
		await world.clock.run(120_000);
		refuseAll(world, everyone);
		const from = world.exchange.calls.length;
		await world.clock.run(2_700_000 + 60_000);
		expect(gaps(times(world, from)), "rule 5: the pause starts again").toEqual([60_000]);
	});

	it("rule 5: starts the pause again after a stop", async () => {
		const world = await primed({}, (query) => primingReply(query, { ttl: 3_600 }));
		refuseAll(world, [...HINTED, ...addressesOf(HOSTS)]);
		// The renewal and two more rounds fail, so the pause has grown to 4 minutes.
		await world.clock.run(2_700_000 + 190_000);
		world.root.stop();
		const from = world.exchange.calls.length;
		world.root.start();
		await world.clock.run(60_000);
		expect(gaps(times(world, from)), "rule 5: the pause starts again after a stop").toEqual([60_000]);
	});

	it("rule 5: without a set tries every 5 s, not doubling", async () => {
		const world = createRootWorld();
		refuseAll(world, HINTED);
		world.root.start();
		await world.clock.run(60_000);
		expect(gaps(times(world)), "rule 5: every 5 s without a set").toEqual(Array(12).fill(5_000));
	});

	it("rule 5: has a set within 5 s of the network's return", async () => {
		const world = createRootWorld();
		serveAll(world, HINTED, primingReply);
		refuseAll(world, HINTED);
		world.root.start();
		await world.clock.run(27_000);
		expect(world.root.cut()).toBeNull();
		restoreAll(world, HINTED);
		await world.clock.run(5_000);
		expect(world.root.cut(), "rule 5: a set within 5 s").toEqual(cutOf(HOSTS));
	});

	it("does nothing at a second start", async () => {
		const world = await primed();
		world.root.start();
		await world.clock.run(0);
		expect(world.exchange.calls.length, "start: a second one does nothing").toBe(1);
	});
});

describe("waiting for the root", () => {
	it("C11: rejects with unready at its deadline while there is no root", async () => {
		const world = createRootWorld();
		silenceAll(world, HINTED);
		world.root.start();
		const at = world.clock.now();
		const ready = watch(world.root.ready({ deadline: at + 3_000 }));
		await world.clock.run(2_999);
		expect(ready.done, "C11: waits until the deadline").toBe(false);
		await world.clock.run(1);
		expect(ready.error?.code, "C11: unready at the deadline").toBe("unready");
	});

	it("rule 6: gives the set at once when there is one", async () => {
		const world = await primed();
		const ready = watch(world.root.ready({ deadline: world.clock.now() }));
		await world.clock.run(0);
		expect(ready.value, "rule 6: at once").toEqual(cutOf(HOSTS));
	});

	it("rule 6: waits for the running round and the ones after it", async () => {
		const world = createRootWorld();
		serveAll(world, HINTED, primingReply);
		refuseAll(world, HINTED);
		world.root.start();
		const ready = watch(world.root.ready({ deadline: world.clock.now() + 60_000 }));
		await world.clock.run(12_000);
		expect(ready.done).toBe(false);
		restoreAll(world, HINTED);
		await world.clock.run(3_000);
		expect(ready.value, "rule 6: gets the set of a later round").toEqual(cutOf(HOSTS));
		expect(world.clock.pending(), "rule 6: only the renewal is left").toBe(1);
	});

	it("rule 6: ends at its signal, and leaves no timer and no listener", async () => {
		const world = createRootWorld();
		refuseAll(world, HINTED);
		world.root.start();
		await world.clock.run(0);
		const controller = new AbortController();
		const ready = watch(world.root.ready({ deadline: world.clock.now() + 60_000, signal: controller.signal }));
		expect(world.clock.pending()).toBe(2);
		controller.abort();
		await world.clock.run(0);
		expect(ready.error?.code, "rule 6: unready at the signal").toBe("unready");
		expect(world.clock.pending(), "rule 6: no timer of the waiter left").toBe(1);
		const gone = watch(world.root.ready({ signal: controller.signal }));
		const late = watch(world.root.ready({ deadline: world.clock.now() }));
		await world.clock.run(0);
		expect([gone.error?.code, late.error?.code, world.clock.pending()]).toEqual(["unready", "unready", 1]);
	});

	it("rule 6: leaves no timer and no listener when it ends by a set or by its deadline", async () => {
		const world = createRootWorld();
		serveAll(world, HINTED, primingReply);
		refuseAll(world, HINTED);
		world.root.start();
		const a = new AbortController();
		const b = new AbortController();
		const short = watch(world.root.ready({ deadline: world.clock.now() + 2_000, signal: a.signal }));
		const long = watch(world.root.ready({ deadline: world.clock.now() + 60_000, signal: b.signal }));
		await world.clock.run(2_000);
		restoreAll(world, HINTED);
		await world.clock.run(3_000);
		expect([short.error?.code, long.done]).toEqual(["unready", true]);
		expect([getEventListeners(a.signal, "abort").length, getEventListeners(b.signal, "abort").length], "rule 6: no listener left").toEqual([0, 0]);
		expect(world.clock.pending(), "rule 6: no waiter's timer left").toBe(1);
	});

	it("rule 6: gives a call without a deadline the time of a call", async () => {
		const world = createRootWorld();
		silenceAll(world, HINTED);
		const ready = watch(world.root.ready());
		await world.clock.run(limits.call.time - 1);
		expect(ready.done).toBe(false);
		await world.clock.run(1);
		expect(ready.error?.code).toBe("unready");
		expect(world.clock.pending()).toBe(0);
	});

	it("rule 6: rejects at once after stop, those waiting and those who come", async () => {
		const world = createRootWorld();
		silenceAll(world, HINTED);
		world.root.start();
		const waiting = watch(world.root.ready({ deadline: world.clock.now() + 60_000 }));
		world.root.stop();
		const later = watch(world.root.ready({ deadline: world.clock.now() + 60_000 }));
		await world.clock.run(0);
		expect([waiting.error?.code, later.error?.code], "rule 6: rejected at once after stop").toEqual(["unready", "unready"]);
	});
});

describe("probing a family", () => {
	it("rule 11: asks one address of the family and takes a genuine reply", async () => {
		const world = primable();
		expect(await world.root.probe(6)).toBe(true);
		expect(askedAddresses(world).length).toBe(1);
		expect(HINTED6).toContain(askedAddresses(world)[0]);
		expect(questions(world)).toEqual([NS]);
	});

	it("rule 11: asks a second address after one lost packet", async () => {
		const world = createRootWorld();
		let seen = 0;
		serveAll(world, HINTED, (query) => (seen++ === 0 ? null : primingReply(query)));
		const probe = watch(world.root.probe(4));
		await world.clock.run(1_000);
		expect(probe.value, "rule 11: one lost packet").toBe(true);
		expect(new Set(askedAddresses(world)).size).toBe(2);
	});

	it("rule 11: gives false after two addresses without a genuine reply", async () => {
		// `ask.mjs` ends a SERVFAIL itself (rcode), so this row is about the count of addresses; `genuine` has its own rows.
		const world = createRootWorld();
		serveAll(world, HINTED, (query) => primingReply(query, { rcode: 2 }));
		const probe = watch(world.root.probe(4));
		await world.clock.run(1_000);
		expect([probe.value, world.exchange.calls.length]).toEqual([false, 2]);
	});

	it("rule 11: with ipv6 off it says no for IPv6 and sends nothing", async () => {
		const world = primable({ ipv6: "off" });
		expect([await world.root.probe(6), world.exchange.calls.length]).toEqual([false, 0]);
		expect(await world.root.probe(4)).toBe(true);
	});

	it("rule 11: sends nothing for a family without an address", async () => {
		const world = primable({ hints: HINTS.map(({ host, addresses }) => ({ host, addresses: addresses.slice(0, 1) })) });
		expect(await world.root.probe(6)).toBe(false);
		expect(world.exchange.calls.length).toBe(0);
	});

	it("rule 11: sends nothing when stopped", async () => {
		const world = primable();
		world.root.stop();
		expect(await world.root.probe(4)).toBe(false);
		expect(world.exchange.calls.length).toBe(0);
	});
});

describe("stopping", () => {
	it("rule 12: a round that was stopped changes nothing about the one begun after it", async () => {
		const tld = { address: "203.0.113.200", port: 53, origin: "public", route: null };
		const world = await primed({}, (query) => primingReply(query, { ttl: 3_600 }));
		silenceAll(world, [...HINTED, ...addressesOf(HOSTS)]);
		// Two root addresses that answer names of their own and never `. NS`.
		restoreAll(world, HINTED4.slice(0, 2));
		serveAll(world, HINTED4.slice(0, 2), (query) =>
			decode(query).questions[0].name === "." ? null : packet(query, { aa: false, ra: true })
		);
		serveAll(world, [tld.address], (query) => packet(query, { aa: false, ra: true }));
		const sent = (address) => world.exchange.calls.filter((call) => call.to.address === address).length;
		const checks4 = () => world.exchange.calls.filter((call) => !call.to.address.includes(":") && decode(call.data).questions[0].name === ".").length;
		const six = () => world.exchange.calls.filter((call) => call.to.address.includes(":")).length;
		const ask = (server, cut) => watch(world.ask.one(world.call(), { name: "nas.lan.example.com.", type: types.A, server, cut }));
		// The renewal's round is waiting for its reply.
		await world.clock.run(2_700_000);
		// A reply of a top-level domain's server is on its way, and two signs hold IPv4 and start its check.
		const held = world.exchange.hold(tld.address);
		ask(tld, "com.");
		const asked = checks4();
		for (const address of HINTED4.slice(0, 2)) ask(rootServer(address), ".");
		await world.clock.run(0);
		expect([sent(tld.address), checks4() - asked], "rule 12: the check is running, two asked").toEqual([1, 2]);
		world.root.stop();
		world.root.start();
		await world.clock.run(0);
		// The new check of IPv4 is running: the reply that now comes in starts no second one beside it, and the stopped check, whose
		// exchanges have ended, changes nothing.
		const before = checks4();
		held.release();
		await world.clock.run(0);
		expect(checks4(), "rule 12: no second check beside the running one").toBe(before);
		expect([world.root.family.shut(4), world.root.status().redirected]).toEqual([true, []]);
		// The stopped round and check, and the new ones, have ended.
		await world.clock.run(4_000);
		expect(world.count.end).toBe(world.count.begin);
		// The new round had no address to ask, since the set has IPv4 only: it failed as soon as it began.
		const rounds = six();
		await world.clock.run(55_000);
		expect(six()).toBe(rounds);
		await world.clock.run(1_100);
		expect(six() > rounds, "rule 12: the next try a minute after the new round failed").toBe(true);
	});

	it("rule 12: ends the running round and the probe, and leaves no timer and nothing running", async () => {
		const world = createRootWorld();
		silenceAll(world, HINTED);
		world.root.start();
		const probe = watch(world.root.probe(4));
		await world.clock.run(100);
		expect(world.exchange.running()).toBe(2);
		world.root.stop();
		await world.clock.run(0);
		expect(world.exchange.running(), "rule 12: nothing runs after stop").toBe(0);
		expect(probe.value).toBe(false);
		expect(world.clock.pending(), "rule 12: no timer after stop").toBe(0);
		const calls = world.exchange.calls.length;
		world.root.stop();
		await world.clock.run(60_000);
		expect([world.exchange.calls.length, world.clock.pending()]).toEqual([calls, 0]);
	});

	it("rule 12: clears the renewal's timer", async () => {
		const world = await primed();
		world.root.stop();
		expect(world.clock.pending(), "rule 12: the renewal's timer is cleared").toBe(0);
	});

	it("rule 12: keeps the set, and primes at once at the next start with its addresses", async () => {
		const world = await primed();
		world.root.stop();
		expect([world.root.cut(), world.root.status().ready]).toEqual([null, false]);
		expect(world.store.root.get().cut, "rule 12: the set stays").toEqual(cutOf(HOSTS));
		world.root.start();
		await world.clock.run(0);
		expect(world.exchange.calls.length).toBe(2);
		expect(addressesOf(HOSTS)).toContain(askedAddresses(world)[1]);
		expect(world.root.cut()).toEqual(cutOf(HOSTS));
	});

	it("privacy: every question it sends is `. NS`", async () => {
		const world = await primed({}, (query) => primingReply(query, { ttl: 3_600 }));
		await world.root.probe(4);
		await world.root.probe(6);
		refuseAll(world, addressesOf(HOSTS));
		await world.clock.run(3 * 3_600_000);
		expect(world.exchange.calls.length).toBeGreaterThan(10);
		expect([...new Set(questions(world))]).toEqual([NS]);
	});
});
