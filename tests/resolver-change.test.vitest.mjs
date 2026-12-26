/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/resolver-change.test.vitest.mjs
 *	@Date: 2026-12-25T17:51:37-08:00 (1798249897)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T17:51:37-08:00 (1798249897)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A change, a flush and a stop of the resolver (R12): a whole new set of parts, the old one finishing its calls.
 * "Sent" is a packet to any server; a new set that resolves by itself asks the root for its servers once.
 */

import { describe, expect, it } from "vitest";
import {
	behind,
	came,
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
	watched,
	WWW
} from "./helpers/resolving.mjs";

const forwarding = (more = {}) => createWorld({ texts: behind(tree(), FWD, SECOND), ...more });
const HELD = [["unready"], ["unready"]];

/** A call that waits for a check of a signature: the set is running, its keys are in. */
async function held(world, name) {
	world.hold = true;
	const call = watched(world.resolve(name));
	await world.clock.run(0);
	expect(call.done).toBe(null);
	return call;
}

describe("a change of the policy", () => {
	it("W4: a call that runs ends as it began, the next one asks the forwarder, and then the old set sends nothing", async () => {
		const world = await forwarding().start();
		const before = await held(world, "www.example.com.");
		world.apply(forwardTo(FWD));
		await world.release();
		expect(came(before.done)).toEqual([[WWW], true]);
		const mark = world.mark();
		expect(came(await world.question("www.plain.com."))).toEqual([["203.0.113.81"], false]);
		await world.clock.run(3_600_000);
		expect(world.sent(mark).filter((each) => !each.startsWith(`${FWD} `))).toEqual([]);
	});

	it("W4b: an old set is stopped after 10 s, and there are never two of them", async () => {
		const world = await createWorld().start();
		world.hold = true;
		// With a deadline of its own, far off: only the set's end stops it.
		const slow = watched(world.resolve("www.example.com.", { deadline: world.clock.now() + 60_000 }));
		await world.clock.run(0);
		expect(slow.done).toBe(null);
		world.hold = false;
		for (const minimise of [false, true, false]) {
			world.apply(policy({ minimise }));
			await world.clock.run(300);
		}
		expect(slow.done).toBe(null);
		await world.clock.run(9_000);
		expect(slow.done).toBe(null);
		await world.clock.run(200);
		expect(came(slow.done)).toEqual(["unready"]);
	});

	it("W4b: a second old set would be one too many: the older one is stopped at once", async () => {
		const world = await createWorld().start();
		world.hold = true;
		const first = watched(world.resolve("www.example.com.", { deadline: world.clock.now() + 60_000 }));
		await world.clock.run(0);
		world.apply(policy({ minimise: false }));
		const second = watched(world.resolve("www.example.com.", { deadline: world.clock.now() + 60_000 }));
		await world.clock.run(0);
		expect([first.done, second.done]).toEqual([null, null]);
		world.apply(policy());
		await world.clock.run(0);
		expect([came(first.done), second.done]).toEqual([["unready"], null]);
	});

	it("waits for a running test of the forwarders as for a call", async () => {
		const world = await forwarding({ tree: { drop: [FWD] } }).start(forwardTo(FWD));
		const test = watched(world.resolver.test({ to: [{ address: FWD }] }));
		await world.clock.run(10);
		world.apply(forwardTo(SECOND));
		await world.clock.run(10_000);
		expect(test.done?.value?.map((each) => each.reached)).toEqual([false]);
	});

	it("W5: no policy, an unusable list and a forwarder that became ours: unready, and nothing is sent", async () => {
		const world = await forwarding().start(forwardTo(FWD));
		const asked = async () => {
			await world.clock.run(20_000);
			const mark = world.mark();
			const out = came(await world.question("www.example.com."));
			await world.clock.run(3_600_000);
			return [out, world.sent(mark)];
		};
		world.apply(null);
		expect(await asked()).toEqual([["unready"], []]);
		world.apply(forwardTo());
		expect(await asked()).toEqual([["unready"], []]);
		world.apply(forwardTo(FWD));
		world.listen([...LISTENERS, { address: FWD, port: 53 }]);
		expect(await asked()).toEqual([["unready"], []]);
		expect(world.resolver.status()).toMatchObject({ ready: false, reason: "forward" });
	});

	it("W6: an address in the same network is ours at once, a new network makes a new set, the same list nothing", async () => {
		const all = [{ address: "0.0.0.0", port: 53 }];
		const at = (...addresses) => ({ interfaces: addresses.map((address) => ({ address, prefix: 28 })) });
		const world = createWorld();
		world.listen(all);
		world.apply(policy(), at("203.0.113.100"));
		await world.clock.run(0);
		await world.question("www.plain.com.");
		const ours = () => world.resolver.refusal({ to: [{ address: "203.0.113.101" }], tested: false, validation: "on" });
		expect(ours()).toBe(null);
		world.apply(policy(), at("203.0.113.101"));
		expect(ours()).toEqual({ reason: "own" });
		world.apply(policy(), at("203.0.113.101"));
		await world.clock.run(0);
		expect(await world.forgotten()).toBe(false);
		world.apply(policy(), at("203.0.113.101", "203.0.113.10"));
		await world.clock.run(0);
		expect(await world.forgotten()).toBe(true);
		// The server of plain.com. is now in one of the machine's networks, which a client outside is not sent to.
		const mark = world.mark();
		await world.question("mail.plain.com.", { client: "outside" });
		expect(world.sent(mark).filter((each) => each.startsWith(`${PLAIN} `))).toEqual([]);
	});

	it("a change that changes nothing keeps the set, however the lists are ordered", async () => {
		const world = await createWorld().start(policy(), { ranges: ["10.0.0.0/8", "203.0.113.200/32"] });
		await world.question("www.plain.com.");
		world.apply({ ...policy(), limit: { memory: 33554432, total: 1500 } }, { ranges: ["203.0.113.200/32", "10.0.0.0/8"] });
		await world.clock.run(0);
		expect(await world.forgotten()).toBe(false);
	});
});

describe("flush and stop", () => {
	it("W7: a call that runs stores into the old set; the next question finds nothing of it", async () => {
		const world = await createWorld().start();
		const before = await held(world, "www.example.com.");
		world.resolver.flush();
		await world.release();
		expect(came(before.done)).toEqual([[WWW], true]);
		const mark = world.mark();
		await world.question("www.example.com.");
		expect(world.sent(mark).some((each) => each.startsWith("198.51.100.2 "))).toBe(true);
	});

	it("W8: stop ends every call, sends nothing more and leaves no timer; a later start works", async () => {
		const silent = new Set();
		const change = (message, about) => (silent.has(about.address) ? null : message);
		const world = await createWorld({ tree: { change } }).start();
		const checking = await held(world, "www.example.com.");
		silent.add(PLAIN);
		world.hold = false;
		const waiting = watched(world.resolve("www.plain.com."));
		await world.clock.run(0);
		expect([checking.done, waiting.done]).toEqual([null, null]);
		world.resolver.stop();
		await world.clock.run(0);
		expect([came(checking.done), came(waiting.done)]).toEqual(HELD);
		const mark = world.mark();
		await world.release();
		await world.clock.run(86_400_000);
		expect([world.sent(mark), world.clock.pending()]).toEqual([[], 0]);
		expect(came(await world.question("www.example.com."))).toEqual(["unready"]);
		silent.clear();
		await world.start();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
	});

	it("W8: stop ends a call that waits for the root", async () => {
		const world = createWorld({ tree: { drop: [ROOT] } });
		world.listen();
		world.apply();
		const waiting = watched(world.resolve("www.example.com."));
		await world.clock.run(10);
		expect(waiting.done).toBe(null);
		world.resolver.stop();
		await world.clock.run(0);
		expect(came(waiting.done)).toEqual(["unready"]);
		const mark = world.mark();
		await world.clock.run(86_400_000);
		expect([world.sent(mark), world.clock.pending()]).toEqual([[], 0]);
	});

	it("stop ends the checks of a forwarder that is down", async () => {
		const world = await forwarding({ tree: { drop: [FWD] } }).start(forwardTo(FWD, SECOND));
		for (let i = 0; i < 8; i++) {
			await world.question(`n${i}.example.com.`);
			await world.clock.run(3_000);
		}
		expect(world.resolver.status().forward.servers[0].down).toBe(true);
		world.resolver.stop();
		const mark = world.mark();
		await world.clock.run(86_400_000);
		expect([world.sent(mark), world.clock.pending()]).toEqual([[], 0]);
	});

	it("stop ends a forwarder's test name that is on its way", async () => {
		const world = await forwarding({ tree: { drop: [FWD] } }).start(forwardTo(FWD));
		const sent = world.sent();
		const waiting = () => world.exchange.calls.filter((call, i) => call.ended === null && sent[i]?.endsWith(".invalid. A")).length;
		expect(waiting()).toBe(1);
		world.resolver.stop();
		await world.clock.run(0);
		expect([waiting(), world.exchange.running()]).toEqual([0, 0]);
	});

	it("stop ends a running test of the forwarders too", async () => {
		const world = await forwarding({ tree: { drop: [FWD] } }).start(forwardTo(FWD));
		const test = watched(world.resolver.test({ to: [{ address: FWD }] }));
		await world.clock.run(10);
		world.resolver.stop();
		const mark = world.mark();
		await world.clock.run(86_400_000);
		expect([test.done?.error?.code, world.sent(mark), world.clock.pending()]).toEqual(["unready", [], 0]);
	});
});

describe("forwarders", () => {
	// A guard only: servers.choose takes a forwarder before it reads the families' ranks, so giving forward mode a `probe` changes
	// nothing that a row could see.
	it("W9: one with an IPv6 address is asked in its turn an hour long", async () => {
		const SIX = "2001:db8::53";
		const world = await createWorld({ texts: behind(tree(), SIX) }).start(forwardTo(SIX), {
			interfaces: [...INTERFACES, { address: "2001:db8:1::1", prefix: 64 }]
		});
		for (let i = 0; i < 6; i++) {
			await world.clock.run(600_000);
			const mark = world.mark();
			await world.question(`n${i}.example.com.`);
			expect(world.sent(mark)).toContain(`${SIX} n${i}.example.com. A`);
		}
	});

	it("asks each forwarder a made-up name once at the start", async () => {
		const world = await forwarding().start(forwardTo(FWD, SECOND));
		const names = world.sent().filter((each) => each.endsWith(".invalid. A"));
		expect(names.filter((each) => each.startsWith(`${FWD} `)).length).toBe(1);
		expect(names.filter((each) => each.startsWith(`${SECOND} `)).length).toBe(1);
	});

	it("may be saved: judged by the list first, then by its last test when that is asked for", async () => {
		const world = await forwarding().start();
		const to = [{ address: FWD }];
		expect(world.resolver.refusal({ to: [], tested: true, validation: "on" })).toEqual({ reason: "empty" });
		expect(world.resolver.refusal({ to: [{ address: OURS }], tested: false, validation: "on" })).toEqual({ reason: "own" });
		expect(world.resolver.refusal({ to, tested: false, validation: "on" })).toBe(null);
		expect(world.resolver.refusal({ to, tested: true, validation: "on" })).toEqual({ address: FWD, port: 53, reason: "untested" });
		await world.resolver.test({ to }).then(() => {});
		expect(world.resolver.refusal({ to, tested: true, validation: "on" })).toBe(null);
		world.resolver.stop();
		expect(world.resolver.refusal({ to, tested: true, validation: "on" })).toEqual({ reason: "stopped" });
	});

	it("a test counts for its ten minutes though the set was replaced, and not after a stop", async () => {
		const world = await forwarding().start();
		const to = [{ address: FWD }];
		const reason = () => world.resolver.refusal({ to, tested: true, validation: "on" })?.reason ?? null;
		await world.resolver.test({ to });
		world.resolver.flush();
		expect(reason()).toBe(null);
		world.apply(policy({ minimise: false }));
		await world.clock.run(600_000);
		expect(reason()).toBe(null);
		await world.clock.run(1);
		expect(reason()).toBe("old");
		await world.resolver.test({ to });
		world.resolver.stop();
		await world.start();
		expect(reason()).toBe("untested");
	});
});
