/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/resolver.test.vitest.mjs
 *	@Date: 2026-12-25T17:51:09-08:00 (1798249869)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T17:51:09-08:00 (1798249869)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The resolver as one thing (R12): every part connected, started in whatever order the four things it needs come, and
 * what the policy says reaching the parts. "Sent" is a packet to any server.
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
import { createMemory } from "./helpers/anchors.mjs";
import { settle } from "./helpers/asking.mjs";
import { delegate } from "./helpers/trusting.mjs";

/** Forwarders that know the whole tree. */
const forwarding = (addresses, more = {}) => createWorld({ texts: behind(tree(), ...addresses), ...more });

describe("the whole set", () => {
	it("W1: a signed name, an unsigned one and one that doesn't exist, checked where they can be", async () => {
		const world = await createWorld().start();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(came(await world.question("www.plain.com."))).toEqual([["203.0.113.81"], false]);
		const none = await world.question("nx.example.com.");
		expect([none.value.rcode, none.value.authenticated]).toEqual([3, true]);
		expect(world.resolver.status()).toMatchObject({ mode: "recursive", ready: true, reason: null, fault: 0, running: 0 });
	});

	it("W1: the same through forwarders, and nothing goes to the root's own address", async () => {
		const world = await forwarding([FWD]).start(forwardTo(FWD));
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(came(await world.question("www.plain.com."))).toEqual([["203.0.113.81"], false]);
		expect(world.sent().filter((each) => !each.startsWith(`${FWD} `))).toEqual([]);
		expect(world.resolver.status()).toMatchObject({ mode: "forward", ready: true, reason: null });
	});

	it("W2: in all 24 orders of what it needs, every question before the last is unready and sends nothing", async () => {
		const things = {
			network: (world) => world.resolver.use(world.options.exchange),
			listeners: (world) => world.listen(),
			addresses: (world, given) => {
				given.interfaces = INTERFACES;
				world.apply(given.policy, { interfaces: given.interfaces });
			},
			policy: (world, given) => {
				given.policy = policy();
				world.apply(given.policy, { interfaces: given.interfaces });
			}
		};
		const orders = (left) => (left.length === 0 ? [[]] : left.flatMap((first) => orders(left.filter((each) => each !== first)).map((rest) => [first, ...rest])));
		const all = orders(Object.keys(things));
		expect(all.length).toBe(24);
		for (const order of all) {
			const world = createWorld();
			world.resolver.use(null);
			const given = { policy: null, interfaces: [] };
			for (const [at, thing] of order.entries()) {
				things[thing](world, given);
				await world.clock.run(0);
				if (at === 3) continue;
				expect([order, came(await world.question("www.example.com.")), world.mark()]).toEqual([order, ["unready"], 0]);
			}
			expect([order, came(await world.question("www.example.com."))]).toEqual([order, [[WWW], true]]);
			world.resolver.stop();
		}
	});

	it("says why there is none, the first reason that fits", async () => {
		const world = createWorld();
		const why = () => world.resolver.status().reason;
		world.resolver.use(null);
		expect(why()).toBe("network");
		world.resolver.use(world.options.exchange);
		expect(why()).toBe("listeners");
		world.listen();
		expect(why()).toBe("addresses");
		world.apply(null);
		expect(why()).toBe("policy");
		world.resolver.stop();
		expect(why()).toBe("stopped");
	});

	it("keeps the last addresses when none can be read", async () => {
		const world = await createWorld().start();
		await world.question("www.plain.com.");
		world.apply(policy(), { interfaces: [] });
		world.apply(policy(), { interfaces: null });
		await world.clock.run(0);
		expect([world.resolver.status().reason, await world.forgotten()]).toEqual([null, false]);
	});
});

describe("what connects the parts", () => {
	it("a name server at our own address is not asked", async () => {
		const ours = "203.0.113.77";
		const texts = tree({ "com.": { at: "198.51.100.2", zone: delegate("loop.com.", "ns1.loop.com.", ours) } });
		const world = createWorld({ texts });
		world.listen([...LISTENERS, { address: ours, port: 53 }]);
		world.apply(policy({ validation: "off" }));
		await world.clock.run(0);
		const mark = world.mark();
		expect(came(await world.question("www.loop.com."))).toEqual(["loop"]);
		expect(world.sent(mark).filter((each) => each.startsWith(`${ours} `))).toEqual([]);
	});

	it("a forwarder that asks us back is marked, passed over and shown so", async () => {
		const back = (stand, world) => {
			const through = (send) => (options) => {
				if (options.to.address === FWD) queueMicrotask(() => world.resolver.own(options.data, { address: FWD }));
				return send.call(stand, options);
			};
			return { udp: through(stand.udp), tcp: through(stand.tcp) };
		};
		const world = await forwarding([FWD, SECOND], { exchange: back }).start(forwardTo(FWD, SECOND));
		await world.clock.run(10_000);
		const mark = world.mark();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(world.sent(mark).filter((each) => each.startsWith(`${FWD} `))).toEqual([]);
		expect(world.resolver.status().forward.servers.map((each) => [each.address, each.back])).toEqual([
			[FWD, true],
			[SECOND, false]
		]);
	});

	it("a forwarder that is silent is shown down, and is left alone once the list can't be used", async () => {
		const world = await forwarding([FWD, SECOND], { tree: { drop: [FWD] } }).start(forwardTo(FWD, SECOND));
		for (let i = 0; i < 8; i++) {
			await world.question(`n${i}.example.com.`);
			await world.clock.run(3_000);
		}
		expect(world.resolver.status().forward.servers[0].down).toBe(true);
		world.listen([...LISTENERS, { address: SECOND, port: 53 }]);
		await world.clock.run(5_000);
		const mark = world.mark();
		await world.clock.run(3_600_000);
		expect([world.resolver.status().reason, world.sent(mark)]).toEqual(["forward", []]);
	});

	it("drops a zone's proofs when the checking finds that its keys have changed", async () => {
		const world = await createWorld().start();
		await world.question("nb.example.com.");
		await world.clock.run(20_000);
		world.roll("example.com.");
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		const mark = world.mark();
		await world.question("nc.example.com.");
		expect(world.sent(mark)).toContain("203.0.113.5 nc.example.com. A");
	});

	it("leaves the one a question came from out of it, when that one asks us back", async () => {
		const back = (stand, world) => {
			const through = (send) => (options) => {
				if (options.to.address === FWD) queueMicrotask(() => world.resolver.own(options.data, { address: FWD }));
				return send.call(stand, options);
			};
			return { udp: through(stand.udp), tcp: through(stand.tcp) };
		};
		const world = await forwarding([FWD], { exchange: back }).start(forwardTo(FWD));
		await world.clock.run(10_000);
		expect(came(await world.question("www.example.com.", { asker: FWD }))).toEqual(["loop"]);
	});

	it("knows a second forwarder that asks us back before anything is asked, with checking off", async () => {
		const back = (stand, world) => {
			const through = (send) => (options) => {
				if (options.to.address === SECOND) queueMicrotask(() => world.resolver.own(options.data, { address: SECOND }));
				return send.call(stand, options);
			};
			return { udp: through(stand.udp), tcp: through(stand.tcp) };
		};
		const world = await forwarding([FWD, SECOND], { exchange: back }).start({ ...forwardTo(FWD, SECOND), validation: "off" });
		expect(world.resolver.status().forward.servers.map((each) => each.back)).toEqual([false, true]);
	});

	it("holds no question back for that check, and its silence alone puts no forwarder down", async () => {
		const change = (message, about) => (about.name.toLowerCase().endsWith(".invalid.") ? null : message);
		const world = await forwarding([FWD], { tree: { change } }).start(forwardTo(FWD));
		// The check is still out: nothing has moved the clock.
		const at = world.clock.now();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(world.clock.now() - at).toBeLessThan(100);
		await world.clock.run(3_600_000);
		expect(world.resolver.status().forward.servers.map((each) => each.down)).toEqual([false]);
	});

	it("keeps a hidden name out of what a client outside is given", async () => {
		const world = await createWorld({
			zones: [{ name: "home.example.com.", kind: "hosted", hidden: true, records: ["nas A 10.0.30.7"] }],
			texts: tree({
				"example.com.": { at: "203.0.113.5", zone: "home A 203.0.113.84\nwww A 203.0.113.80", sign: { algorithm: 13 } }
			})
		}).start();
		const out = await world.question("homf.example.com.", { client: "outside" });
		const owners = out.value.authorities.map((record) => record.name.toLowerCase());
		expect([out.value.rcode, owners.length > 0, owners.includes("home.example.com.")]).toEqual([3, true, false]);
	});

	it("checks a zone of ours for a client outside when nothing above it is hidden", async () => {
		const zones = [{ name: "lan.example.com.", kind: "stub", to: ["10.0.10.53"] }];
		const world = await createWorld({ zones, texts: tree({}, "ds") }).start();
		const route = { ...world.engine.route(false, "www.lan.example.com."), above: "public" };
		expect(came(await world.question("www.lan.example.com.", { client: "outside", route }))).toEqual([["10.0.30.7"], true]);
	});

	it("keeps a proof the checking found, and answers the next name from it", async () => {
		const world = await createWorld().start();
		await world.question("nb.example.com.");
		const mark = world.mark();
		const out = await world.question("nc.example.com.");
		expect([out.value.rcode, out.value.authenticated, world.sent(mark)]).toEqual([3, true, []]);
	});

	it("shuts a family that another answers for, and sends nothing to its servers", async () => {
		const roots = [ROOT, "198.51.100.9", "2001:db8::1"];
		let foreign = false;
		const change = (message, about) =>
			foreign && !about.address.includes(":") && roots.includes(about.address)
				? { ...message, flags: { ...message.flags, aa: false, ra: true } }
				: message;
		const at = (six) => ({ interfaces: [...INTERFACES, { address: six, prefix: 64 }] });
		const world = await createWorld({ roots, tree: { change } }).start(policy(), at("2001:db8:1::1"));
		await world.question("www.plain.com.");
		foreign = true;
		// A new address in the same network: no new set, and the families are tried again.
		world.apply(policy(), at("2001:db8:1::2"));
		await world.clock.run(5_000);
		expect(world.resolver.status().root).toMatchObject({ intercepted: false, redirected: [4] });
		const mark = world.mark();
		await world.question("mail.plain.com.");
		expect(world.sent(mark).filter((each) => each.startsWith(`${PLAIN} `))).toEqual([]);
	});

	it("takes the time from the root's signatures, for the keys and every check", async () => {
		const world = createWorld();
		// The zones are signed for now; the machine's clock is five years behind.
		world.clock.shift(-5 * 365 * 86_400);
		await world.start();
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
		expect(world.resolver.status().clock.state).toBe("root");
	});
});

describe("what the policy says reaches the parts", () => {
	const SIX = "2001:db8::6";
	const six = () =>
		tree({
			"com.": { at: "198.51.100.2", zone: `${delegate("example.com.", "ns1.example.com.", "203.0.113.5")}\nsix.com. NS ns1.six.com.\nns1.six.com. AAAA ${SIX}`, sign: { algorithm: 13 } },
			"six.com.": { at: SIX, zone: "www A 203.0.113.86" }
		});
	const dual = [...INTERFACES, { address: "2001:db8:1::1", prefix: 64 }];

	it("C12: with ipv6 off nothing goes over IPv6", async () => {
		const on = await createWorld({ texts: six() }).start(policy(), { interfaces: dual });
		expect(came(await on.question("www.six.com."))).toEqual([["203.0.113.86"], false]);
		const off = await createWorld({ texts: six() }).start(policy({ ipv6: "off" }), { interfaces: dual });
		const out = await off.question("www.six.com.");
		expect([out.error !== undefined, off.sent().filter((each) => each.startsWith(`${SIX} `))]).toEqual([true, []]);
	});

	it("C12: no server is waited for longer than the timeout", async () => {
		const world = await createWorld({ tree: { drop: [PLAIN] } }).start(policy({ timeout: 400 }));
		const mark = world.mark();
		await world.question("www.plain.com.");
		const waits = world.exchange.calls.slice(mark).filter((call) => call.to.address === PLAIN);
		expect(waits.length).toBeGreaterThan(1);
		expect([waits[0].timeout, waits[1].at - waits[0].at]).toEqual([400, 400]);
	});

	it("C12: no more exchanges are in flight than limit.total", async () => {
		const zones = ["203.0.113.21", "203.0.113.22", "203.0.113.23"];
		const texts = tree({
			"com.": { at: "198.51.100.2", zone: zones.map((at, i) => delegate(`z${i}.com.`, `ns1.z${i}.com.`, at)).join("\n") },
			...Object.fromEntries(zones.map((at, i) => [`z${i}.com.`, { at, zone: "www A 203.0.113.90" }]))
		});
		let silent = false;
		const change = (message, about) => (silent && zones.includes(about.address) ? null : message);
		const world = await createWorld({ texts, tree: { change } }).start(policy({ validation: "off", limit: { total: 100, memory: 33554432 } }));
		for (let i = 0; i < 3; i++) await world.question(`www.z${i}.com.`);
		silent = true;
		const mark = world.mark();
		for (let i = 0; i < 120; i++) watched(world.resolve(`n${i}.z${i % 3}.com.`));
		await world.clock.run(0);
		expect(world.sent(mark).filter((each) => zones.some((at) => each.startsWith(`${at} `))).length).toBe(100);
	});
});

describe("the stored time", () => {
	const hanging = (clock) => ({ clock: { ...createMemory(clock), read: () => new Promise(() => {}) } });
	const failing = (clock) => ({
		clock: {
			...createMemory(clock),
			read: () => Promise.reject(new Error("no store")),
			write: () => Promise.reject(new Error("no store"))
		}
	});

	it("W10: a read that hangs is given up after 2 s", async () => {
		const world = await createWorld({ memory: hanging }).start();
		await world.clock.run(1_900);
		expect(world.resolver.status().anchors.state).toBe("none");
		await world.clock.run(200);
		expect(world.resolver.status().anchors.state).toBe("known");
	});

	it("W10: a read and a write that fail cost nothing", async () => {
		const world = await createWorld({ memory: failing }).start();
		expect(world.resolver.status().anchors.state).toBe("known");
		expect(came(await world.question("www.example.com."))).toEqual([[WWW], true]);
	});
});

describe("a mistake of ours", () => {
	it("W11: is counted each time and written down once a minute, without the name", async () => {
		const world = await createWorld().start();
		const broken = () => {
			const question = {
				name: "nas.example.com.",
				type: 1,
				get class() {
					throw new TypeError("nas.example.com. is no function");
				}
			};
			return settle(world, world.resolver.resolve(question, world.asking("nas.example.com.")));
		};
		for (let i = 0; i < 100; i++) expect(came(await broken())).toEqual(["failed"]);
		expect([world.resolver.status().fault, world.warnings.length]).toEqual([100, 1]);
		expect(world.warnings[0]).toContain("TypeError");
		expect(world.warnings[0]).not.toContain("nas.example.com");
		await world.clock.run(60_000);
		await broken();
		expect(world.warnings.length).toBe(2);
	});

	it("W11: names what the caller's stop threw, though the answering wrapped it", async () => {
		const texts = tree({ "example.com.": { at: "203.0.113.5", zone: "in CNAME www\nwww A 203.0.113.80", sign: { algorithm: 13 } } });
		const world = await createWorld({ texts }).start();
		const stop = () => {
			throw new RangeError("www.example.com. is not to be had");
		};
		expect(came(await world.question("in.example.com.", { stop }))).toEqual(["failed"]);
		expect([world.resolver.status().fault, world.warnings.length]).toEqual([1, 1]);
		expect(world.warnings[0]).toContain("RangeError");
		expect(world.warnings[0]).not.toContain("example.com");
	});
});

describe("a test name of ours", () => {
	it("W12: is known though the set that sent it has been replaced", async () => {
		const world = await forwarding([FWD], {
			tree: { drop: [{ at: FWD, type: "A" }] }
		}).start(forwardTo(FWD));
		const probe = world.exchange.calls[world.sent().findIndex((each) => each.startsWith(`${FWD} `) && each.endsWith(".invalid. A"))];
		expect(probe).toBeDefined();
		watched(world.resolve("www.example.com."));
		await world.clock.run(0);
		world.apply(forwardTo(FWD, SECOND));
		expect(world.resolver.own(probe.data, { address: FWD })).toBe("back");
	});
});
