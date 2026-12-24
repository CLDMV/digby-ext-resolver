/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/exchange.test.vitest.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The stand-in for the network (tests/helpers/exchange.mjs).
 */

import { getEventListeners } from "node:events";
import { beforeEach, describe, expect, it } from "vitest";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";

const PUBLIC = "203.0.113.5";
const OTHER = "198.51.100.9";
const bytes = (...values) => Uint8Array.of(...values);
const turn = () => new Promise((resolve) => setImmediate(resolve));
/** How an exchange ended: its result, or the rejection's code and count. */
const end = (promise) =>
	promise.then(
		(value) => value,
		(err) => ({ code: err.code, mismatched: err.mismatched })
	);

let clock;
let net;
beforeEach(() => {
	clock = createClock({ now: 1000 });
	net = createExchange({ clock });
});

const options = (over = {}) => ({ entry: "recursion", to: { address: PUBLIC, port: 53 }, data: bytes(1, 2), timeout: 800, ...over });
const udp = (over = {}) => net.udp(options({ match: () => true, ...over }));
const tcp = (over = {}) => net.tcp(options(over));

describe("answers", () => {
	it("udp gives the reply, where it came from, the count and the time", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		expect(await udp()).toEqual({ data: bytes(9), from: { address: PUBLIC, port: 53 }, mismatched: 0, elapsed: 0 });
	});

	it("tcp gives the reply, where it came from and the time", async () => {
		net.tcp.answer(PUBLIC, () => bytes(8));
		expect(await tcp()).toEqual({ data: bytes(8), from: { address: PUBLIC, port: 53 }, elapsed: 0 });
	});

	it("hands the function the data and what was asked", async () => {
		const seen = [];
		net.udp.answer(PUBLIC, (data, ask) => {
			seen.push(data, ask);
			return bytes(9);
		});
		await udp();
		expect(seen).toEqual([bytes(1, 2), { transport: "udp", entry: "recursion", to: { address: PUBLIC, port: 53 }, data: bytes(1, 2), timeout: 800 }]);
	});

	it("sends several packets one after another", async () => {
		net.udp.answer(PUBLIC, () => [bytes(1), bytes(2), bytes(3)]);
		const offered = [];
		const match = (data) => {
			offered.push(data[0]);
			return data[0] === 2;
		};
		expect(await udp({ match })).toMatchObject({ data: bytes(2), mismatched: 1 });
		expect(offered).toEqual([1, 2]);
	});

	it("says nothing for null", async () => {
		net.udp.answer(PUBLIC, () => null);
		const done = end(udp());
		clock.advance(800);
		expect(await done).toEqual({ code: "timeout", mismatched: 0 });
	});

	it("waits for a function that is async", async () => {
		net.udp.answer(PUBLIC, async () => bytes(7));
		expect((await udp()).data).toEqual(bytes(7));
	});

	it("takes a string as port 53 and an object with its port", async () => {
		net.udp.answer(PUBLIC, () => bytes(53));
		net.udp.answer({ address: "10.0.10.53", port: 5353 }, () => bytes(54));
		expect((await udp()).data).toEqual(bytes(53));
		expect((await udp({ entry: "forward", to: { address: "10.0.10.53", port: 5353 } })).data).toEqual(bytes(54));
		expect(await end(udp({ entry: "forward", to: { address: "10.0.10.53", port: 53 } }))).toMatchObject({ code: "unreachable" });
	});

	it("fails a call whose answer function throws or returns no bytes", async () => {
		const raised = [];
		net = createExchange({ clock, raise: (err) => raised.push(err) });
		const broken = new Error("the test's own");
		net.udp.answer(PUBLIC, () => {
			throw broken;
		});
		await expect(udp()).rejects.toBe(broken);
		net.udp.answer(PUBLIC, () => "text");
		await expect(udp()).rejects.toThrow(TypeError);
		expect(net.calls.map((call) => call.ended)).toEqual(["fault", "fault"]);
		expect(clock.pending()).toBe(0);
		expect(raised).toHaveLength(2);
		expect(raised[0]).toBe(broken);
	});

	it("raises an answer function's error after the call has ended too", async () => {
		const raised = [];
		net = createExchange({ clock, raise: (err) => raised.push(err) });
		let fail;
		net.udp.answer(PUBLIC, () => new Promise((_, reject) => (fail = reject)));
		const done = end(udp());
		clock.advance(800);
		expect(await done).toMatchObject({ code: "timeout" });
		const broken = new Error("the test's own");
		fail(broken);
		await turn();
		expect(raised).toHaveLength(1);
		expect(raised[0]).toBe(broken);
		expect(net.calls[0].ended).toBe("timeout");
	});

	it("leaves a fault unhandled by default, even when the code under test swallows it", async () => {
		const broken = new Error("the test's own");
		net.udp.answer(PUBLIC, () => {
			throw broken;
		});
		const seen = [];
		const note = (reason) => seen.push(reason);
		// vitest leaves an unhandled rejection to a second listener.
		process.on("unhandledRejection", note);
		try {
			await udp().catch(() => {});
			await turn();
		} finally {
			process.off("unhandledRejection", note);
		}
		expect(seen).toHaveLength(1);
		expect(seen[0]).toBe(broken);
	});
});

describe("rules for both transports", () => {
	it("silent never answers", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		net.silent(PUBLIC);
		const both = [end(udp()), end(tcp())];
		clock.advance(800);
		expect(await Promise.all(both)).toEqual([
			{ code: "timeout", mismatched: 0 },
			{ code: "timeout", mismatched: 0 }
		]);
	});

	it("refuse rejects as unreachable at once", async () => {
		net.refuse(PUBLIC);
		expect(await end(udp())).toMatchObject({ code: "unreachable" });
		expect(await end(tcp())).toMatchObject({ code: "unreachable" });
		expect([clock.now(), clock.pending()]).toEqual([1000, 0]);
	});

	it.each(["unreachable", "limit", "read-only", "denied", "aborted"])("fail rejects with %s until the rule is taken away", async (code) => {
		net.udp.answer(PUBLIC, () => bytes(9));
		net.fail(PUBLIC, code);
		expect(await end(udp())).toMatchObject({ code });
		expect(await end(tcp())).toMatchObject({ code });
		net.fail(PUBLIC, null);
		expect((await udp()).data).toEqual(bytes(9));
	});

	it("fail takes no timeout and no unknown code", () => {
		expect(() => net.fail(PUBLIC, "timeout")).toThrow(TypeError);
		expect(() => net.fail(PUBLIC, "broken")).toThrow(TypeError);
	});
});

describe("what gets in", () => {
	beforeEach(() => {
		net.udp.answer(PUBLIC, () => bytes(9));
	});

	it("drops a forged packet from another address or port without counting it", async () => {
		net.forge(PUBLIC, bytes(6), { address: OTHER, port: 53 });
		net.forge(PUBLIC, bytes(5), { address: PUBLIC, port: 54 });
		const offered = [];
		const result = await udp({
			match: (data) => {
				offered.push(data[0]);
				return true;
			}
		});
		expect(result).toMatchObject({ data: bytes(9), mismatched: 0 });
		expect(offered).toEqual([9]);
	});

	it("counts a forged packet from the asked address that match refuses", async () => {
		net.forge(PUBLIC, bytes(6), PUBLIC);
		expect(await udp({ match: (data) => data[0] === 9 })).toMatchObject({ data: bytes(9), mismatched: 1 });
	});

	it("lets in a forged packet from the asked address that match takes", async () => {
		net.forge(PUBLIC, bytes(6), PUBLIC);
		expect((await udp()).data).toEqual(bytes(6));
	});

	it("counts three refused packets and then times out", async () => {
		net.silent(PUBLIC);
		for (const value of [1, 2, 3]) net.forge(PUBLIC, bytes(value), PUBLIC);
		const done = end(udp({ match: () => false }));
		await turn();
		clock.advance(800);
		expect(await done).toEqual({ code: "timeout", mismatched: 3 });
	});

	it("counts a packet on which match throws and goes on waiting", async () => {
		net.forge(PUBLIC, bytes(6), PUBLIC);
		const match = (data) => {
			if (data[0] === 6) throw new Error("bad packet");
			return true;
		};
		expect(await udp({ match })).toMatchObject({ data: bytes(9), mismatched: 1 });
	});

	it("holds the server's own reply to match too", async () => {
		const done = end(udp({ match: () => false }));
		await turn();
		clock.advance(800);
		expect(await done).toEqual({ code: "timeout", mismatched: 1 });
	});

	it("takes two spellings of one address for the same server", async () => {
		net.udp.answer("2001:DB8:0:0::1", () => bytes(9));
		net.forge("2001:db8::1", bytes(6), "2001:0db8::0001");
		const match = (data) => data[0] === 9;
		expect(await udp({ to: { address: "2001:db8::1", port: 53 }, match })).toMatchObject({ data: bytes(9), mismatched: 1 });
		expect((await udp({ to: { address: `::ffff:${PUBLIC}`, port: 53 } })).data).toEqual(bytes(9));
		expect(net.calls.map((call) => call.to.address)).toEqual(["2001:db8::1", `::ffff:${PUBLIC}`]);
	});

	it("builds a forged packet from the data sent", async () => {
		net.forge(PUBLIC, (data) => bytes(...data, 4), PUBLIC);
		expect((await udp()).data).toEqual(bytes(1, 2, 4));
	});
});

describe("time, abort and the end of a call", () => {
	it("delays each packet on the fake clock and gives the time taken", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		net.delay(PUBLIC, 300);
		let result = null;
		udp().then((value) => (result = value));
		await clock.run(299);
		expect(result).toBeNull();
		await clock.run(1);
		expect(result).toMatchObject({ elapsed: 300 });
		expect(clock.pending()).toBe(0);
	});

	it("times out when the delay is longer than the timeout", async () => {
		net.tcp.answer(PUBLIC, () => bytes(9));
		net.delay(PUBLIC, 900);
		const done = end(tcp());
		clock.advance(800);
		expect(await done).toMatchObject({ code: "timeout" });
		expect(clock.pending()).toBe(0);
	});

	it("rejects a signal that is already aborted", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		const controller = new AbortController();
		controller.abort();
		expect(await end(udp({ signal: controller.signal }))).toMatchObject({ code: "aborted" });
		expect(net.calls[0].ended).toBe("aborted");
		expect(clock.pending()).toBe(0);
	});

	it("rejects when the signal aborts during the call", async () => {
		net.silent(PUBLIC);
		const controller = new AbortController();
		const done = end(udp({ signal: controller.signal }));
		controller.abort();
		expect(await done).toMatchObject({ code: "aborted" });
		expect(clock.pending()).toBe(0);
		expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
	});

	it("ends as aborted when match itself aborts the call", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		const controller = new AbortController();
		const match = () => {
			controller.abort();
			return true;
		};
		expect(await end(udp({ signal: controller.signal, match }))).toMatchObject({ code: "aborted" });
		expect(net.calls[0].ended).toBe("aborted");
	});

	it("changes nothing when the signal aborts after the answer", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		const controller = new AbortController();
		await udp({ signal: controller.signal });
		controller.abort();
		expect(net.calls[0].ended).toBe("answer");
	});

	it("leaves no timer after an answer", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		await udp();
		expect(clock.pending()).toBe(0);
	});

	it("removes the abort listener after an answer and after a timeout", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		net.silent(OTHER);
		const controller = new AbortController();
		await udp({ signal: controller.signal });
		expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
		const done = end(udp({ to: { address: OTHER, port: 53 }, signal: controller.signal }));
		expect(getEventListeners(controller.signal, "abort")).toHaveLength(1);
		clock.advance(800);
		await done;
		expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
	});

	it("does nothing with a reply that comes late", async () => {
		let reply;
		net.udp.answer(PUBLIC, () => new Promise((resolve) => (reply = resolve)));
		net.delay(PUBLIC, 10);
		let asked = 0;
		const done = end(
			udp({
				match: () => {
					asked++;
					return true;
				}
			})
		);
		clock.advance(800);
		expect(await done).toMatchObject({ code: "timeout" });
		reply(bytes(9));
		await turn();
		expect([asked, clock.pending()]).toEqual([0, 0]);
		expect(net.calls[0].ended).toBe("timeout");
	});
});

describe("the list of calls", () => {
	it("has every exchange, the one to an unknown address too", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		await udp();
		clock.advance(5);
		expect(await end(tcp({ entry: "forward", to: { address: OTHER, port: 853 }, timeout: 100 }))).toMatchObject({ code: "unreachable" });
		expect(net.calls).toEqual([
			{ transport: "udp", entry: "recursion", to: { address: PUBLIC, port: 53 }, data: bytes(1, 2), timeout: 800, at: 1000, ended: "answer" },
			{ transport: "tcp", entry: "forward", to: { address: OTHER, port: 853 }, data: bytes(1, 2), timeout: 100, at: 1005, ended: "unreachable" }
		]);
	});

	it("rejects as unreachable a transport that has no rule", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		expect(await end(tcp())).toMatchObject({ code: "unreachable" });
	});

	it("denies recursion to a port other than 53", async () => {
		const to = { address: PUBLIC, port: 5353 };
		net.udp.answer(to, () => bytes(9));
		net.tcp.answer(to, () => bytes(9));
		expect(await end(udp({ to }))).toMatchObject({ code: "denied" });
		expect(await end(tcp({ to }))).toMatchObject({ code: "denied" });
		expect((await udp({ to, entry: "forward" })).data).toEqual(bytes(9));
		expect(net.calls.map((call) => call.ended)).toEqual(["denied", "denied", "answer"]);
	});

	it("counts the calls still running", async () => {
		net.silent(PUBLIC);
		const done = end(udp());
		expect(net.running()).toBe(1);
		clock.advance(800);
		await done;
		expect(net.running()).toBe(0);
	});
});

describe("bytes are copied", () => {
	it("keeps what was sent when the caller or the server changes its bytes", async () => {
		net.udp.answer(PUBLIC, (data) => {
			data[0] = 200;
			return bytes(9);
		});
		const data = bytes(1, 2);
		const done = udp({ data });
		expect(data).toEqual(bytes(1, 2));
		data[1] = 100;
		await done;
		expect(net.calls[0].data).toEqual(bytes(1, 2));
	});

	it("keeps the reply when the server changes its bytes after sending", async () => {
		const held = bytes(9);
		net.udp.answer(PUBLIC, () => held);
		const hold = net.hold(PUBLIC);
		const done = udp();
		held[0] = 100;
		hold.release();
		const result = await done;
		expect(result.data).toEqual(bytes(9));
		result.data[0] = 50;
		expect(held).toEqual(bytes(100));
	});

	it("gives match bytes of its own, and copies a forged packet when it is set", async () => {
		const forged = bytes(6);
		net.silent(PUBLIC);
		net.forge(PUBLIC, forged, PUBLIC);
		forged[0] = 7;
		const result = await udp({
			match: (data) => {
				const took = data[0] === 6;
				data[0] = 0;
				return took;
			}
		});
		expect(result.data).toEqual(bytes(6));
	});
});

describe("hold", () => {
	it("keeps the reply until release and counts who waits", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		const hold = net.hold(PUBLIC);
		let result = null;
		const done = udp().then((value) => (result = value));
		await turn();
		expect([result, hold.count()]).toEqual([null, 1]);
		hold.release();
		expect(hold.count()).toBe(0);
		await done;
		expect([result.data, hold.count()]).toEqual([bytes(9), 0]);
	});

	it("lets two calls to one address go in the other order", async () => {
		net.udp.answer(PUBLIC, (data) => data);
		const order = [];
		const first = net.hold(PUBLIC);
		const one = udp({ data: bytes(1) }).then((value) => order.push(value.data[0]));
		const second = net.hold(PUBLIC);
		const two = udp({ data: bytes(2) }).then((value) => order.push(value.data[0]));
		expect([first.count(), second.count()]).toEqual([1, 1]);
		second.release();
		await two;
		first.release();
		await one;
		expect(order).toEqual([2, 1]);
	});

	it("still times out while held, and release then does nothing", async () => {
		net.udp.answer(PUBLIC, () => bytes(9));
		const hold = net.hold(PUBLIC);
		const done = end(udp());
		clock.advance(800);
		expect(await done).toMatchObject({ code: "timeout" });
		hold.release();
		expect([hold.count(), clock.pending()]).toEqual([0, 0]);
	});
});

describe("a wrong call throws at once and is raised", () => {
	let raised;
	beforeEach(() => {
		raised = [];
		net = createExchange({ clock, raise: (err) => raised.push(err) });
	});

	it.each([
		["no timeout", { timeout: undefined }],
		["a timeout of 0", { timeout: 0 }],
		["an unknown entry", { entry: "other" }],
		["data that isn't bytes", { data: "text" }],
		["no `to`", { to: undefined }],
		["a string for `to`", { to: PUBLIC }],
		["a host name", { to: { address: "ns1.example.com", port: 53 } }],
		["no port", { to: { address: PUBLIC } }],
		["port 0", { to: { address: PUBLIC, port: 0 } }],
		["port 65536", { to: { address: PUBLIC, port: 65536 } }],
		["a signal that isn't one", { signal: {} }]
	])("%s", (_, over) => {
		expect(() => udp(over)).toThrow(TypeError);
		expect(() => tcp(over)).toThrow(TypeError);
		expect(raised.map((err) => err instanceof TypeError)).toEqual([true, true]);
		expect(net.calls).toEqual([]);
	});

	it("udp without match", () => {
		expect(() => net.udp(options())).toThrow(TypeError);
		expect(raised).toHaveLength(1);
		expect(net.calls).toEqual([]);
	});
});
