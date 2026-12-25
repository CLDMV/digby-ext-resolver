/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/where.test.vitest.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview src/lib/where.mjs by itself: Digby's own addresses, the start of a walk at a route, the one inner function about
 * hidden names and the table of `may`. And the stand-in engine of zones.mjs: each answer of `address` in design 7.1.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { createEngine, types } from "./helpers/zones.mjs";
import { createRanges } from "../src/lib/ranges.mjs";
import { createWhere } from "../src/lib/where.mjs";

const OURS = "10.0.10.11";
const LISTEN = { listeners: [{ address: OURS, port: 53 }], outside: [], interfaces: [OURS] };
/** `list` refuses the upper half of 198.51.100.0/24, the machine's own network the upper half of 203.0.113.0/24. */
function make({ list = ["198.51.100.128/25"], networks = [{ address: "203.0.113.129", prefix: 25 }], listen = LISTEN, address = () => null } = {}) {
	const state = { address };
	const where = createWhere({ ranges: createRanges({ list, own: networks }), question: () => state.address });
	if (listen !== null) where.own.set(listen);
	return Object.assign(state, { where });
}
const options = (more = {}) => ({ route: null, lan: true, isolated: false, address: () => null, ...more });
const stub = (to, zone = "corp.example.net.", kind = "stub") => ({ kind, id: "r", zone, to });
const outcome = (fn) => {
	try {
		return fn();
	} catch (err) {
		return err.code;
	}
};
const list = (begin) => begin.list.map((server) => (server.port === 53 ? server.address : `${server.address} ${server.port}`));

describe("own addresses (rule 15)", () => {
	const full = () =>
		make({
			listen: {
				listeners: [
					{ address: OURS, port: 53 },
					{ address: "0.0.0.0", port: 5353 },
					{ address: "::", port: 5454 }
				],
				outside: ["203.0.113.9"],
				interfaces: ["10.0.10.12", "2001:db8::12"]
			}
		}).where;

	it("matches a listener by address and port, mapped and with a zone too", () => {
		const where = full();
		expect(
			[
				{ address: OURS, port: 53 },
				{ address: OURS },
				{ address: OURS, port: 54 },
				{ address: `::ffff:${OURS}`, port: 53 },
				{ address: `::ffff:${OURS}`, port: 54 }
			].map((server) => where.own.has(server))
		).toEqual([true, true, false, true, false]);
	});

	it("reads a listener on every address as each interface of its family and loopback, with its port only", () => {
		const where = full();
		expect(
			[
				{ address: "10.0.10.12", port: 5353 },
				{ address: "10.0.10.12", port: 5454 },
				{ address: "127.0.0.1", port: 5353 },
				{ address: "2001:db8::12%eth0", port: 5454 },
				{ address: "2001:db8::12", port: 5353 },
				{ address: "::1", port: 5454 },
				{ address: "::1", port: 5353 },
				{ address: "10.0.10.13", port: 5353 }
			].map((server) => where.own.has(server))
		).toEqual([true, false, true, true, false, true, false, false]);
	});

	it("matches `outside` at port 53 only", () => {
		const where = full();
		expect([53, 5353].map((port) => where.own.has({ address: "203.0.113.9", port }))).toEqual([true, false]);
	});

	it("leaves out what it can't read, counts it, and takes the whole each time", () => {
		const { where } = make({ listen: { listeners: [{ address: "x", port: 53 }, { address: OURS, port: 0 }], outside: ["y"], interfaces: ["z"] } });
		expect([where.status().unread.own, where.own.has({ address: OURS })]).toEqual([4, false]);
		where.own.set(LISTEN);
		expect([where.status().unread.own, where.own.has({ address: OURS })]).toEqual([0, true]);
		where.own.set({ listeners: [], outside: [], interfaces: [] });
		expect(where.own.has({ address: OURS })).toBe(false);
	});

	it("asks nobody before it knows its own addresses (rule 1)", () => {
		const { where } = make({ listen: null });
		expect([outcome(() => where.start("www.example.com.", options())), where.status().rules.unready]).toEqual(["unready", 1]);
	});
});

describe("the start of a walk", () => {
	const corp = "app.corp.example.net.";

	it("is nothing for a first name without a route, and fails one outside its route (rule 2)", () => {
		const { where } = make();
		expect(where.start("www.example.com.", options())).toEqual({ start: null, apart: false });
		expect(outcome(() => where.start("www.example.com.", options({ route: stub(["203.0.113.1"]) })))).toBe("failed");
	});

	it("keeps a target at or below the zone with the route, and leaves it apart for any other that is not ours (rule 3)", () => {
		const { where } = make();
		const route = stub(["203.0.113.1"]);
		const asked = [];
		const address = (host, from) => (asked.push([host, from?.kind]), null);
		expect(list(where.start("x.corp.example.net.", options({ route, address }), route).start)).toEqual(["203.0.113.1"]);
		expect(asked).toEqual([]);
		expect(where.start("Other.example.ORG.", options({ route, address }), route)).toEqual({ start: null, apart: true });
		expect(where.start("other.example.org.", options({ address }), null)).toEqual({ start: null, apart: false });
		expect(asked).toEqual([
			["other.example.org.", "stub"],
			["other.example.org.", undefined]
		]);
		for (const given of [() => ({ addresses: [] }), () => ({ route }), () => ({ addresses: ["10.0.10.53"] }), () => undefined, () => 1]) {
			expect(outcome(() => where.start("other.example.org.", options({ route, address: given }), route))).toBe("address");
		}
		const broken = () => {
			throw new Error("broken");
		};
		expect(outcome(() => where.start("other.example.org.", options({ address: broken }), null))).toBe("address");
	});

	it("reads a list of `to` in every form, leaves out and counts the rest, and marks each server (rule 4)", () => {
		const { where } = make();
		const to = [
			"203.0.113.1",
			"203.0.113.2:5353",
			"[2001:db8::1]:5353",
			"[2001:db8::3]",
			"2001:db8::2",
			"fe80::1%eth0",
			"example.com",
			"203.0.113.3:0",
			"203.0.113.4:65536",
			"[203.0.113.5]:53",
			7
		];
		const route = stub(to);
		const { start } = where.start(corp, options({ route }));
		expect(list(start)).toEqual(["203.0.113.1", "203.0.113.2 5353", "2001:db8::1 5353", "2001:db8::3", "2001:db8::2", "fe80::1%eth0"]);
		expect(where.status().unread.route).toBe(5);
		expect([start.zone, start.origin, start.from, start.names]).toEqual(["corp.example.net.", "route#r", route, []]);
		expect(start.list[0]).toEqual({ address: "203.0.113.1", port: 53, origin: "route#r", route: "stub", from: route });
	});

	it("takes the first 13 servers of a route, of a list and of a delegation (rule 4)", () => {
		const { where } = make();
		const forty = Array.from({ length: 40 }, (_, i) => `203.0.113.${i + 1}`);
		expect(where.start(corp, options({ route: stub(forty) })).start.list).toHaveLength(13);
		const servers = forty.map((address, i) => ({ name: `ns${i}.example.org.`, addresses: i % 2 === 0 ? [address] : [] }));
		const route = { kind: "delegation", id: "d", zone: "corp.example.net.", servers };
		const { start } = where.start(corp, options({ route }));
		expect([start.list.length, start.names.length]).toEqual([7, 6]);
		expect(start.names[0]).toEqual({ host: "ns1.example.org.", from: route });
	});

	/** P public, R private, L refused by the list only, O by the machine's own network only, D Digby's own. */
	const KINDS = { P: "203.0.113.1", R: "10.0.20.53", L: "198.51.100.200", O: "203.0.113.200", D: OURS };
	const mixtures = Array.from({ length: 31 }, (_, i) => [..."PRLOD"].filter((_, bit) => ((i + 1) >> bit) & 1));

	/** Rule 5 in words: own ones go; from outside the public ones if any, else those only the list or the network refuses, else all. */
	function expected(kinds, lan) {
		const rest = kinds.filter((kind) => kind !== "D");
		if (rest.length === 0) return "loop";
		if (lan) return rest;
		if (rest.includes("P")) return ["P"];
		const narrow = rest.filter((kind) => kind === "L" || kind === "O");
		return narrow.length > 0 ? narrow : rest;
	}

	it("chooses among every mixture of public, private, listed, own-network and own servers, inside and outside (rule 5)", () => {
		const { where } = make();
		for (const lan of [true, false]) {
			for (const kinds of mixtures) {
				const to = kinds.map((kind) => KINDS[kind]);
				const want = expected(kinds, lan);
				const route = stub(to);
				const got = outcome(() => list(where.start(corp, options({ route, lan })).start));
				expect(got, `${kinds} lan=${lan}`).toEqual(want === "loop" ? "loop" : want.map((kind) => KINDS[kind]));
				const servers = to.map((address, i) => ({ name: `ns${i}.example.org.`, addresses: [address] }));
				const delegation = { kind: "delegation", id: "d", zone: "corp.example.net.", servers };
				const same = outcome(() => list(where.start(corp, options({ route: delegation, lan })).start));
				expect(same, `delegation ${kinds} lan=${lan}`).toEqual(got);
			}
		}
	});

	it("never asks an address nobody is at, and says loop only when all that was there was our own (rule 6)", () => {
		const { where } = make();
		const start = (to) => outcome(() => list(where.start(corp, options({ route: stub(to), lan: false })).start));
		expect([start(["224.0.0.1"]), start(["224.0.0.1", OURS]), start([OURS]), start([]), start(["nonsense"])]).toEqual([
			"address",
			"address",
			"loop",
			"address",
			"address"
		]);
		expect([where.status().rules.route, where.status().rules.loop]).toEqual([4, 1]);
	});

	it("has a delegation with names only, and is not empty (rule 6)", () => {
		const { where } = make();
		const route = { kind: "delegation", id: "d", zone: "corp.example.net.", servers: [{ name: "NS1.example.org.", addresses: [] }] };
		const { start } = where.start(corp, options({ route }));
		expect([start.list, start.names]).toEqual([[], [{ host: "ns1.example.org.", from: route }]]);
	});
});

describe("hidden names (rule 12)", () => {
	const outside = (address, more = {}) => options({ lan: false, address, ...more });

	it("is no only for null, and yes for every other value, a throw and a rejection", () => {
		const given = [
			() => null,
			() => ({ addresses: [] }),
			() => ({}),
			() => undefined,
			() => "no",
			() => false,
			() => {
				throw new Error("broken");
			},
			() => Promise.reject(new Error("later"))
		];
		expect(given.map((address) => make().where.hidden("nas.example.com.", outside(address)))).toEqual([false, true, true, true, true, true, true, true]);
		expect(make().where.hidden("nas.example.com.", outside(undefined))).toBe(true);
	});

	it("is asked for a client outside only, once for a name however it is written, with the kind hidden", () => {
		const { where } = make();
		const asked = [];
		const address = (host, from) => (asked.push([host, from]), { addresses: [] });
		expect(where.hidden("nas.example.com.", options({ lan: true, address }))).toBe(false);
		expect(asked).toEqual([]);
		const given = outside(address);
		expect([where.hidden("NAS.Example.com.", given), where.hidden("nas.example.com.", given)]).toEqual([true, true]);
		expect(asked).toEqual([["nas.example.com.", { kind: "hidden" }]]);
	});

	it("counts what it stopped, the last 20 names, and nothing for an isolated call (rule 14)", () => {
		const { where } = make();
		const address = () => ({ addresses: [] });
		where.hidden("lone.example.com.", outside(address, { isolated: true }));
		expect([where.status().rules.hidden, where.status().hidden]).toEqual([0, []]);
		for (let i = 0; i < 25; i++) where.hidden(`n${i}.example.com.`, outside(() => ({ addresses: [] })));
		const { hidden, rules } = where.status();
		expect([rules.hidden, hidden.length, hidden[0], hidden.at(-1)]).toEqual([25, 20, "n5.example.com.", "n24.example.com."]);
	});

	it("stops a name before its walk, so that nothing on the way to it is asked", () => {
		const { where } = make();
		const address = () => ({ addresses: [] });
		expect(outcome(() => where.start("nas.example.com.", outside(address)))).toBe("address");
		expect(where.start("nas.example.com.", options({ lan: true, address }))).toEqual({ start: null, apart: false });
	});

	it("says neither the rule nor an address in a rejection (rule 14)", () => {
		const { where } = make();
		let err;
		try {
			where.start("app.corp.example.net.", options({ route: stub(["224.0.0.1"]) }));
		} catch (caught) {
			err = caught;
		}
		expect([err.code, err.message.includes("app.corp.example.net."), /\d+\.\d+\.\d+\.\d+|[0-9a-f]*::|never|hidden|rule/i.test(err.message), err.reason]).toEqual([
			"address",
			true,
			false,
			undefined
		]);
	});
});

describe("may (rule 11)", () => {
	const server = (address, more = {}) => ({ address, port: 53, origin: "public", route: null, from: null, ...more });
	const routed = (address, zone, more = {}) => server(address, { origin: "route#r", route: "stub", from: { kind: "stub", zone }, ...more });
	const asked = (name) => ({ name, type: types.A });
	const HIDDEN = (host) => (host === "nas.example.com." ? { addresses: [] } : null);
	/** `[line, name, server, lan, expected]`: each line has a case that only that line stops. */
	const CASES = [
		["1", "nas.example.com.", server("203.0.113.1"), false, "may"],
		["1 inside", "nas.example.com.", server("203.0.113.1"), true, true],
		["2", "www.example.org.", server(OURS), true, "loop"],
		["2 outside, a route", "x.corp.example.net.", routed(OURS, "corp.example.net."), false, "loop"],
		["3", "www.example.org.", routed("203.0.113.1", "corp.example.net."), true, "may"],
		["3 at the zone", "Corp.Example.NET.", routed("203.0.113.1", "corp.example.net."), false, true],
		["3 private, outside", "x.corp.example.net.", routed("10.0.20.53", "corp.example.net."), false, true],
		["3 a global forwarder", "www.example.org.", server("10.0.20.1", { route: "forward", from: null }), false, true],
		["3 no zone known", "www.example.org.", server("203.0.113.1", { route: "stub", from: null }), true, "may"],
		["4", "www.example.org.", server("224.0.0.1", { origin: "none" }), true, "may"],
		["4 outside", "www.example.org.", server("224.0.0.1", { origin: "none" }), false, "may"],
		["5", "www.example.org.", server("10.0.30.5"), false, "may"],
		["5 inside", "www.example.org.", server("10.0.30.5"), true, true],
		["5 from address", "www.example.org.", server("10.0.30.5", { origin: "none" }), false, true],
		["5 under a route", "www.example.org.", server("10.0.30.5", { origin: "route#r" }), false, true],
		["5 a walk apart", "www.example.org.", server("10.0.30.5", { origin: "none", learnt: "public" }), false, "may"],
		["5 the list", "www.example.org.", server("198.51.100.200"), false, "may"],
		["5 the machine's network", "www.example.org.", server("203.0.113.200"), false, "may"],
		["6", "www.example.org.", server("203.0.113.1"), false, true]
	];

	for (const [line, name, to, lan, want] of CASES) {
		it(`line ${line}`, () => {
			const { where } = make({ address: HIDDEN });
			expect(where.may(asked(name), to, { lan, isolated: false })).toBe(want);
		});
	}

	it("says no to an outside call that nobody knows, and counts what each rule stopped", () => {
		const unknown = make({ address: undefined });
		unknown.address = undefined;
		expect(unknown.where.may(asked("www.example.org."), server("203.0.113.1"), { lan: false })).toBe("may");
		expect(unknown.where.may(asked("www.example.org."), server("203.0.113.1"), { lan: true })).toBe(true);
		const { where } = make({ address: HIDDEN });
		for (const [, name, to, lan] of CASES) where.may(asked(name), to, { lan, isolated: false });
		for (const [, name, to, lan] of CASES) where.may(asked(name), to, { lan, isolated: true });
		const { rules } = where.status();
		expect([rules.loop, rules.zone, rules.never, rules.outside, rules.hidden]).toEqual([2, 2, 2, 4, 1]);
	});
});

describe("the stand-in engine (design 7.1)", () => {
	const engine = createEngine([
		{ name: "lan.example.com.", kind: "hosted", hidden: true, records: ["ns1 A 10.0.10.53"] },
		{ name: "example.com.", kind: "hosted", records: ["ns A 203.0.113.9", "k8s NS ns1.corp.example.net."] },
		{ name: "corp.example.net.", kind: "stub", to: ["10.0.20.53"] },
		{ name: "off.example.net.", kind: "stub", to: ["10.0.20.54"], disabled: "lan" }
	]);
	const seen = (lan, host, from = null) => {
		const given = engine.address(lan, host, from);
		if (given === null) return null;
		return given.route === undefined ? given.addresses : given.route.id;
	};

	it("answers null, none, addresses or a route", () => {
		expect([
			seen(true, "www.example.org."),
			seen(true, "gone.example.com."),
			seen(true, "ns.example.com."),
			seen(true, "ns1.corp.example.net."),
			seen(true, "x.off.example.net.")
		]).toEqual([null, [], ["203.0.113.9"], "stub#corp.example.net.#10.0.20.53", []]);
		expect(seen(true, "a.k8s.example.com.")).toBe("cut#k8s.example.com.#ns1.corp.example.net.=");
	});

	it("treats a hidden zone for a client outside as absent for public DNS, and as empty for what a server of ours named", () => {
		expect([seen(false, "ns1.lan.example.org."), seen(false, "ns1.lan.example.com."), seen(true, "ns1.lan.example.com.")]).toEqual([
			null,
			[],
			["10.0.10.53"]
		]);
		expect([seen(false, "a.b.example.org.", { kind: "server", name: "x." }), seen(true, "ns1.lan.example.com.", { kind: "stub" })]).toEqual([
			null,
			["10.0.10.53"]
		]);
	});

	it("E8: says [] below a hidden zone and null beside it, the same with the zone switched off", () => {
		const hidden = (host) => seen(false, host, { kind: "hidden" });
		expect([hidden("nas.lan.example.com."), hidden("www.example.com."), hidden("x.off.example.net."), hidden("www.example.org.")]).toEqual([
			[],
			null,
			[],
			null
		]);
	});
});
