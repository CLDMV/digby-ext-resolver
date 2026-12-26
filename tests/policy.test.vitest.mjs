/**
 * @fileoverview The policy record (design 11.1): the defaults, what is refused and which field is named.
 */

import { describe, expect, it } from "vitest";
import { read, TEXTS } from "../src/lib/policy.mjs";

const DEFAULTS = {
	key: "default",
	mode: "recursive",
	forward: { to: [], fallback: false },
	validation: "on",
	minimise: true,
	ipv6: "auto",
	timeout: 1500,
	reachable: [],
	limit: { total: 1500, memory: 33_554_432 }
};

describe("the policy record", () => {
	it("is the defaults where there is none, and where a record says nothing", () => {
		expect(read(null)).toEqual({ policy: DEFAULTS });
		expect(read({})).toEqual({ policy: DEFAULTS });
		expect(read({ id: "a", rowVersion: 3, forward: {}, limit: {} })).toEqual({ policy: DEFAULTS });
	});

	it("is frozen through and through", () => {
		const { policy } = read({ forward: { to: [{ address: "10.0.10.1" }] } });
		for (const part of [policy, policy.forward, policy.forward.to, policy.forward.to[0], policy.reachable, policy.limit]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
	});

	it("takes each value at the ends of what is allowed", () => {
		const taken = [
			{ mode: "forward" },
			{ validation: "permissive" },
			{ validation: "off" },
			{ ipv6: "on" },
			{ ipv6: "off" },
			{ minimise: false },
			{ timeout: 200 },
			{ timeout: 4000 },
			{ reachable: Array.from({ length: 16 }, (_, i) => `10.0.10.${i + 1}`) },
			{ reachable: ["2001:db8::1"] },
			{ limit: { total: 100, memory: 8 * 2 ** 20 } },
			{ limit: { total: 1500, memory: 512 * 2 ** 20 } },
			{ forward: { to: [{ address: "ns1.example.com", port: 1, outside: true, tls: null }] } },
			{ forward: { to: [{ address: "10.0.10.1", port: 65535, tls: {} }] } }
		];
		for (const record of taken) expect(read(record).policy, JSON.stringify(record)).toMatchObject(record);
	});

	it("refuses what isn't allowed and names the field", () => {
		const refused = [
			[{ key: "other" }, "key"],
			[{ mode: "stub" }, "mode"],
			[{ validation: true }, "validation"],
			[{ minimise: "yes" }, "minimise"],
			[{ ipv6: null }, "ipv6"],
			[{ timeout: 199 }, "timeout"],
			[{ timeout: 4001 }, "timeout"],
			[{ timeout: 200.5 }, "timeout"],
			[{ reachable: Array.from({ length: 17 }, () => "10.0.10.1") }, "reachable"],
			[{ reachable: ["ns1.example.com"] }, "reachable.0"],
			[{ limit: { total: 99 } }, "limit.total"],
			[{ limit: { total: 1501 } }, "limit.total"],
			[{ limit: { memory: 8 * 2 ** 20 - 1 } }, "limit.memory"],
			[{ limit: { memory: 512 * 2 ** 20 + 1 } }, "limit.memory"],
			[{ limit: 5 }, "limit"],
			[{ forward: [] }, "forward"],
			[{ forward: { to: "10.0.10.1" } }, "forward.to"],
			[{ forward: { to: [null] } }, "forward.to.0"],
			[{ forward: { to: [{}] } }, "forward.to.0"],
			[{ forward: { to: [{ address: "10.0.10.1", port: 0 }] } }, "forward.to.0.port"],
			[{ forward: { to: [{ address: "10.0.10.1", outside: 1 }] } }, "forward.to.0.outside"],
			[{ forward: { to: [{ address: "10.0.10.1", tls: "x" }] } }, "forward.to.0.tls"]
		];
		for (const [record, field] of refused) expect(read(record), JSON.stringify(record)).toEqual({ field, reason: "value" });
	});

	it("refuses a field it doesn't know, and a fallback", () => {
		expect(read({ colour: 1 })).toEqual({ field: "colour", reason: "unknown" });
		expect(read({ limit: { count: 1 } })).toEqual({ field: "limit.count", reason: "unknown" });
		expect(read({ forward: { to: [{ address: "10.0.10.1", name: "x" }] } })).toEqual({ field: "forward.to.0.name", reason: "unknown" });
		expect(read({ forward: { fallback: true } })).toEqual({ field: "forward.fallback", reason: "fallback" });
	});

	it("has a text for every reason", () => {
		for (const reason of ["value", "unknown", "fallback", "loop", "unsigned", "silent", "untested", "old"]) expect(TEXTS[reason]).toBeTruthy();
		for (const reason of ["empty", "many", "address", "port", "twice", "own", "mixed", "encrypted"]) expect(TEXTS[reason]).toBeTruthy();
		for (const reason of ["stopped", "network", "listeners", "addresses", "policy"]) expect(TEXTS[reason]).toBeTruthy();
	});
});
