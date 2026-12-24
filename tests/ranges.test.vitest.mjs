/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/ranges.test.vitest.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Which addresses that a server named may be followed (design 5.5): never, the nine ranges, the setting's list and the
 * machine's own networks, and who may name a refused one.
 */

import { describe, expect, it } from "vitest";
import "./helpers/codec.mjs";
import { createRanges, global } from "../src/lib/ranges.mjs";

const PUBLIC = "203.0.113.53";
const PRIVATE = "10.0.20.53";
const SIDES = [true, false];

/** What `refused` says to each address. */
const reasons = (ranges, addresses, lan = false) => addresses.map((address) => [address, ranges.refused(address, { lan })]);
const all = (addresses, why) => addresses.map((address) => [address, why]);
const followed = (ranges, address, by, lan = false) => ranges.follow(address, { by, lan });

describe("what may be followed", () => {
	it("never asks unspecified, multicast, broadcast, class E or what is no address", () => {
		const ranges = createRanges({ list: [] });
		const never = ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1", "::ffff:e000:1", "", "example.com", "10.0.0.1/24", "fe80::1%eth0"];
		expect(reasons(ranges, never)).toEqual(all(never, "never"));
		expect(never.filter((address) => followed(ranges, address, PRIVATE))).toEqual([]);
	});

	it("never asks 0.0.0.0/8, or an IPv6 address outside 2000::/3 that is neither private nor carries an IPv4 one", () => {
		const ranges = createRanges({ list: [] });
		const strange = ["0.1.2.3", "64:ff9b::1:203", "::10.0.40.5", "::ffff:0:10.0.40.5", "fec0::5", "100::1", "4000::1"];
		expect(reasons(ranges, strange, true)).toEqual(all(strange, "never"));
		expect(strange.filter((address) => followed(ranges, address, PRIVATE, true))).toEqual([]);
		const carrying = ["::ffff:203.0.113.60", "64:ff9b::203.0.113.60", "2002:cb00:713c::1"];
		expect(reasons(ranges, carrying)).toEqual(all(carrying, null));
	});

	it("follows a loopback or link-local address only from a server at such an address", () => {
		const ranges = createRanges({ list: [] });
		const close = ["127.0.0.1", "127.0.0.53", "::1", "169.254.10.1", "fe80::5", "::ffff:7f00:1"];
		for (const lan of SIDES) {
			expect(reasons(ranges, close, lan)).toEqual(all(close, "private"));
			expect(close.filter((address) => followed(ranges, address, PRIVATE, lan))).toEqual([]);
			expect(close.filter((address) => followed(ranges, address, "127.0.0.1", lan))).toEqual(close);
		}
		expect(followed(ranges, "10.0.40.5", "127.0.0.1")).toBe(true);
	});

	it("P11: doesn't follow a private address that a public server names, as written or inside", () => {
		const ranges = createRanges({ list: [] });
		const hidden = ["10.0.40.5", "::ffff:10.0.40.5", "64:ff9b::a00:2805", "64:ff9b:1::5"];
		for (const lan of SIDES) {
			expect(reasons(ranges, hidden, lan)).toEqual(all(hidden, "private"));
			expect(hidden.filter((address) => followed(ranges, address, PUBLIC, lan))).toEqual([]);
			expect(hidden.filter((address) => followed(ranges, address, PRIVATE, lan))).toEqual(hidden);
		}
		expect(followed(ranges, "10.0.40.5", "::ffff:a00:1435")).toBe(true);
		// Through NAT64 and 6to4 the machine at the other end is a stranger's.
		expect(followed(ranges, "10.0.40.5", "64:ff9b::a00:1435")).toBe(false);
		expect(followed(ranges, "10.0.40.5", "2002:a00:1435::")).toBe(false);
	});

	it("gives each of the four reasons, the first that fits", () => {
		const ranges = createRanges({ list: ["198.51.100.128/25"], own: [{ address: "203.0.113.129", prefix: 25 }] });
		expect(reasons(ranges, ["224.0.0.1", "10.0.30.5", "198.51.100.200", "203.0.113.130", "198.51.100.7"])).toEqual([
			["224.0.0.1", "never"],
			["10.0.30.5", "private"],
			["198.51.100.200", "list"],
			["203.0.113.130", "own"],
			["198.51.100.7", null]
		]);
		expect(ranges.refused("203.0.113.130", { lan: true })).toBeNull();
		const both = createRanges({ list: ["10.0.0.0/8", "224.0.0.0/4", "203.0.113.128/25"], own: [{ address: "203.0.113.129", prefix: 25 }] });
		expect(reasons(both, ["10.0.30.5", "224.0.0.1", "203.0.113.130"])).toEqual([
			["10.0.30.5", "private"],
			["224.0.0.1", "never"],
			["203.0.113.130", "list"]
		]);
	});

	it("follows what is refused only from a server in one of the nine ranges, and counts what it turns down", () => {
		const ranges = createRanges({ list: ["198.51.100.128/25"], own: [{ address: "203.0.113.129", prefix: 25 }] });
		for (const address of ["10.0.30.5", "198.51.100.200", "203.0.113.130"]) {
			expect(followed(ranges, address, PUBLIC), address).toBe(false);
			expect(followed(ranges, address, PRIVATE), address).toBe(true);
		}
		expect(followed(ranges, "198.51.100.7", PUBLIC)).toBe(true);
		expect(followed(ranges, "224.0.0.1", PRIVATE)).toBe(false);
		expect(ranges.status()).toEqual({ warning: null, refused: 4 });
	});

	it("P11d: doesn't trust a server because the list holds it, inside or outside", () => {
		const ranges = createRanges({ list: ["0.0.0.0/0"] });
		for (const lan of SIDES) {
			expect(ranges.refused(PUBLIC, { lan })).toBe("list");
			expect(followed(ranges, "10.0.30.5", PUBLIC, lan)).toBe(false);
			expect(followed(ranges, "10.0.30.5", PRIVATE, lan)).toBe(true);
		}
	});

	it("P11e: keeps the nine ranges with the list missing, empty or with a bad entry, and says which", () => {
		for (const [list, warning] of [
			[undefined, "missing"],
			["203.0.113.0/24", "missing"],
			[[], "empty"],
			[["198.51.100.0/24", "bad"], "entries"],
			[[10, "198.51.100.0/24"], "entries"],
			[["198.51.100.0/24"], null]
		]) {
			const ranges = createRanges({ list });
			expect(ranges.status().warning, String(list)).toBe(warning);
			expect(ranges.refused("10.0.40.5", { lan: true }), String(list)).toBe("private");
			expect(followed(ranges, "10.0.40.5", PUBLIC), String(list)).toBe(false);
			expect(followed(ranges, "10.0.40.5", PRIVATE), String(list)).toBe(true);
			if (Array.isArray(list) && list.includes("198.51.100.0/24")) expect(ranges.refused("198.51.100.7", { lan: true })).toBe("list");
			expect(ranges.status().refused).toBe(1);
		}
		expect(createRanges().status()).toEqual({ warning: "missing", refused: 0 });
	});

	it("counts a list entry with bits set after its prefix", () => {
		const ranges = createRanges({ list: ["198.51.100.5/24"] });
		expect(ranges.refused("198.51.100.200", { lan: true })).toBe("list");
		expect(ranges.status().warning).toBeNull();
	});

	it("looks at the IPv4 address inside the mapped, translated and 6to4 forms for the list and own networks", () => {
		const ranges = createRanges({ list: ["198.51.100.0/24"], own: [{ address: "203.0.113.129", prefix: 25 }] });
		const listed = ["::ffff:c633:6407", "64:ff9b::c633:6407", "2002:c633:6407::"];
		expect(reasons(ranges, listed)).toEqual(all(listed, "list"));
		const own = ["::ffff:cb00:7182", "64:ff9b::cb00:7182", "2002:cb00:7182::"];
		expect(reasons(ranges, own)).toEqual(all(own, "own"));
	});

	it("P11c: refuses the machine's own networks, and the /56 around a public IPv6 address, to a client outside only", () => {
		const ranges = createRanges({
			list: [],
			own: [
				{ address: "2001:db8:5:100::1", prefix: 64 },
				{ address: "203.0.113.9", prefix: 24 }
			]
		});
		const near = ["2001:db8:5:100::2", "2001:db8:5:1ff::2", "203.0.113.50"];
		const next = "2001:db8:5:200::2";
		expect(reasons(ranges, [...near, next])).toEqual([...all(near, "own"), [next, null]]);
		expect([...near, next].map((address) => followed(ranges, address, "198.51.100.53"))).toEqual([false, false, false, true]);
		expect(reasons(ranges, [...near, next], true)).toEqual(all([...near, next], null));
		expect([...near, next].map((address) => followed(ranges, address, "198.51.100.53", true))).toEqual([true, true, true, true]);
	});

	it("knows the nine ranges as written or inside the mapped form only", () => {
		const ranges = createRanges({ list: ["203.0.113.0/24"] });
		const inside = ["10.0.30.5", "127.0.0.1", "::1", "fd00::1", "::ffff:a00:1e05"];
		expect(inside.filter((address) => ranges.standard(address))).toEqual(inside);
		expect(["203.0.113.53", "64:ff9b::a00:1e05", "2002:a00:1e05::", "nonsense"].filter((address) => ranges.standard(address))).toEqual([]);
	});

	it("calls 2000::/3 global and nothing else", () => {
		const within = ["2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
		expect(within.filter(global)).toEqual(within);
		const without = ["1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "4000::", "fd7a::1", "fe80::1", "203.0.113.1", "::ffff:a00:1", "x"];
		expect(without.filter(global)).toEqual([]);
	});
});
