/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/codec.test.vitest.mjs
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
 * @fileoverview The codec seam (src/lib/codec.mjs). Each row takes a fresh module, so a capture never carries over.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

/** The leaves this package calls, written out here: a surface lacking one of them must be refused. */
const LEAVES = [
	"decode",
	"encode",
	"errors.is",
	"constants.type",
	"constants.class",
	"constants.rcode",
	"constants.opcode",
	"constants.edns.option",
	"domain.canonical",
	"domain.key",
	"rdata.encode",
	"rdata.decode",
	"rdata.parse",
	"type.mnemonic"
];

/** A surface with every leaf but `without`, and `replace` put where the leaf named `at` belongs. */
function surface({ without, at, replace } = {}) {
	const root = {};
	for (const leaf of LEAVES) {
		if (leaf === without) continue;
		const parts = leaf.split(".");
		const last = parts.pop();
		let node = root;
		for (const part of parts) node = node[part] ??= {};
		node[last] = leaf === at ? replace : () => {};
	}
	return root;
}

function caught(fn) {
	try {
		fn();
	} catch (err) {
		return err;
	}
	return null;
}

let setWire;
let wire;
beforeEach(async () => {
	vi.resetModules();
	({ setWire, wire } = await import("../src/lib/codec.mjs"));
});

describe("the codec seam", () => {
	it("refuses before a capture", () => {
		expect(caught(wire)?.code).toBe("WIRE_NOT_READY");
	});

	it("takes a surface that has every leaf", () => {
		const good = surface();
		setWire(good);
		expect(wire()).toBe(good);
	});

	it.each(LEAVES)("refuses a surface without %s", (leaf) => {
		const err = caught(() => setWire(surface({ without: leaf })));
		expect(err?.code).toBe("BAD_WIRE");
		expect(err.field).toBe(leaf);
	});

	it.each([
		["decode", "text"],
		["constants.edns.option", {}]
	])("refuses a %s that isn't a function", (leaf, replace) => {
		const err = caught(() => setWire(surface({ at: leaf, replace })));
		expect(err?.code).toBe("BAD_WIRE");
		expect(err.field).toBe(leaf);
	});

	it.each([[null], [undefined], ["wire"], [7]])("refuses %s as the surface", (value) => {
		expect(caught(() => setWire(value))?.code).toBe("BAD_WIRE");
	});

	it("keeps the surface it had when it refuses another", () => {
		const good = surface();
		setWire(good);
		expect(caught(() => setWire(surface({ without: "decode" })))?.code).toBe("BAD_WIRE");
		expect(wire()).toBe(good);
	});

	it("takes the real codec, which encodes one A record to four octets", async () => {
		const { wire: real } = await import("./helpers/codec.mjs");
		expect(wire()).toBe(real);
		expect(Array.from(wire().rdata.encode(wire().constants.type().A, { address: "10.0.10.1" }))).toEqual([10, 0, 10, 1]);
	});
});
