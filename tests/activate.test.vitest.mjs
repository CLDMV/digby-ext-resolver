/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/activate.test.vitest.mjs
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
 * @fileoverview The wire guards of `activate()`, unit-side: `self.wire` is a stand-in each row sets. The real host is composed in
 * tests/compose.test.vitest.mjs and tests/compose-no-wire.test.vitest.mjs.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

const stand = vi.hoisted(() => ({ read: () => undefined, order: [] }));
vi.mock("@cldmv/rummage/runtime", () => ({
	self: {
		get wire() {
			stand.order.push("wire");
			return stand.read();
		}
	}
}));
vi.mock("@cldmv/rummage/storage", () => ({
	setupSettings: () => {
		stand.order.push("settings");
	}
}));

import { activate } from "../src/api/resolver/resolver.mjs";

const context = () => ({ storage: {}, extId: "digby.resolver" });

/** A surface with every leaf the package calls, `errors.is` answering as given. */
function surface(is = () => false) {
	const leaf = () => {};
	return {
		decode: leaf,
		encode: leaf,
		errors: { is },
		constants: { type: leaf, class: leaf, rcode: leaf, opcode: leaf, edns: { option: leaf } },
		domain: { canonical: leaf, key: leaf },
		rdata: { encode: leaf, decode: leaf, parse: leaf },
		type: { mnemonic: leaf }
	};
}

function caught() {
	try {
		activate(context());
	} catch (err) {
		return err;
	}
	return null;
}

/** Every guard's error names this package and the wire extension. */
function named(err, part) {
	expect(err).toBeInstanceOf(Error);
	expect(err.message).toContain("digby-ext-resolver requires the @cldmv/digby-ext-wire extension");
	expect(err.message).toContain(part);
}

beforeEach(() => {
	stand.order.length = 0;
});

describe("activate() and the wire surface", () => {
	it("says so when reading self.wire throws", () => {
		stand.read = () => {
			throw new Error("off-extent stand-in");
		};
		named(caught(), "reading its surface (self.wire) failed (off-extent stand-in)");
	});

	it("says so when the surface is missing", () => {
		stand.read = () => undefined;
		named(caught(), "self.wire.errors.is is undefined, not a function");
	});

	it("says so when errors.is isn't a function", () => {
		stand.read = () => ({ errors: { is: "yes" } });
		named(caught(), "self.wire.errors.is is string, not a function");
	});

	it("says so when the probe call is refused", () => {
		stand.read = () =>
			surface(() => {
				throw new Error("PERMISSION_DENIED stand-in");
			});
		named(caught(), "the errors.is leaf refused the boot probe call (PERMISSION_DENIED stand-in)");
	});

	it("says so when the probe answers anything but false", () => {
		const asked = [];
		stand.read = () =>
			surface((value) => {
				asked.push(value);
				return true;
			});
		named(caught(), "the errors.is boot probe answered true for a plain Error, not false");
		expect(asked).toHaveLength(1);
		expect(asked[0]).toBeInstanceOf(Error);
	});

	it("sets the settings up first, then captures the surface", async () => {
		const good = surface();
		stand.read = () => good;
		expect(caught()).toBeNull();
		expect(stand.order).toEqual(["settings", "wire"]);
		const { wire } = await import("../src/lib/codec.mjs");
		expect(wire()).toBe(good);
	});

	it("refuses a surface that passes the probe and lacks a leaf", () => {
		const short = surface();
		delete short.rdata.parse;
		stand.read = () => short;
		expect(caught()?.code).toBe("BAD_WIRE");
	});
});
