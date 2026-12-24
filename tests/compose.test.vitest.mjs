/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/compose.test.vitest.mjs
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
 * @fileoverview The real boot of this package through rummage's in-process ext-host: discovery follows the manifest's `requires`
 * from this package's package.json, wire is mounted and activated first, and activate()'s guards and probe run against the real
 * publication gate. One host for the file.
 */

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { composeTestHost } from "@cldmv/rummage/testing";
import { self } from "@cldmv/rummage/runtime";

let t;
beforeAll(async () => {
	t = await composeTestHost({ ext: new URL("..", import.meta.url), store: null, app: "digby" });
}, 180_000);
afterAll(() => t?.close());

/** Where the host composed this extension. */
const mount = () =>
	["resolver", "ext.digby.resolver", "ext.resolver"].find((p) => {
		try {
			return t.leaf(`${p}.activate`) !== undefined;
		} catch {
			return false;
		}
	});

describe("the composed resolver", () => {
	it("boots through real discovery", () => {
		expect(mount()).toBeTruthy();
	});

	it("has the wire surface, and a peer's call to errors.is goes through the gate", async () => {
		expect(await t.run(() => self.wire.errors.is(new Error("compose probe")))).toBe(false);
	});

	it("captured the surface at activate: the seam's codec encodes an A record", async () => {
		const octets = await t.run(async () => {
			const { wire } = await import("../src/lib/codec.mjs");
			return Array.from(wire().rdata.encode(wire().constants.type().A, { address: "10.0.10.1" }));
		});
		expect(octets).toEqual([10, 0, 10, 1]);
	});

	it("calls only leaves that wire publishes", async () => {
		const root = path.dirname(createRequire(import.meta.url).resolve("@cldmv/digby-ext-wire/package.json"));
		const { default: manifest } = await import(pathToFileURL(path.join(root, "rummage.manifest.mjs")).href);
		const source = readFileSync(new URL("../src/lib/codec.mjs", import.meta.url), "utf8");
		const list = /const REQUIRED = \[([^\]]*)\]/.exec(source)[1];
		const required = [...list.matchAll(/"([^"]+)"/g)].map((found) => found[1]);
		expect(required.length).toBeGreaterThan(0);
		expect(required.filter((leaf) => !manifest.public.includes(leaf))).toEqual([]);
	});
});
