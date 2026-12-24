/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/manifest.test.vitest.mjs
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
 * @fileoverview The manifest and what it needs from package.json.
 */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import manifest from "../rummage.manifest.mjs";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

describe("rummage.manifest.mjs", () => {
	it("declares the extension protocol and the i18n prefix", () => {
		expect(manifest.protocol).toEqual({ version: "1.0" });
		expect(manifest.i18n).toEqual({ prefix: "resolver" });
	});

	it("requires the wire extension", () => {
		expect(manifest.requires).toEqual(["@cldmv/digby-ext-wire"]);
	});

	it("has every required package in package.json's dependencies", () => {
		expect(pkg.dependencies?.["@cldmv/digby-ext-wire"]).toBe("workspace:*");
		for (const name of manifest.requires ?? []) expect(pkg.dependencies ?? {}).toHaveProperty([name]);
	});
});
