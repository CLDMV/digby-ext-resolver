/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/extension-texts.test.vitest.mjs
 *	@Date: 2026-12-25T23:03:14-08:00 (1798268594)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T23:03:14-08:00 (1798268594)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/* The name and the description a person sees (CLDMV/digby#107), read from what the package ships. */

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadJsonv } from "@cldmv/rummage/jsonv";
import { describe, expect, it } from "vitest";
import manifest from "../rummage.manifest.mjs";
import { settings } from "../sql/settings.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));

describe("the extension's name and description", () => {
	it("both have a text in the file the package ships", async () => {
		const [pack] = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8" }));
		expect(pack.files.map((file) => file.path), "the texts are shipped").toContain("i18n/en-us.jsonv");
		const all = await loadJsonv(new URL("../i18n/en-us.jsonv", import.meta.url));
		const texts = manifest.i18n.prefix.split(".").reduce((node, name) => node?.[name], all);
		expect(texts?.displayName, "a name").toEqual(expect.stringMatching(/\S/));
		expect(texts?.description, "a description").toEqual(expect.stringMatching(/\S/));
	});

	it("has a label and a description for what it offers on the settings page", async () => {
		const all = await loadJsonv(new URL("../i18n/en-us.jsonv", import.meta.url));
		for (const name of ["privateRanges"]) {
			for (const field of ["label", "description"]) {
				const key = settings[name][field].i18nKey;
				const text = key.split(".").reduce((node, part) => node?.[part], all);
				expect(text, `a text for ${key}`).toEqual(expect.stringMatching(/\S/));
			}
		}
	});
});
