/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/compose-no-wire.test.vitest.mjs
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
 * @fileoverview A host composed without wire: a throwaway copy of this package whose manifest drops `requires`, so nothing provides
 * `self.wire` and the boot is refused. Its own file, because one process takes one composed host.
 */

import { rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { composeTestHost, scratchDir } from "@cldmv/rummage/testing";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("a host composed without wire", () => {
	it("refuses the boot and names the wire extension", async () => {
		const fixture = scratchDir("compose-no-wire-");
		writeFileSync(
			path.join(fixture, "package.json"),
			JSON.stringify({ name: "@cldmv/digby-ext-resolver", version: "0.0.1", type: "module", main: "./src/api/resolver/resolver.mjs", dependencies: { "@cldmv/rummage": "workspace:*" } }, null, "\t") + "\n"
		);
		writeFileSync(path.join(fixture, "rummage.manifest.mjs"), 'export default {\n\tprotocol: { version: "1.0" },\n\ti18n: { prefix: "resolver" }\n};\n');
		symlinkSync(path.join(root, "src"), path.join(fixture, "src"), "dir");
		symlinkSync(path.join(root, "sql"), path.join(fixture, "sql"), "dir");

		try {
			await expect(composeTestHost({ ext: pathToFileURL(fixture + "/"), store: null, app: "digby" })).rejects.toThrow(
				/@cldmv\/digby-ext-wire extension — self\.wire\.errors\.is is undefined, not a function/
			);
		} finally {
			rmSync(fixture, { recursive: true, force: true });
		}
	}, 180_000);
});
