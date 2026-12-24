/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/surface.mjs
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
 * @fileoverview A stand-in for the wire surface that has every leaf the seam asks for. The list comes from the text of
 * `src/lib/codec.mjs`, so a slice that adds a leaf there changes no test that only needs a complete surface.
 */

import { readFileSync } from "node:fs";

/** The leaves the seam requires, or none where the seam doesn't exist (the base of this slice). */
function required() {
	let source;
	try {
		source = readFileSync(new URL("../../src/lib/codec.mjs", import.meta.url), "utf8");
	} catch (err) {
		if (err.code === "ENOENT") return [];
		throw err;
	}
	const list = /const REQUIRED = \[([^\]]*)\]/.exec(source)[1];
	return [...list.matchAll(/"([^"]+)"/g)].map((found) => found[1]);
}

/**
 * @param {{ leaves?: string[], without?: string, put?: Record<string, unknown> }} [options] - `leaves` are added to the
 *   seam's own, `without` is left out, `put` replaces what stands at a leaf
 * @returns {object}
 */
export function createSurface({ leaves = [], without, put = {} } = {}) {
	const root = {};
	for (const leaf of new Set([...required(), ...leaves, ...Object.keys(put)])) {
		if (leaf === without) continue;
		const parts = leaf.split(".");
		const last = parts.pop();
		let node = root;
		for (const part of parts) node = node[part] ??= {};
		node[last] = Object.hasOwn(put, leaf) ? put[leaf] : () => {};
	}
	return root;
}
