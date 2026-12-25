/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/walls.mjs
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
 * @fileoverview Which wall a privacy row has taken down (design 8.3): "sides" joins the two sides of the memory into one (the site of
 * zones.mjs reads it), "origin" makes every origin public (the test file's mock of origin.mjs reads it, through `originWall`).
 */

export const walls = { sides: false, origin: false };

/** The three runs of a privacy row. */
export const RUNS = Object.freeze([
	["as built", null],
	["with the two sides joined", "sides"],
	["with the origin rule off", "origin"]
]);

/** Take one wall down, or none. */
export function takeDown(wall) {
	walls.sides = wall === "sides";
	walls.origin = wall === "origin";
}

/** origin.mjs with the origin rule off while `walls.origin` says so: every fact and every found address counts as public. */
export function originWall(real) {
	const off = (made) => (...values) => (walls.origin ? "public" : made(...values));
	return {
		...real,
		strictest: off(real.strictest),
		fact: off(real.fact),
		server: (named, given, found) => (walls.origin && given === null ? "public" : real.server(named, given, found))
	};
}
