/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/origin.mjs
 *	@Date: 2026-12-23T21:10:00-08:00 (1798089000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:10:00-08:00 (1798089000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Where something was learnt from, and so who may get it from the memory. An origin is a string: `"public"` (anybody
 * could have learnt it from the public DNS), `"route#<route.id>"` (from the servers of that route) or `"none"` (it depends on one of
 * our own servers, or on what only some clients may know). The exports are separate, so that a test can replace this file and switch
 * the rule off.
 */

/**
 * @param {string} id the id of a route
 * @returns {string} its origin
 * @throws {TypeError} without an id: two routes without one would share what is kept
 */
export const route = (id) => {
	if (typeof id !== "string" || id === "") throw new TypeError("origin.route: a route needs an id");
	return "route#" + id;
};

/**
 * May something of this origin be kept?
 * @param {unknown} value
 * @returns {boolean} true for `"public"` and a route's origin, false for `"none"` and for anything else
 */
export const kept = (value) => value === "public" || (typeof value === "string" && value.startsWith("route#") && value !== "route#");

/**
 * The strictest of some origins: equal ones stay, anything else is `"none"`. So `"none"` beats everything, and so do a route with
 * `"public"` and two different routes. A value that is none of the three forms counts as `"none"`.
 * @param {...unknown} values at least one
 * @returns {string}
 * @throws {TypeError} without a value: a fact without a source is a mistake in the calling code
 */
export const strictest = (...values) => {
	if (values.length === 0) throw new TypeError("origin.strictest: no origin given");
	let result = null;
	for (const value of values) {
		const origin = kept(value) ? value : "none";
		if (result === null) result = origin;
		else if (result !== origin) result = "none";
	}
	return result;
};

/**
 * May a fact of one origin hang below a cut of another? Below a public cut anything may. What hangs below a route's cut came through
 * that route, so it can't be public or another route's.
 * @param {string} value the origin of the fact
 * @param {string} above the origin of the cut
 * @returns {boolean}
 */
export const below = (value, above) => above === "public" || above === value;

/**
 * The origin of a server, before it is asked.
 * @param {unknown} named the origin of whoever gave its host name
 * @param {unknown} given what `address` said about it, null when it said nothing
 * @param {unknown} found the origin of the address itself
 * @returns {string} `"none"` as soon as `address` said anything
 */
export const server = (named, given, found) => (given === null ? strictest(named, found) : "none");

/**
 * The origin of a fact made from replies.
 * @param {...unknown} values the origin of every server it rests on, silent ones included
 * @returns {string}
 */
export const fact = (...values) => strictest(...values);
