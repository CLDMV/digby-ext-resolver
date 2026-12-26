/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/difference.mjs
 *	@Date: 2026-12-25T14:00:00-08:00 (1798236000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T14:00:00-08:00 (1798236000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Which difference to a time server counts. Time answers aren't signed, so Digby judges each big one itself, against what
 * the root's signatures prove: nothing before the root line, nothing after the end of the newest root signature. Pure functions: no
 * state and no clock of their own.
 *
 * A difference is how far the machine is ahead, as rummage's time service measures it, in milliseconds. `T`, the time it says it is,
 * is the machine's less the difference, in Unix seconds.
 */

import { limits } from "./limits.mjs";

/** The texts of the refusals of the button, by reason. */
export const TEXTS = Object.freeze({
	changed: "The time servers now report another difference. Look at the new one.",
	none: "There is no difference to decide about."
});

/** Is `T` where one server is enough: the root line or shortly after it, with an SOA from the root's own servers? */
const nearLine = (T, { line, direct }) => direct === true && line <= T && T <= line + limits.time.near;

/** One of the reading's two values as it is used, or null where it says nothing. */
function measured(value, servers) {
	if (value === null || typeof value !== "object" || !Number.isFinite(value.offset) || !Number.isFinite(value.base)) return null;
	return { offset: value.offset, base: value.base, servers, since: value.since };
}

/**
 * Which of the reading's two values counts. A value that only waits for a second server counts as one server's; beside `offset` it
 * counts only when the root backs it and doesn't back `offset`.
 * @param {object|null} reading - what rummage's `read` gave
 * @param {{ machine: number, line: number, direct: boolean }} facts - `machine`: the machine's clock, Unix seconds
 * @returns {{ offset: number, base: number, servers: number, since: number }|null}
 */
export function candidate(reading, { machine, line, direct }) {
	if (reading === null || typeof reading !== "object") return null;
	const main = measured(reading, reading.servers);
	const waiting = measured(reading.waiting, 1);
	if (main === null || waiting === null) return main ?? waiting;
	const backed = (found) => nearLine(machine - found.offset / 1000, { line, direct });
	return backed(waiting) && !backed(main) ? waiting : main;
}

/**
 * Is this a correction forward so big that a root signature has to confirm it?
 * @param {number} offset - milliseconds
 * @param {boolean} forwarded - the root's SOA came from a forwarder, whose copy may be half a day old
 */
export const unconfirmed = (offset, forwarded) => -offset / 1000 > (forwarded ? limits.time.near : limits.time.free);

/**
 * Does what the administrator said cover this difference? It holds for one difference, give or take the tolerance and the drift of
 * each day since.
 * @param {{ offset: number, at: number }} said - `offset` in seconds, `at` Unix seconds
 * @param {number} offset - seconds
 * @param {number} at - Unix seconds
 */
export function fits(said, offset, at) {
	const days = Math.max(0, at - said.at) / 86_400;
	return Math.abs(offset - said.offset) <= limits.check.tolerance + limits.time.drift * days;
}

/**
 * May the difference be used, and why not? The first rule that fits decides.
 * @param {{ offset: number, servers: number }} found - what `candidate` gave
 * @param {object} facts
 * @param {number} facts.machine - the machine's clock, Unix seconds
 * @param {number} facts.line - a time that has certainly passed
 * @param {number|null} facts.end - the end of the newest root signature, null while none is known
 * @param {boolean} facts.direct - an SOA came from the root's own servers in this run
 * @param {boolean} facts.forwarded - the newest one came from a forwarder
 * @param {{ kind: "accept"|"refuse", offset: number, at: number }|null} facts.said - what the administrator said
 * @param {boolean} facts.confirmed - a root signature has confirmed a correction forward, and the clock hasn't jumped since
 * @param {boolean} facts.expired - the time for that confirmation has passed
 * @param {boolean} facts.known - the start is known: see time.mjs
 * @returns {{ use: boolean, by: null|"digby"|"person",
 *   why: null|"unseen"|"line"|"end"|"refused"|"alone"|"unconfirmed"|"first" }}
 */
export function judge(found, { machine, line, end, direct, forwarded, said, confirmed, expired, known }) {
	const used = (by) => ({ use: true, by, why: null });
	const not = (why) => ({ use: false, by: null, why });
	if (Math.abs(found.offset) <= limits.check.tolerance * 1000) return used(null);
	const T = machine - found.offset / 1000;
	if (end === null) return not("unseen");
	if (T < line) return not("line");
	if (T > end) return not("end");
	if (said !== null && fits(said, found.offset / 1000, T)) return said.kind === "accept" ? used("person") : not("refused");
	if (found.servers < 2 && !nearLine(T, { line, direct })) return not("alone");
	// Behind: the difference is negative, and using it sets the time forward, which makes nothing old valid again.
	if (found.offset < 0) return !unconfirmed(found.offset, forwarded) || confirmed || !expired ? used("digby") : not("unconfirmed");
	return known ? used("digby") : not("first");
}

/** Is it the administrator's to say? @param {string|null} why - `judge`'s */
export const asks = (why) => why === "alone" || why === "unconfirmed" || why === "first";
