/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/rescue.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The names of the time servers while the clock is wrong. A clock that is far wrong makes their signatures fail too, and
 * then nothing would ever put the time right. So for these names alone, when the strict way can't answer, a second pass takes a
 * signature that is in date at some moment between the root line and Digby's time (time.mjs, `span`). It reads and writes nothing of
 * the memory, its answer is never authenticated and lasts a minute at most. Everything else is checked as ever.
 */

import { lastsUntil } from "./ask.mjs";
import { limits } from "./limits.mjs";

/** The same records, none with more than the late way's time to live. */
const short = (records) => Object.freeze(records.map((record) => Object.freeze({ ...record, ttl: Math.min(record.ttl, limits.time.ttl) })));

/** A late answer as it goes out. */
const unsure = (result) => Object.freeze({ ...result, authenticated: false, answers: short(result.answers), authorities: short(result.authorities) });

/**
 * @param {object} options `strict`, `now` and `late` are `resolve` functions (answer.mjs): `now` is the strict one, but refuses at once
 *   where `strict` would wait for the root's keys, and `late` is made to check dates against the span. So whether a question needs
 *   those keys shows by asking it, and nothing here guesses it. `listed(name)`: is this a time server's name? `known()`: are the
 *   root's keys in date? `span()` as time.mjs gives it. `wait(options)` waits until the root's keys can serve the late way.
 *   `note(name)` is told of each name the late way answered. `clock.now` is what deadlines are on
 * @returns {(question: object, options: object) => Promise<object>} with the shape of `strict`
 */
export function createRescue({ strict, now, late, listed, known, span, wait, note, clock }) {
	return async function rescue(question, options) {
		if (options.dnssec?.unchecked === true || !listed(question.name)) return strict(question, options);
		// One end for everything this question waits for.
		const given = { ...options, deadline: options.deadline ?? lastsUntil(clock) };
		let first;
		try {
			// With the keys in date the two are the same, and `strict` is the one whose failed checks are listed.
			return await (known() ? strict : now)(question, given);
		} catch (error) {
			first = error;
		}
		// Perhaps only the keys are missing, after the start or in a new set: the round that brings them is waited for.
		if (first.code === "unready" && !known()) {
			await wait(given).catch(() => {});
			if (known()) {
				try {
					return await strict(question, given);
				} catch (error) {
					first = error;
				}
			}
		}
		// The late way is for what the dates can have spoiled: a check that failed, or no key set in date.
		const dates = first.code === "bogus" || (first.code === "unready" && !known());
		if (!dates || span() === null) throw first;
		let result;
		try {
			result = await late(question, { ...given, isolated: true });
		} catch {
			throw first;
		}
		note(question.name);
		return unsure(result);
	};
}
