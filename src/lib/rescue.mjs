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
 * signature that is in date at some moment between the root line and Digby's time (time.mjs, `span`). It has no memory
 * (`blank`): what the strict way noted was judged by other dates, and nothing goes back either. It is told one thing, that a zone of
 * ours signs (`knownSigned` in trust.mjs). What is known about servers, such as which one is down, is shared, and so are the root's
 * addresses and keys. Its answer is never authenticated and lasts a minute at most. Everything else is checked as ever.
 */

import { brief } from "./answer.mjs";
import { lastsUntil } from "./ask.mjs";
import { limits } from "./limits.mjs";

/** A late answer as it goes out. */
const unsure = (result) => Object.freeze({ ...brief(result, limits.time.ttl), authenticated: false });

/**
 * @param {object} options `resolve`, `strict` and `late` are `resolve` functions (answer.mjs). `resolve` is for every other name.
 *   `strict` checks as it does, but where it needs the root's keys and only a set is there that has ended, it is refused with
 *   "unready" instead of waiting on. So whether a question needs those keys shows by asking it, and nothing here guesses it. `late`
 *   checks dates against the span. `listed(name)`: is this a time server's name? `span()` as time.mjs gives it. `note(name)` is told
 *   of each name the late way answered. `clock.now` is what deadlines are on
 * @returns {(question: object, options: object) => Promise<object>} with the shape of `resolve`
 */
export function createRescue({ resolve, strict, late, listed, span, note, clock }) {
	return async function rescue(question, options) {
		if (options.dnssec?.unchecked === true || !listed(question.name)) return resolve(question, options);
		// One end for both ways.
		const given = { ...options, deadline: options.deadline ?? lastsUntil(clock) };
		let first;
		try {
			return await strict(question, given);
		} catch (error) {
			first = error;
		}
		// The late way is for what the dates can have spoiled: a check that failed, or no key set in date.
		const dates = first.code === "bogus" || first.code === "unready";
		if (!dates || span() === null) throw first;
		let result;
		try {
			result = await late(question, { ...given, isolated: true, blank: true });
		} catch {
			throw first;
		}
		note(question.name);
		return unsure(result);
	};
}

/**
 * The one name that is answered without a check while IANA's file is asked for (takeover.mjs): the request for it has to find its
 * server while nothing can be checked. Only for one inside, and nothing of it is kept; a wrong address ends in a failed certificate.
 *
 * @param {object} options `resolve` is the ordinary way, `checked` what every other question takes; `open(name)`: is it that name,
 *   now?
 * @returns {(question: object, options: object) => Promise<object>} with the shape of `resolve`
 */
export function createOpening({ resolve, checked, open }) {
	return async function opening(question, options) {
		if (options.lan !== true || options.dnssec?.unchecked === true || !open(question.name)) return checked(question, options);
		const dnssec = { ...options.dnssec, unchecked: true };
		return unsure(await resolve(question, { ...options, dnssec, isolated: true, blank: true }));
	};
}
