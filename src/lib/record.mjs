/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/record.mjs
 *	@Date: 2026-12-25T19:00:00-08:00 (1798254000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:00:00-08:00 (1798254000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What the readers of our records share (policy.mjs, exceptions.mjs): what the store adds to a record, and how a field
 * is refused.
 */

/** What the store adds to a record. */
export const STORED = Object.freeze(["id", "rowVersion"]);

/** A refused field and why. */
class Refused extends Error {
	constructor(field, reason) {
		super(field);
		this.field = field;
		this.reason = reason;
	}
}

/** Ends a `reading` with this field and reason unless `ok`. */
export const demand = (ok, field, reason = "value") => {
	if (!ok) throw new Refused(field, reason);
};

/** What `read` returns, or `{ field, reason }` of the first `demand` in it that wasn't met. Anything else it throws is a mistake. */
export function reading(read) {
	try {
		return read();
	} catch (err) {
		if (!(err instanceof Refused)) throw err;
		return { field: err.field, reason: err.reason };
	}
}
