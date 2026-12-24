/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/referral.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is a reply a referral, and to where? One small function, so that whoever reads replies and whoever keeps cuts decide
 * it the same way.
 */

import { wire } from "./codec.mjs";

/**
 * The records that say who a reply refers to: NS records of the authority section, class IN.
 * @param {object} message a decoded reply
 * @returns {object[]}
 */
export function delegation(message) {
	const { constants } = wire();
	return message.authorities.filter((record) => record.type === constants.type().NS && record.class === constants.class().IN);
}

/**
 * A referral is a NOERROR reply whose NS records in the authority section have one owner, strictly below `zone` and at or above
 * `name`. The AA bit isn't looked at: what it means for a server is for the one who reads the reply.
 * @param {object} message a decoded reply
 * @param {{ name: string, zone: string }} options `name` is what was asked, `zone` the cut whose server answered
 * @returns {string | null} the owner of the new cut, as the reply wrote it, or null
 */
export function referral(message, { name, zone }) {
	const { domain, constants } = wire();
	if (message.rcode !== constants.rcode().NOERROR) return null;
	const records = delegation(message);
	if (new Set(records.map((record) => domain.key(record.name))).size !== 1) return null;
	const owner = records[0].name;
	return domain.within(owner, zone) && !domain.equal(owner, zone) && domain.within(name, owner) ? owner : null;
}
