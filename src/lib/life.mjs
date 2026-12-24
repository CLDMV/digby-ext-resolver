/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/life.mjs
 *	@Date: 2026-12-24T03:51:23-08:00 (1798113083)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T03:51:23-08:00 (1798113083)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview How long something is good for. So far: how long "doesn't exist" lasts.
 */

/**
 * How long a negative answer may be kept, in seconds: the lower of the SOA's TTL and its MINIMUM [RFC 2308 §5]. Without a limit of
 * its own: whoever keeps it has one.
 * @param {{ ttl: number, data: { minimum: number } }} soa the decoded SOA record of the reply
 * @returns {number}
 */
export const negative = (soa) => Math.min(soa.ttl, soa.data.minimum);
