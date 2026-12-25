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

/**
 * How long a signed set may be handed out or kept (RFC 4035 5.3.3): the set's TTL, the RRSIG record's, its original TTL and the
 * time left until the signature ends.
 * @param {{ ttl: number, signature: object, until: number }} set - `signature` is the RRSIG record found good, `until` its end in
 *   Unix seconds
 * @param {number} wall - Unix seconds
 * @returns {number} seconds, never below 0
 */
export const signed = ({ ttl, signature, until }, wall) => Math.max(0, Math.floor(Math.min(ttl, signature.ttl, signature.data.originalTtl, until - wall)));
