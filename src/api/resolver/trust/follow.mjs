/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/trust/follow.mjs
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
 * @fileoverview `resolver.trust.follow(fn, since)`: the server is told which domains' entries came, went or changed, once the new rule is in
 * force, and with `all: true` when nothing it has kept may be used any more. `since` is
 * the last `basis` the server was told, see resolver.mjs. It gives back what ends it.
 */

import { running } from "../../../lib/live.mjs";

export async function follow(fn, since) {
	return running().resolver.follow(fn, since);
}
