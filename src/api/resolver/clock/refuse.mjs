/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/clock/refuse.mjs
 *	@Date: 2026-12-25T19:30:00-08:00 (1798255800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:30:00-08:00 (1798255800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.clock.refuse({ offset })`: the difference shown is wrong, drop it and ask no more.
 */

import { self } from "@cldmv/rummage/runtime";
import { press } from "../../../lib/button.mjs";
import { running } from "../../../lib/live.mjs";

export async function refuse({ offset } = {}) {
	await press(self.host, running, "refuse", offset);
}
