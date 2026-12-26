/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/anchors/noted.mjs
 *	@Date: 2026-12-25T22:00:00-08:00 (1798264800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T22:00:00-08:00 (1798264800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.anchors.noted()`: an administrator has read that a key of the root was taken over.
 */

import { self } from "@cldmv/rummage/runtime";
import { running } from "../../../lib/live.mjs";
import { ROOT_TEXTS } from "../../../lib/policy.mjs";

export async function noted() {
	await self.host.admin.write("resolver.anchors.noted");
	const { resolver, apart } = running();
	const reason = await apart(() => resolver.noted());
	if (reason !== null) throw self.host.errors.answer(reason, ROOT_TEXTS[reason]);
}
