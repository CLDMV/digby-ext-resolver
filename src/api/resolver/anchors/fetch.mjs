/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/anchors/fetch.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.anchors.fetch()`: ask IANA's file for the root's new key now, for a Digby that knows none that fits. It is
 * an administrator's, as entering one is.
 */

import { self } from "@cldmv/rummage/runtime";
import { running } from "../../../lib/live.mjs";
import { ROOT_TEXTS } from "../../../lib/policy.mjs";

/** @returns {Promise<{ tag: number, digest: string }>} the key that is trusted now */
export async function fetch() {
	await self.host.admin.write("resolver.anchors.fetch");
	const { resolver, apart } = running();
	const { taken, reason } = await apart(() => resolver.fetch());
	if (reason !== null) throw self.host.errors.answer(reason, ROOT_TEXTS[reason]);
	return taken;
}
